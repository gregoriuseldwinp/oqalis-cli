//! HPKE (RFC 9180), single-shot, for the one suite OQALIS uses:
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, in base mode
//! (deposits, vault links) and auth mode (environment-key grants).
//!
//! Built from aws-lc-rs primitives (X25519, HKDF, HMAC, AES-GCM). It must
//! reproduce the RFC's own test vectors and the shared OQALIS vectors.

use aws_lc_rs::aead::{AES_256_GCM, Aad, Algorithm, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{agreement, hkdf, hmac};
use zeroize::Zeroizing;

use crate::{KEY_LEN, RngUnavailable, random};

/// X25519 public keys and encapsulated keys.
pub(crate) const PUBLIC_LEN: usize = 32;
const NONCE_LEN: usize = 12;

const KEM_ID: u16 = 0x0020;
const KDF_ID: u16 = 0x0001;
const AEAD_AES_256_GCM: u16 = 0x0002;
const MODE_BASE: u8 = 0x00;
const MODE_AUTH: u8 = 0x02;

/// Sealing or opening failed. Deliberately without detail: a wrong key, a
/// wrong sender, a different `info` and a modified ciphertext look the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HpkeError;

/// An X25519 private key in a zeroizing buffer.
pub(crate) struct SecretKey(Zeroizing<[u8; KEY_LEN]>);

impl SecretKey {
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn generate() -> Result<Self, RngUnavailable> {
        Ok(Self(random()?))
    }

    pub(crate) fn expose_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn key(&self) -> Result<agreement::PrivateKey, HpkeError> {
        agreement::PrivateKey::from_private_key(&agreement::X25519, self.0.as_ref())
            .map_err(|_| HpkeError)
    }

    pub(crate) fn public(&self) -> Result<[u8; PUBLIC_LEN], HpkeError> {
        let public = self.key()?.compute_public_key().map_err(|_| HpkeError)?;
        public.as_ref().try_into().map_err(|_| HpkeError)
    }

    /// X25519. An all-zero result (a low-order peer key) is refused.
    fn dh(&self, peer: &[u8; PUBLIC_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, HpkeError> {
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer.as_slice());
        let shared = agreement::agree(&self.key()?, peer, HpkeError, |s| {
            let mut out = Zeroizing::new([0u8; KEY_LEN]);
            if s.len() != KEY_LEN {
                return Err(HpkeError);
            }
            out.copy_from_slice(s);
            Ok(out)
        })?;
        if shared.iter().fold(0u8, |acc, b| acc | b) == 0 {
            return Err(HpkeError);
        }
        Ok(shared)
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn kem_suite() -> Vec<u8> {
    [b"KEM".as_slice(), &KEM_ID.to_be_bytes()].concat()
}

fn hpke_suite(aead_id: u16) -> Vec<u8> {
    [
        b"HPKE".as_slice(),
        &KEM_ID.to_be_bytes(),
        &KDF_ID.to_be_bytes(),
        &aead_id.to_be_bytes(),
    ]
    .concat()
}

fn labeled_ikm(suite: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([b"HPKE-v1".as_slice(), suite, label, ikm].concat())
}

/// `LabeledExtract`, kept as a PRK inside aws-lc-rs.
fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> hkdf::Prk {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&labeled_ikm(suite, label, ikm))
}

/// `LabeledExtract` with an empty salt, as bytes. Only for public inputs
/// (`info`, the empty PSK id).
fn labeled_hash(suite: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    // HKDF-Extract with an empty salt is HMAC under HashLen zero bytes.
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[0u8; 32]);
    let tag = hmac::sign(&key, &labeled_ikm(suite, label, ikm));
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn labeled_expand<const N: usize>(
    suite: &[u8],
    prk: &hkdf::Prk,
    label: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>, HpkeError> {
    let len = u16::try_from(N).map_err(|_| HpkeError)?.to_be_bytes();
    let labeled = [&len, b"HPKE-v1".as_slice(), suite, label, info];
    let mut out = Zeroizing::new([0u8; N]);
    prk.expand(&labeled, Len(N))
        .and_then(|okm| okm.fill(out.as_mut()))
        .map_err(|_| HpkeError)?;
    Ok(out)
}

/// RFC 9180 `DeriveKeyPair` for X25519.
fn derive_key_pair(ikm: &[u8]) -> Result<SecretKey, HpkeError> {
    let suite = kem_suite();
    let prk = labeled_extract(&suite, b"", b"dkp_prk", ikm);
    Ok(SecretKey(labeled_expand(&suite, &prk, b"sk", b"")?))
}

fn extract_and_expand(dh: &[u8], kem_context: &[u8]) -> Result<Zeroizing<[u8; 32]>, HpkeError> {
    let suite = kem_suite();
    let prk = labeled_extract(&suite, b"", b"eae_prk", dh);
    labeled_expand(&suite, &prk, b"shared_secret", kem_context)
}

/// `Encap` / `AuthEncap` with the ephemeral key derived from `ikm_e`.
fn encap(
    pk_r: &[u8; PUBLIC_LEN],
    sender: Option<&SecretKey>,
    ikm_e: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; PUBLIC_LEN]), HpkeError> {
    let sk_e = derive_key_pair(ikm_e)?;
    let enc = sk_e.public()?;
    let mut dh = Zeroizing::new(sk_e.dh(pk_r)?.to_vec());
    let mut context = [enc.as_slice(), pk_r].concat();
    if let Some(sk_s) = sender {
        dh.extend_from_slice(sk_s.dh(pk_r)?.as_ref());
        context.extend_from_slice(&sk_s.public()?);
    }
    Ok((extract_and_expand(&dh, &context)?, enc))
}

/// `Decap` / `AuthDecap`.
fn decap(
    enc: &[u8; PUBLIC_LEN],
    sk_r: &SecretKey,
    sender: Option<&[u8; PUBLIC_LEN]>,
) -> Result<Zeroizing<[u8; 32]>, HpkeError> {
    let mut dh = Zeroizing::new(sk_r.dh(enc)?.to_vec());
    let mut context = [enc.as_slice(), &sk_r.public()?].concat();
    if let Some(pk_s) = sender {
        dh.extend_from_slice(sk_r.dh(pk_s)?.as_ref());
        context.extend_from_slice(pk_s);
    }
    extract_and_expand(&dh, &context)
}

struct Aead {
    id: u16,
    algorithm: &'static Algorithm,
}

const AES_256: Aead = Aead {
    id: AEAD_AES_256_GCM,
    algorithm: &AES_256_GCM,
};

/// `KeySchedule` without a PSK: the AEAD key and the nonce of sequence 0.
fn key_schedule(
    aead: &Aead,
    mode: u8,
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<(LessSafeKey, [u8; NONCE_LEN]), HpkeError> {
    let suite = hpke_suite(aead.id);
    let context = [
        [mode].as_slice(),
        &labeled_hash(&suite, b"psk_id_hash", b""),
        &labeled_hash(&suite, b"info_hash", info),
    ]
    .concat();
    let secret = labeled_extract(&suite, shared_secret, b"secret", b"");
    let nonce = labeled_expand::<NONCE_LEN>(&suite, &secret, b"base_nonce", &context)?;
    let key = match aead.algorithm.key_len() {
        32 => UnboundKey::new(
            aead.algorithm,
            labeled_expand::<32>(&suite, &secret, b"key", &context)?.as_ref(),
        ),
        16 => UnboundKey::new(
            aead.algorithm,
            labeled_expand::<16>(&suite, &secret, b"key", &context)?.as_ref(),
        ),
        _ => return Err(HpkeError),
    }
    .map_err(|_| HpkeError)?;
    Ok((LessSafeKey::new(key), *nonce))
}

fn seal_with(
    aead: &Aead,
    pk_r: &[u8; PUBLIC_LEN],
    sender: Option<&SecretKey>,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ikm_e: &[u8],
) -> Result<([u8; PUBLIC_LEN], Vec<u8>), HpkeError> {
    let mode = if sender.is_some() {
        MODE_AUTH
    } else {
        MODE_BASE
    };
    let (shared, enc) = encap(pk_r, sender, ikm_e)?;
    let (key, nonce) = key_schedule(aead, mode, &shared, info)?;
    let mut ciphertext = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut ciphertext,
    )
    .map_err(|_| HpkeError)?;
    Ok((enc, ciphertext))
}

fn open_with(
    aead: &Aead,
    enc: &[u8; PUBLIC_LEN],
    sk_r: &SecretKey,
    sender: Option<&[u8; PUBLIC_LEN]>,
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let mode = if sender.is_some() {
        MODE_AUTH
    } else {
        MODE_BASE
    };
    let shared = decap(enc, sk_r, sender)?;
    let (key, nonce) = key_schedule(aead, mode, &shared, info)?;
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            buf.as_mut_slice(),
        )
        .map_err(|_| HpkeError)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

/// Single-shot seal with an empty AAD and a fresh ephemeral key. With `sender`
/// it is auth mode: the receiver can check who sealed it.
pub(crate) fn seal(
    pk_r: &[u8; PUBLIC_LEN],
    sender: Option<&SecretKey>,
    info: &[u8],
    plaintext: &[u8],
) -> Result<([u8; PUBLIC_LEN], Vec<u8>), SealFailed> {
    let ikm_e = random::<KEY_LEN>()?;
    Ok(seal_fixed(pk_r, sender, info, plaintext, ikm_e.as_ref())?)
}

/// Deterministic core of [`seal`]. Only the vector tests pass a fixed `ikm_e`.
pub(crate) fn seal_fixed(
    pk_r: &[u8; PUBLIC_LEN],
    sender: Option<&SecretKey>,
    info: &[u8],
    plaintext: &[u8],
    ikm_e: &[u8],
) -> Result<([u8; PUBLIC_LEN], Vec<u8>), HpkeError> {
    seal_with(&AES_256, pk_r, sender, info, b"", plaintext, ikm_e)
}

/// Single-shot open with an empty AAD. `sender` must be the public key the
/// caller *expects* to have sealed it (auth mode), or `None` (base mode).
pub(crate) fn open(
    enc: &[u8; PUBLIC_LEN],
    sk_r: &SecretKey,
    sender: Option<&[u8; PUBLIC_LEN]>,
    info: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    open_with(&AES_256, enc, sk_r, sender, info, b"", ciphertext)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealFailed {
    Rng,
    Crypto,
}

impl From<RngUnavailable> for SealFailed {
    fn from(_: RngUnavailable) -> Self {
        Self::Rng
    }
}

impl From<HpkeError> for SealFailed {
    fn from(_: HpkeError) -> Self {
        Self::Crypto
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::aead::AES_128_GCM;

    use super::*;

    /// The RFC's vectors use AES-128-GCM (AEAD 0x0001); everything else is the
    /// suite used in production.
    const RFC_AEAD: Aead = Aead {
        id: 0x0001,
        algorithm: &AES_128_GCM,
    };

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn key(s: &str) -> [u8; 32] {
        h(s).try_into().unwrap()
    }

    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const AAD: &str = "436f756e742d30";

    #[test]
    fn rfc9180_a_1_1_base() {
        let sk_r = derive_key_pair(&h(
            "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
        ))
        .unwrap();
        let pk_r = sk_r.public().unwrap();
        assert_eq!(
            pk_r,
            key("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
        );
        let ikm_e = h("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
        let (shared, enc) = encap(&pk_r, None, &ikm_e).unwrap();
        assert_eq!(
            enc,
            key("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
        );
        assert_eq!(
            *shared,
            key("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc")
        );
        assert_eq!(*decap(&enc, &sk_r, None).unwrap(), *shared);

        let (enc, ct) =
            seal_with(&RFC_AEAD, &pk_r, None, &h(INFO), &h(AAD), &h(PT), &ikm_e).unwrap();
        assert_eq!(
            hex::encode(&ct),
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
        );
        let pt = open_with(&RFC_AEAD, &enc, &sk_r, None, &h(INFO), &h(AAD), &ct).unwrap();
        assert_eq!(pt.as_slice(), h(PT).as_slice());
    }

    #[test]
    fn rfc9180_a_1_3_auth() {
        let sk_r = derive_key_pair(&h(
            "f1d4a30a4cef8d6d4e3b016e6fd3799ea057db4f345472ed302a67ce1c20cdec",
        ))
        .unwrap();
        let sk_s = derive_key_pair(&h(
            "94b020ce91d73fca4649006c7e7329a67b40c55e9e93cc907d282bbbff386f58",
        ))
        .unwrap();
        let (pk_r, pk_s) = (sk_r.public().unwrap(), sk_s.public().unwrap());
        assert_eq!(
            pk_r,
            key("1632d5c2f71c2b38d0a8fcc359355200caa8b1ffdf28618080466c909cb69b2e")
        );
        assert_eq!(
            pk_s,
            key("8b0c70873dc5aecb7f9ee4e62406a397b350e57012be45cf53b7105ae731790b")
        );
        let ikm_e = h("6e6d8f200ea2fb20c30b003a8b4f433d2f4ed4c2658d5bc8ce2fef718059c9f7");
        let (shared, enc) = encap(&pk_r, Some(&sk_s), &ikm_e).unwrap();
        assert_eq!(
            enc,
            key("23fb952571a14a25e3d678140cd0e5eb47a0961bb18afcf85896e5453c312e76")
        );
        assert_eq!(
            *shared,
            key("2d6db4cf719dc7293fcbf3fa64690708e44e2bebc81f84608677958c0d4448a7")
        );

        let (enc, ct) = seal_with(
            &RFC_AEAD,
            &pk_r,
            Some(&sk_s),
            &h(INFO),
            &h(AAD),
            &h(PT),
            &ikm_e,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&ct),
            "5fd92cc9d46dbf8943e72a07e42f363ed5f721212cd90bcfd072bfd9f44e06b80fd17824947496e21b680c141b"
        );
        let open = |sender: Option<&[u8; 32]>, info: &[u8]| {
            open_with(&RFC_AEAD, &enc, &sk_r, sender, info, &h(AAD), &ct)
        };
        assert_eq!(
            open(Some(&pk_s), &h(INFO)).unwrap().as_slice(),
            h(PT).as_slice()
        );
        // Another sender, no sender (base mode) and another info all fail.
        assert!(open(Some(&pk_r), &h(INFO)).is_err());
        assert!(open(None, &h(INFO)).is_err());
        assert!(open(Some(&pk_s), b"other").is_err());
    }

    #[test]
    fn production_suite_round_trips_and_binds_everything() {
        let (sk_r, sk_s) = (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        );
        let (pk_r, pk_s) = (sk_r.public().unwrap(), sk_s.public().unwrap());
        for sender in [None, Some(&sk_s)] {
            let expected = sender.map(|_| &pk_s);
            let (enc, ct) = seal(&pk_r, sender, b"info", b"secret").unwrap();
            assert_eq!(ct.len(), 6 + 16);
            assert_eq!(
                open(&enc, &sk_r, expected, b"info", &ct)
                    .unwrap()
                    .as_slice(),
                b"secret"
            );
            assert!(open(&enc, &sk_r, expected, b"inf0", &ct).is_err());
            assert!(open(&enc, &sk_s, expected, b"info", &ct).is_err());
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert!(open(&enc, &sk_r, expected, b"info", &bad).is_err());
            let (enc2, ct2) = seal(&pk_r, sender, b"info", b"secret").unwrap();
            assert_ne!((enc, ct), (enc2, ct2), "fresh ephemeral key every time");
        }
    }

    #[test]
    fn low_order_public_keys_are_refused() {
        let sk = SecretKey::generate().unwrap();
        assert!(sk.dh(&[0u8; 32]).is_err());
        assert!(seal(&[0u8; 32], None, b"", b"x").is_err());
    }
}
