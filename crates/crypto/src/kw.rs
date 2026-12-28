//! AES-256-KW (RFC 3394, default IV) for 256-bit keys.

use aws_lc_rs::key_wrap::{AES_256, AesKek, KeyWrap};
use oqalis_protocol::WRAPPED_KEY_LEN;
use zeroize::Zeroizing;

use crate::KEY_LEN;

/// Wraps a 256-bit key. Fails only on internal misuse (wrong lengths), which the
/// fixed-size types rule out.
pub(crate) fn wrap(kek: &[u8; KEY_LEN], key: &[u8; KEY_LEN]) -> Option<[u8; WRAPPED_KEY_LEN]> {
    let mut out = [0u8; WRAPPED_KEY_LEN];
    let written = AesKek::new(&AES_256, kek)
        .ok()?
        .wrap(key, &mut out)
        .ok()?
        .len();
    (written == WRAPPED_KEY_LEN).then_some(out)
}

/// Unwraps and checks the RFC 3394 integrity block. `None` means the wrong
/// key-encryption key or a tampered input.
pub(crate) fn unwrap(kek: &[u8; KEY_LEN], wrapped: &[u8]) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return None;
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let written = AesKek::new(&AES_256, kek)
        .ok()?
        .unwrap(wrapped, out.as_mut())
        .ok()?
        .len();
    (written == KEY_LEN).then_some(out)
}
