use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use crate::ProtocolError;

/// Strict base64url: no padding accepted or emitted, non-zero trailing bits rejected,
/// so every byte string has exactly one accepted encoding.
const STRICT_URL_SAFE: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(false),
);

pub fn encode_b64url(bytes: &[u8]) -> String {
    STRICT_URL_SAFE.encode(bytes)
}

pub fn decode_b64url(s: &str, field: &'static str) -> Result<Vec<u8>, ProtocolError> {
    STRICT_URL_SAFE
        .decode(s)
        .map_err(|_| ProtocolError::Encoding(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_padding_and_standard_alphabet() {
        assert!(decode_b64url("AA==", "f").is_err());
        assert!(decode_b64url("+/8", "f").is_err());
        assert_eq!(decode_b64url("-_8", "f").unwrap(), vec![0xfb, 0xff]);
    }

    #[test]
    fn rejects_non_canonical_trailing_bits() {
        // "AB" decodes to 0x00 with non-zero trailing bits; only "AA" is canonical.
        assert!(decode_b64url("AB", "f").is_err());
        assert_eq!(decode_b64url("AA", "f").unwrap(), vec![0]);
    }
}
