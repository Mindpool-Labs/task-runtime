//! Strict base64 for the standard and the URL-safe alphabets.
//!
//! The decoders accept only the canonical form. A text with a character outside the alphabet, a
//! wrong amount of padding, or non-zero bits after the last byte is refused. The encoders produce
//! the canonical form, so a round trip returns the same text.

use crate::reason::ReasonCode;

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes bytes with the standard alphabet and `=` padding.
pub fn standard_encode(bytes: &[u8]) -> String {
    encode(bytes, STANDARD, true)
}

/// Decodes the standard alphabet. Padding is required and must be canonical.
pub fn standard_decode(text: &str) -> Result<Vec<u8>, ReasonCode> {
    decode(text, STANDARD, true)
}

/// Encodes bytes with the URL-safe alphabet and no padding.
pub fn url_encode(bytes: &[u8]) -> String {
    encode(bytes, URL, false)
}

/// Decodes the URL-safe alphabet with no padding. A padding character is refused.
pub fn url_decode(text: &str) -> Result<Vec<u8>, ReasonCode> {
    decode(text, URL, false)
}

fn encode(bytes: &[u8], alphabet: &[u8; 64], padded: bool) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let indices = [
            b0 >> 2,
            ((b0 & 0x03) << 4) | (b1 >> 4),
            ((b1 & 0x0f) << 2) | (b2 >> 6),
            b2 & 0x3f,
        ];
        let used = chunk.len() + 1;
        for (position, index) in indices.iter().enumerate() {
            if position < used {
                out.push(char::from(alphabet[usize::from(*index)]));
            } else if padded {
                out.push('=');
            }
        }
    }
    out
}

fn value_of(byte: u8, alphabet: &[u8; 64]) -> Option<u8> {
    alphabet
        .iter()
        .position(|candidate| *candidate == byte)
        .and_then(|index| u8::try_from(index).ok())
}

fn decode(text: &str, alphabet: &[u8; 64], padded: bool) -> Result<Vec<u8>, ReasonCode> {
    let bytes = text.as_bytes();
    let (body, padding) = if padded {
        if !bytes.len().is_multiple_of(4) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 {
            return Err(ReasonCode::InputAmbiguous);
        }
        (&bytes[..bytes.len() - padding], padding)
    } else {
        if bytes.contains(&b'=') || bytes.len() % 4 == 1 {
            return Err(ReasonCode::InputAmbiguous);
        }
        (bytes, 0)
    };
    let mut values = Vec::with_capacity(body.len());
    for byte in body {
        values.push(value_of(*byte, alphabet).ok_or(ReasonCode::InputAmbiguous)?);
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for group in values.chunks(4) {
        let v0 = group[0];
        let v1 = group.get(1).copied().unwrap_or(0);
        let v2 = group.get(2).copied().unwrap_or(0);
        let v3 = group.get(3).copied().unwrap_or(0);
        match group.len() {
            4 => {
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
            3 => {
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            2 => out.push((v0 << 2) | (v1 >> 4)),
            _ => return Err(ReasonCode::InputAmbiguous),
        }
    }
    // A canonical text has no bits left over after the last byte.
    let trailing_bits_clear = match body.len() % 4 {
        2 => values.last().is_some_and(|value| value & 0x0f == 0),
        3 => values.last().is_some_and(|value| value & 0x03 == 0),
        _ => true,
    };
    let padding_matches = !padded || {
        let needed = match body.len() % 4 {
            2 => 2,
            3 => 1,
            _ => 0,
        };
        padding == needed
    };
    if !trailing_bits_clear || !padding_matches {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc_4648_vectors_round_trip_in_both_alphabets() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(standard_encode(plain.as_bytes()), encoded);
            assert_eq!(standard_decode(encoded).unwrap(), plain.as_bytes());
            let url = url_encode(plain.as_bytes());
            assert_eq!(url, encoded.trim_end_matches('='));
            assert_eq!(url_decode(&url).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn the_url_alphabet_uses_dash_and_underscore() {
        let bytes = [0xfb, 0xff, 0xbf];
        assert_eq!(url_encode(&bytes), "-_-_");
        assert_eq!(standard_encode(&bytes), "+/+/");
    }

    #[test]
    fn non_canonical_and_foreign_text_is_refused() {
        assert!(standard_decode("Zg=").is_err());
        assert!(standard_decode("Zg").is_err());
        assert!(standard_decode("Zh==").is_err());
        assert!(standard_decode("Zm9v!").is_err());
        assert!(url_decode("Zg==").is_err());
        assert!(url_decode("Zh").is_err());
        assert!(url_decode("Z").is_err());
        assert!(url_decode("Zm9+").is_err());
        assert!(url_decode("Zm9-").is_ok());
    }
}
