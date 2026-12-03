//! Lowercase, unpadded RFC 4648 base32, strict on decode.
//!
//! Strictness matters because the same bytes must have exactly one textual
//! form: an identifier or onion address with two spellings is two names for one
//! thing, which breaks pins, petnames and comparisons.

use crate::{AnonError, Result};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decode. Rejects uppercase, padding, any character outside the alphabet and
/// non-zero trailing bits (a non-canonical encoding of the same bytes).
pub(crate) fn decode(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in text.bytes() {
        let value = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(AnonError::Malformed),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    // Leftover bits are padding and must be zero; fewer than 5 of them may
    // remain for a canonical length.
    if bits >= 5 || buffer != 0 {
        return Err(AnonError::Malformed);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_4648_vectors_in_lowercase_without_padding() {
        for (plain, enc) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(encode(plain.as_bytes()), enc);
            assert_eq!(decode(enc).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn rejects_every_non_canonical_spelling() {
        assert!(decode("MZXW6YTBOI").is_err(), "uppercase");
        assert!(decode("mzxw6ytboi======").is_err(), "padding");
        assert!(
            decode("mzxw6ytb0i").is_err(),
            "character outside the alphabet"
        );
        assert!(decode("mz xw6").is_err(), "whitespace");
        // "mz" decodes to one byte; "mx" would carry non-zero trailing bits.
        assert!(decode("mx").is_err(), "non-zero trailing bits");
        assert!(
            decode("m").is_err(),
            "a single character carries no full byte"
        );
    }

    #[test]
    fn round_trips_every_length_up_to_64_bytes() {
        for len in 0..=64usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data, "len {len}");
        }
    }
}
