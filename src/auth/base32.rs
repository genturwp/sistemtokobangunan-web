//! Base32 (RFC 4648 §6) for the TOTP secret an authenticator app is given (RFC-0008 §2,
//! ADR-0123: written here, no crate).

/// The RFC 4648 alphabet.
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `bytes` in Base32: the RFC 4648 alphabet, upper case, without `=` padding (authenticator apps
/// take it so).
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(5) * 8);
    // Bits not yet written, in the low `bits` bits of `buffer`.
    let mut buffer: u16 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(ALPHABET[usize::from((buffer >> bits) & 31)]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(
            ALPHABET[usize::from((buffer << (5 - bits)) & 31)],
        ));
    }
    text
}

/// The bytes of a Base32 text as a person may type it: any case, with spaces, with or without
/// trailing `=`. `None` for a character outside the alphabet, an `=` before the end, or a length
/// no byte string encodes to (1, 3 or 6 symbols past a multiple of 8).
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let symbols: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let end = symbols
        .iter()
        .rposition(|&b| b != b'=')
        .map_or(0, |at| at + 1);
    let symbols = &symbols[..end];
    if matches!(symbols.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut bytes = Vec::with_capacity(symbols.len() * 5 / 8);
    // Bits not yet read out, in the low `bits` bits of `buffer`.
    let mut buffer: u16 = 0;
    let mut bits = 0;
    for &symbol in symbols {
        let value = match symbol.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            // The low byte after the shift: the 8 bits just completed.
            bytes.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 §10.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ];

    /// The padded form of an unpadded encoding.
    fn padded(text: &str) -> String {
        let mut text = text.to_owned();
        while !text.len().is_multiple_of(8) {
            text.push('=');
        }
        text
    }

    #[test]
    fn base32_matches_rfc4648_vectors() {
        for (plain, encoded) in VECTORS {
            assert_eq!(encode(plain.as_bytes()), encoded, "encode {plain:?}");
            let spaced: String = encoded.chars().flat_map(|c| [c, ' ']).collect::<String>();
            for text in [
                encoded.to_owned(),
                padded(encoded),
                encoded.to_lowercase(),
                padded(encoded).to_lowercase(),
                spaced,
            ] {
                assert_eq!(
                    decode(&text).as_deref(),
                    Some(plain.as_bytes()),
                    "decode {text:?}"
                );
            }
        }
        assert_eq!(decode("1"), None);
    }

    #[test]
    fn decode_refuses_impossible_lengths_and_inner_padding() {
        for text in ["A", "ABC", "ABCDEF", "MY=A", "MZ XW!6"] {
            assert_eq!(decode(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_twenty_byte_secret_round_trips() {
        let secret: Vec<u8> = (0..20).map(|i| i * 13 + 1).collect();
        let text = encode(&secret);
        assert_eq!(text.len(), 32);
        assert_eq!(decode(&text), Some(secret));
    }
}
