//! Lowercase hexadecimal, the text form of keys and digests on the wire.
//!
//! The service's own codec (`local_transport` and the restoration plan)
//! takes an even number of lowercase digits and refuses everything else,
//! upper case included, so this one does the same. A general-purpose
//! hexadecimal crate would accept upper case.

/// The digits, by value.
const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// `bytes` in lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// `bytes` in lowercase hexadecimal into `out`, which must have two bytes
/// for each of them: for a secret, which no growable buffer may hold.
pub(crate) fn encode_hex_into(bytes: &[u8], out: &mut [u8]) {
    assert_eq!(out.len(), 2 * bytes.len());
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (byte, [high, low]) in bytes.iter().zip(pairs) {
        *high = DIGITS[usize::from(byte >> 4)];
        *low = DIGITS[usize::from(byte & 0x0f)];
    }
}

/// The value of one lowercase hexadecimal digit.
fn digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// The bytes of `text`, an even number of lowercase hexadecimal digits;
/// `None` for anything else (upper case included).
pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[high, low]| Some((digit(*high)? << 4) | digit(*low)?))
        .collect()
}

/// Decodes `digits`, exactly two lowercase hexadecimal digits for each
/// byte of `out`, into `out`, in place: each byte is stored once, where it
/// belongs, and no other copy is made, so a secret decoded into a wiped
/// array leaves no copy behind. `None` for digits of another length or
/// with a character that is not a lowercase hexadecimal digit; `out` may
/// then hold some decoded bytes, for its owner to wipe.
pub(crate) fn decode_hex_into(digits: &[u8], out: &mut [u8]) -> Option<()> {
    let (pairs, rest) = digits.as_chunks::<2>();
    if pairs.len() != out.len() || !rest.is_empty() {
        return None;
    }
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        *byte = (digit(*high)? << 4) | digit(*low)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_round_trips() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let text = encode_hex(&bytes);
        assert_eq!(text.len(), 512);
        assert!(text.bytes().all(|b| DIGITS.contains(&b)));
        assert_eq!(&text[..8], "00010203");
        assert_eq!(&text[504..], "fcfdfeff");
        assert_eq!(decode_hex(&text), Some(bytes));
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(decode_hex(""), Some(Vec::new()));
    }

    #[test]
    fn only_even_lowercase_digits_decode() {
        for text in [
            "0", "abc", "A0", "0A", "aF", "0g", "g0", " 0", "0 ", "0x00", "+1", "\u{e9}", "-0",
        ] {
            assert_eq!(decode_hex(text), None, "{text:?}");
        }
        assert_eq!(decode_hex("09af"), Some(vec![0x09, 0xaf]));
    }

    #[test]
    fn decode_into_takes_exactly_its_length_in_lowercase_digits() {
        let mut out = [0_u8; 2];
        assert_eq!(decode_hex_into(b"09af", &mut out), Some(()));
        assert_eq!(out, [0x09, 0xaf]);
        for digits in [
            &b""[..],
            b"09a",
            b"09afe",
            b"09af00",
            b"09AF",
            b"09ag",
            b"09a\n",
            b" 9af",
        ] {
            assert_eq!(decode_hex_into(digits, &mut [0_u8; 2]), None, "{digits:?}");
        }
        assert_eq!(decode_hex_into(b"", &mut []), Some(()));
    }
}
