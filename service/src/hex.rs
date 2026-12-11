//! Lowercase hexadecimal, the one encoder of the crate's answers: the local
//! transport's wire (`local_transport::wire`, Unix only) and the admin
//! router's policy object (`admin_http::objects`) both write bytes with it,
//! so the two transports write one format.

/// `bytes` in lowercase hexadecimal, two digits a byte.
pub(crate) fn lowercase(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::lowercase;

    #[test]
    fn each_byte_is_two_lowercase_digits() {
        assert_eq!(lowercase(&[]), "");
        assert_eq!(lowercase(&[0x00, 0x0f, 0x9f, 0xa0, 0xff]), "000f9fa0ff");
        let all: Vec<u8> = (0..=255).collect();
        let text = lowercase(&all);
        assert_eq!(text.len(), 512);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        for (index, byte) in all.iter().enumerate() {
            assert_eq!(&text[2 * index..2 * index + 2], format!("{byte:02x}"));
        }
    }
}
