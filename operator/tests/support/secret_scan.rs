//! A scan of bytes for secrets in the encodings a leak would take: raw,
//! lowercase and uppercase hexadecimal, and base64 (RFC 4648 sections 4
//! and 5: standard and URL-safe, padded and not). Shared by A64's tests:
//! `cli::a64` of the `operator` target (the request bytes the operator
//! sends) and `secrets` of the `recovery_offline` target (`#[path]`: the
//! dumped database, the chain's artifacts and the served binary's log).

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `bytes` in base64 with `alphabet`, padded with `=` when `pad`.
fn base64(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n =
            (chunk.iter().enumerate()).fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(alphabet[(n >> (18 - 6 * i) & 63) as usize]));
        }
        if pad {
            out.push_str(&"=="[..3 - chunk.len()]);
        }
    }
    out
}

/// Standard base64, padded or not (a PEM section's body), decoded;
/// characters of no alphabet (line breaks) are skipped.
pub fn decode_base64(text: &str) -> Vec<u8> {
    let values: Vec<u32> = (text.bytes())
        .filter_map(|c| STANDARD.iter().position(|a| *a == c))
        .map(|v| u32::try_from(v).unwrap())
        .collect();
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let n = (chunk.iter().enumerate()).fold(0u32, |n, (i, v)| n | v << (18 - 6 * i));
        for i in 0..chunk.len() - 1 {
            out.push(u8::try_from(n >> (16 - 8 * i) & 0xff).unwrap());
        }
    }
    out
}

/// Each encoding of `secret` the scan looks for: (its name, its bytes).
pub fn encodings(secret: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    vec![
        ("raw", secret.to_vec()),
        ("lowercase hex", hex.clone().into_bytes()),
        ("uppercase hex", hex.to_uppercase().into_bytes()),
        ("base64", base64(secret, STANDARD, true).into_bytes()),
        (
            "unpadded base64",
            base64(secret, STANDARD, false).into_bytes(),
        ),
        ("base64url", base64(secret, URL_SAFE, true).into_bytes()),
        (
            "unpadded base64url",
            base64(secret, URL_SAFE, false).into_bytes(),
        ),
    ]
}

/// Whether `haystack` holds `needle`.
pub fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Which of `secrets` (name, bytes) `bytes` holds, in which encoding:
/// "<name> as <encoding>" each.
pub fn found(bytes: &[u8], secrets: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, secret) in secrets {
        for (encoding, needle) in encodings(secret) {
            if holds(bytes, &needle) {
                found.push(format!("{name} as {encoding}"));
            }
        }
    }
    found
}

// The encodings are RFC 4648's (its section 10 vectors), so a wrong
// encoder fails here, not as a scan that finds nothing; the decoder
// inverts the encoder.
#[test]
fn the_scans_encodings_are_rfc_4648s() {
    for (input, standard) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(input.as_bytes(), STANDARD, true), standard);
        let unpadded = standard.trim_end_matches('=');
        assert_eq!(base64(input.as_bytes(), STANDARD, false), unpadded);
        assert_eq!(decode_base64(standard), input.as_bytes());
        assert_eq!(decode_base64(unpadded), input.as_bytes());
    }
    assert_eq!(base64(&[0xfb, 0xff], STANDARD, true), "+/8=");
    assert_eq!(base64(&[0xfb, 0xff], URL_SAFE, false), "-_8");
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(decode_base64(&base64(&all, STANDARD, true)), all);
}
