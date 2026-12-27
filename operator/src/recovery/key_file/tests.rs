//! The key file's and the public key file's text: the one accepted layout
//! of each, and every refusal, by class.

use super::*;
use crate::{recovery::MAX_KEY_FILE_BYTES, text::encode_hex};

const SEED: [u8; 32] = *b"skyoauth key file test seed 32b!";
const SCALAR: [u8; 48] = *b"skyoauth key file test p384 scalar of 48 bytes!!";

/// The P-384 group order `n`, big-endian, in lowercase hexadecimal.
const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

/// The key file of `seed` and `scalar`, given as digits.
fn key_text(seed: &str, scalar: &str) -> Vec<u8> {
    format!("{KEY_FILE_HEADER}\n{seed}\n{scalar}\n").into_bytes()
}

fn valid() -> Vec<u8> {
    key_text(&encode_hex(&SEED), &encode_hex(&SCALAR))
}

fn expected_key() -> PairPublicKey {
    let (mut seed, mut scalar) = (SEED, SCALAR);
    PairSigner::from_seeds(&mut seed, &mut scalar)
        .unwrap()
        .public_key()
        .clone()
}

fn refusal(bytes: &[u8]) -> KeyTextError {
    parse_key_file(bytes).map(|_| ()).unwrap_err()
}

#[test]
fn the_200_byte_layout_gives_the_pair_of_its_secrets() {
    let text = valid();
    assert_eq!(text.len(), 200);
    assert_eq!([text[37], text[102], text[199]], [b'\n', b'\n', b'\n']);
    let signer = parse_key_file(&text).unwrap();
    assert_eq!(*signer.public_key(), expected_key());
}

#[test]
fn every_other_layout_is_not_a_recovery_key() {
    let text = valid();
    let seed = encode_hex(&SEED);
    let scalar = encode_hex(&SCALAR);
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("no final newline", text[..199].to_vec()),
        ("an extra final newline", [&text[..], b"\n"].concat()),
        ("a trailing byte", [&text[..], b" "].concat()),
        ("a leading newline", [b"\n", &text[..]].concat()),
        (
            "crlf after the seed",
            format!("{KEY_FILE_HEADER}\n{seed}\r\n{scalar}\n").into_bytes(),
        ),
        (
            "a byte order mark",
            [&b"\xef\xbb\xbf"[..], &text[..]].concat(),
        ),
        (
            "uppercase seed",
            key_text(&seed.to_ascii_uppercase(), &scalar),
        ),
        (
            "uppercase scalar",
            key_text(&seed, &scalar.to_ascii_uppercase()),
        ),
        ("a short seed", key_text(&seed[..62], &scalar)),
        ("a long seed", key_text(&format!("{seed}00"), &scalar)),
        ("a short scalar", key_text(&seed, &scalar[..94])),
        ("a long scalar", key_text(&seed, &format!("{scalar}00"))),
        (
            "a short seed, a long scalar",
            key_text(&seed[..62], &format!("{scalar}00")),
        ),
        ("no newline between the fields", {
            format!("{KEY_FILE_HEADER}\n{seed}{scalar}\n\n").into_bytes()
        }),
        (
            "another header",
            [b"skyoauth-recovery-public-key-v1 mldsa87+p384", &text[37..]].concat(),
        ),
        ("a seed file", format!("{seed}\n").into_bytes()),
        ("the header in upper case", text.to_ascii_uppercase()),
        // Text that starts with the header is this version, so a `\r` or a
        // space after it is a layout error, not another version.
        (
            "crlf after the header",
            [&text[..37], b"\r", &text[37..]].concat(),
        ),
        (
            "crlf throughout",
            format!("{KEY_FILE_HEADER}\r\n{seed}\r\n{scalar}\r\n").into_bytes(),
        ),
        (
            "a space after the header",
            [&text[..37], b" ", &text[37..]].concat(),
        ),
        ("the header's newline replaced", {
            let mut joined = text.clone();
            joined[37] = b' ';
            joined
        }),
        ("the header alone", text[..37].to_vec()),
        ("the header and its newline", text[..38].to_vec()),
        ("256 bytes", [&text[..], &[b'0'; 56][..]].concat()),
        ("257 bytes", [&text[..], &[b'0'; 57][..]].concat()),
    ];
    for (at, byte) in [(40, b'g'), (40, b' '), (150, b'x'), (150, 0), (198, 0xc3)] {
        let mut changed = text.clone();
        changed[at] = byte;
        cases.push(("a non-hex byte", changed));
    }
    for (at, byte) in [
        (102, b'0'),
        (102, b' '),
        (199, b'0'),
        (60, b'\n'),
        (150, b'\n'),
    ] {
        let mut changed = text.clone();
        changed[at] = byte;
        cases.push(("a newline moved", changed));
    }
    for (what, bytes) in &cases {
        assert_eq!(refusal(bytes), KeyTextError::NotRecoveryKey, "{what}");
    }
    assert_eq!(MAX_KEY_FILE_BYTES, 256);
}

#[test]
fn the_version_prefix_without_the_header_is_another_version() {
    let text = valid();
    for header in [
        "skyoauth-recovery-key-v2 mldsa87+p384",
        "skyoauth-recovery-key-v1 ed25519",
        "skyoauth-recovery-key-v1 mldsa87+p38",
        "skyoauth-recovery-key-v1 mldsa87+p385",
        "skyoauth-recovery-key-v10 mldsa87+p384",
        "skyoauth-recovery-key-v",
    ] {
        let bytes = [header.as_bytes(), &text[37..]].concat();
        assert_eq!(refusal(&bytes), KeyTextError::UnknownVersion, "{header}");
        // And alone, with no newline: a cut header too.
        assert_eq!(
            refusal(header.as_bytes()),
            KeyTextError::UnknownVersion,
            "{header}"
        );
    }
    // Every cut of the header that keeps the prefix is another version;
    // a cut of the prefix is not a recovery key file.
    for cut in 0..KEY_FILE_HEADER.len() {
        let expected = if cut >= KEY_FILE_VERSION_PREFIX.len() {
            KeyTextError::UnknownVersion
        } else {
            KeyTextError::NotRecoveryKey
        };
        assert_eq!(refusal(&text[..cut]), expected, "{cut}");
    }
    // The header itself, whatever follows it, is this version.
    assert_eq!(refusal(&text[..37]), KeyTextError::NotRecoveryKey);
}

#[test]
fn a_scalar_the_provider_refuses_is_a_key_that_is_not_valid() {
    let seed = encode_hex(&SEED);
    let mut above = decode_hex(P384_N).unwrap();
    above[47] += 1;
    for scalar in [
        "0".repeat(96),
        P384_N.to_owned(),
        encode_hex(&above),
        "f".repeat(96),
    ] {
        assert_eq!(
            refusal(&key_text(&seed, &scalar)),
            KeyTextError::KeyNotValid,
            "{scalar}"
        );
    }
    let mut below = decode_hex(P384_N).unwrap();
    below[47] -= 1;
    assert!(parse_key_file(&key_text(&seed, &encode_hex(&below))).is_ok());
}

#[test]
fn the_public_key_file_takes_its_one_layout() {
    let key = expected_key();
    let text = format!("{PUBLIC_KEY_FILE_HEADER}\n{}\n", key.to_hex()).into_bytes();
    assert_eq!(text.len(), 5436);
    assert_eq!(parse_public_key_file(&text).unwrap(), key);

    let digits = key.to_hex();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("no final newline", text[..5435].to_vec()),
        ("an extra newline", [&text[..], b"\n"].concat()),
        (
            "crlf",
            format!("{PUBLIC_KEY_FILE_HEADER}\r\n{digits}\r\n").into_bytes(),
        ),
        (
            "uppercase",
            format!(
                "{PUBLIC_KEY_FILE_HEADER}\n{}\n",
                digits.to_ascii_uppercase()
            )
            .into_bytes(),
        ),
        (
            "short",
            format!("{PUBLIC_KEY_FILE_HEADER}\n{}\n", &digits[..5388]).into_bytes(),
        ),
        (
            "long",
            format!("{PUBLIC_KEY_FILE_HEADER}\n{digits}00\n").into_bytes(),
        ),
        (
            "the secret key header",
            format!("{KEY_FILE_HEADER}\n{digits}\n").into_bytes(),
        ),
        (
            "a later version",
            format!("skyoauth-recovery-public-key-v2 mldsa87+p384\n{digits}\n").into_bytes(),
        ),
        ("bare digits", format!("{digits}\n").into_bytes()),
        (
            "a byte order mark",
            [&b"\xef\xbb\xbf"[..], &text[..]].concat(),
        ),
    ];
    for (at, byte) in [(45, b'g'), (3000, 0xff), (5434, b'\n'), (44, b' ')] {
        let mut changed = text.clone();
        changed[at] = byte;
        cases.push(("a byte changed", changed));
    }
    for (what, bytes) in &cases {
        assert_eq!(
            parse_public_key_file(bytes).unwrap_err(),
            PublicKeyTextError::NotPublicKey,
            "{what}"
        );
    }
    // The layout is right, the key is not.
    let mut weak = key.as_bytes().to_vec();
    weak[36..2596].fill(0);
    let weak_text = format!("{PUBLIC_KEY_FILE_HEADER}\n{}\n", encode_hex(&weak)).into_bytes();
    assert_eq!(
        parse_public_key_file(&weak_text).unwrap_err(),
        PublicKeyTextError::Key(PairKeyError::WeakKey)
    );
    let mut version = text.clone();
    version[46] = b'2';
    assert_eq!(
        parse_public_key_file(&version).unwrap_err(),
        PublicKeyTextError::Key(PairKeyError::Version)
    );
}

#[test]
fn no_refusal_shows_a_byte_of_the_file() {
    let seed = encode_hex(&SEED);
    let mut shown = Vec::new();
    for error in [
        KeyTextError::UnknownVersion,
        KeyTextError::NotRecoveryKey,
        KeyTextError::KeyNotValid,
    ] {
        shown.extend([format!("{error:?}"), error.to_string()]);
    }
    for error in [
        PublicKeyTextError::NotPublicKey,
        PublicKeyTextError::Key(PairKeyError::P384Point),
    ] {
        shown.extend([format!("{error:?}"), error.to_string()]);
    }
    assert_eq!(
        KeyTextError::UnknownVersion.to_string(),
        "unknown key file version"
    );
    assert_eq!(
        KeyTextError::NotRecoveryKey.to_string(),
        "the file is not a recovery key file"
    );
    assert_eq!(
        KeyTextError::KeyNotValid.to_string(),
        "the key is not valid"
    );
    for text in &shown {
        assert!(!text.contains(&seed[..16]), "{text}");
        assert!(!text.contains("200") && !text.contains("37"), "{text}");
    }
}
