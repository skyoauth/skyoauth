//! PEM (RFC 7468), read strictly and by hand, for the client's credential
//! files (`docs/proposals/operator-cli-remote.md`, "Client credential and
//! key loading", step 3): sections of `-----BEGIN <label>-----`, base64
//! lines and `-----END <label>-----`, and no other text, not even an empty
//! line. Lines end with LF or CRLF; the last may have no ending.
//!
//! The base64 (standard alphabet, padded, canonical: the unused bits of the
//! last group are zero) is decoded straight into the caller's buffer, a
//! group of four symbols at a time, with no other buffer in between, so a
//! private key's decoding leaves no copy the caller cannot wipe but the
//! four-symbol group (itself wiped on drop) and the registers and stack
//! temporaries of the decoding. An error carries no byte of the input: it
//! is the kind of the failure only.

use zeroize::Zeroizing;

/// The start of a section's first line.
const BEGIN: &[u8] = b"-----BEGIN ";

/// The start of a section's last line.
const END: &[u8] = b"-----END ";

/// The end of a section's first and last lines.
const DASHES: &[u8] = b"-----";

/// Why a text is not the PEM it must be. Carries no byte of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PemError {
    /// Text outside a section, an empty line, a line that begins with
    /// dashes inside a section but does not end it, or a section that is
    /// not closed.
    Framing,
    /// A section's body is not canonical padded base64 of at least one
    /// byte, or does not fit the caller's buffer.
    Base64,
}

/// A section: its label and its body (the base64 lines, with their
/// endings), both borrowed from the text.
pub(crate) struct Section<'a> {
    pub(crate) label: &'a [u8],
    pub(crate) body: &'a [u8],
}

/// The lines of `text`, each without its ending (LF or CRLF); a final
/// ending is not followed by an empty line.
fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    text.split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

/// How many lines of `text` begin with `-----BEGIN `, counted on every line,
/// a section's body included: the client counts the sections itself rather
/// than trust a parser that skips what it does not know (step 3).
pub(crate) fn begin_lines(text: &[u8]) -> usize {
    if text.is_empty() {
        return 0;
    }
    lines(text).filter(|line| line.starts_with(BEGIN)).count()
}

/// The label of a section's first line, `-----BEGIN <label>-----`.
fn begin_label(line: &[u8]) -> Option<&[u8]> {
    label(line.strip_prefix(BEGIN)?.strip_suffix(DASHES)?)
}

/// The label of a section's last line, `-----END <label>-----`.
fn end_label(line: &[u8]) -> Option<&[u8]> {
    label(line.strip_prefix(END)?.strip_suffix(DASHES)?)
}

/// `text` when it is a label: one or more upper-case letters, digits and
/// inner single spaces.
fn label(text: &[u8]) -> Option<&[u8]> {
    let valid = !text.is_empty()
        && text
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b' ')
        && text.first() != Some(&b' ')
        && text.last() != Some(&b' ')
        && !text.windows(2).any(|pair| pair == b"  ");
    valid.then_some(text)
}

/// The sections of `text`, in order: none for an empty text.
///
/// # Errors
///
/// [`PemError::Framing`] for any text outside a section, an empty line, or
/// a section that is not closed by the `END` line of its own label.
pub(crate) fn sections(text: &[u8]) -> Result<Vec<Section<'_>>, PemError> {
    let mut sections = Vec::new();
    // The open section: its label and where its body starts.
    let mut open: Option<(&[u8], usize)> = None;
    let mut at = 0;
    while at < text.len() {
        let end = text[at..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(text.len(), |offset| at + offset);
        let line = &text[at..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let next = if end == text.len() { end } else { end + 1 };
        match open {
            None => open = Some((begin_label(line).ok_or(PemError::Framing)?, next)),
            Some((label, body)) if line.starts_with(DASHES) => {
                if end_label(line) != Some(label) {
                    return Err(PemError::Framing);
                }
                sections.push(Section {
                    label,
                    body: &text[body..at],
                });
                open = None;
            }
            Some(_) => {}
        }
        at = next;
    }
    if open.is_some() {
        return Err(PemError::Framing);
    }
    Ok(sections)
}

/// The value of a base64 symbol of the standard alphabet.
const fn sextet(symbol: u8) -> Option<u8> {
    match symbol {
        b'A'..=b'Z' => Some(symbol - b'A'),
        b'a'..=b'z' => Some(symbol - b'a' + 26),
        b'0'..=b'9' => Some(symbol - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes one group of four symbols into the start of `out`: the number
/// of bytes written (1 or 2 for a padded group, else 3), or `None` when the
/// group is not canonical base64 or `out` is too short.
fn decode_group(group: &[u8; 4], out: &mut [u8]) -> Option<usize> {
    let first = sextet(group[0])?;
    let second = sextet(group[1])?;
    let length = match (group[2], group[3]) {
        (b'=', b'=') => 1,
        (_, b'=') => 2,
        _ => 3,
    };
    let out = out.get_mut(..length)?;
    out[0] = (first << 2) | (second >> 4);
    match length {
        1 => (second & 0x0f == 0).then_some(1),
        2 => {
            let third = sextet(group[2])?;
            out[1] = (second << 4) | (third >> 2);
            (third & 0x03 == 0).then_some(2)
        }
        _ => {
            let third = sextet(group[2])?;
            let fourth = sextet(group[3])?;
            out[1] = (second << 4) | (third >> 2);
            out[2] = (third << 6) | fourth;
            Some(3)
        }
    }
}

/// Decodes a section's `body` into the start of `out`, and returns the
/// number of bytes written.
///
/// # Errors
///
/// [`PemError::Base64`] for an empty line, a symbol outside the alphabet
/// (a space included), padding anywhere but at the end, a symbol count that
/// is not a multiple of four, non-zero unused bits, no byte at all, or more
/// bytes than `out` holds. `out` may then hold part of the bytes.
pub(crate) fn decode(body: &[u8], out: &mut [u8]) -> Result<usize, PemError> {
    let mut group = Zeroizing::new([0_u8; 4]);
    let mut filled = 0;
    let mut written = 0;
    let mut padded = false;
    if body.is_empty() {
        return Err(PemError::Base64);
    }
    for line in lines(body) {
        if line.is_empty() {
            return Err(PemError::Base64);
        }
        for symbol in line {
            if padded {
                return Err(PemError::Base64);
            }
            group[filled] = *symbol;
            filled += 1;
            if filled == 4 {
                let room = out.get_mut(written..).ok_or(PemError::Base64)?;
                written += decode_group(&group, room).ok_or(PemError::Base64)?;
                padded = group[3] == b'=';
                filled = 0;
            }
        }
    }
    if filled != 0 || written == 0 {
        return Err(PemError::Base64);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(body: &str) -> Result<Vec<u8>, PemError> {
        let mut out = [0_u8; 64];
        let length = decode(body.as_bytes(), &mut out)?;
        Ok(out[..length].to_vec())
    }

    // Mutants: each padding branch, the canonical-bits checks, the
    // alphabet's ranges, the "nothing after padding" rule.
    #[test]
    fn base64_is_decoded_strictly() {
        for (body, bytes) in [
            ("TQ==\n", &b"M"[..]),
            ("TWE=\n", b"Ma"),
            ("TWFu\n", b"Man"),
            ("TWFu\r\nTWE=\r\n", b"ManMa"),
            ("TW\nFu\n", b"Man"),
            ("AAEC\n", &[0, 1, 2]),
            ("+/+/\n", &[0xfb, 0xff, 0xbf]),
            (
                "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=",
                b"abcdefghijklmnopqrstuvwxyz",
            ),
            ("QUJDWFla\n", b"ABCXYZ"),
            ("MDEyMzQ1Njc4OQ==\n", b"0123456789"),
        ] {
            assert_eq!(decoded(body), Ok(bytes.to_vec()), "{body:?}");
        }
        for body in [
            "",
            "\n",
            "TQ\n",
            "TQ=\n",
            "TR==\n",
            "TWF=\n",
            "TQ==TQ==\n",
            "TQ==\nTQ==\n",
            "T===\n",
            "=Q==\n",
            "TW=u\n",
            "TWFu\n\nTWFu\n",
            "TW Fu\n",
            " TWFu\n",
            "TWFu \n",
            "TWFu\t\n",
            "TW-u\n",
            "TW_u\n",
            "TWFu\r\r\n",
            "TWFuTQ",
        ] {
            assert_eq!(decoded(body), Err(PemError::Base64), "{body:?}");
        }
        // Exactly the bytes `out` holds, and not one more.
        let mut out = [0_u8; 3];
        assert_eq!(decode(b"TWFu", &mut out), Ok(3));
        assert_eq!(decode(b"TWFuTQ==", &mut out), Err(PemError::Base64));
        let mut two = [0_u8; 2];
        assert_eq!(decode(b"TWFu", &mut two), Err(PemError::Base64));
        assert_eq!(decode(b"TWE=", &mut two), Ok(2));
    }

    fn labels(text: &str) -> Result<Vec<(String, String)>, PemError> {
        Ok(sections(text.as_bytes())?
            .iter()
            .map(|section| {
                (
                    String::from_utf8(section.label.to_vec()).unwrap(),
                    String::from_utf8(section.body.to_vec()).unwrap(),
                )
            })
            .collect())
    }

    // Mutants: text outside a section taken; an unclosed section taken; an
    // END of another label taken; the CR of CRLF kept.
    #[test]
    fn sections_are_framed_strictly() {
        let one = "-----BEGIN PRIVATE KEY-----\nTWFu\n-----END PRIVATE KEY-----\n";
        assert_eq!(
            labels(one),
            Ok(vec![("PRIVATE KEY".into(), "TWFu\n".into())])
        );
        assert_eq!(
            labels(one.trim_end()),
            Ok(vec![("PRIVATE KEY".into(), "TWFu\n".into())])
        );
        assert_eq!(
            labels(
                "-----BEGIN A-----\r\nTWFu\r\n-----END A-----\r\n-----BEGIN B 2-----\nTQ==\n-----END B 2-----"
            ),
            Ok(vec![
                ("A".into(), "TWFu\r\n".into()),
                ("B 2".into(), "TQ==\n".into())
            ])
        );
        assert_eq!(labels(""), Ok(Vec::new()));
        for text in [
            "\n",
            "x\n-----BEGIN A-----\nTWFu\n-----END A-----\n",
            "-----BEGIN A-----\nTWFu\n-----END A-----\nx\n",
            "-----BEGIN A-----\nTWFu\n-----END A-----\n\n",
            "\n-----BEGIN A-----\nTWFu\n-----END A-----\n",
            "-----BEGIN A-----\nTWFu\n-----END A-----\n\n-----BEGIN A-----\nTWFu\n-----END A-----\n",
            "-----BEGIN A-----\nTWFu\n",
            "-----BEGIN A-----\nTWFu\n-----END B-----\n",
            "-----BEGIN A-----\nTWFu\n-----BEGIN A-----\nTWFu\n-----END A-----\n",
            "-----BEGIN A-----\nTWFu\n-----END A----- \n",
            " -----BEGIN A-----\nTWFu\n-----END A-----\n",
            "-----BEGIN a-----\nTWFu\n-----END a-----\n",
            "-----BEGIN -----\nTWFu\n-----END -----\n",
            "-----BEGIN  A-----\nTWFu\n-----END  A-----\n",
            "-----BEGIN A-----x\nTWFu\n-----END A-----\n",
        ] {
            assert!(labels(text).is_err(), "{text:?}");
        }
    }

    // Mutant: `begin_lines` counting sections, or lines outside sections
    // only.
    #[test]
    fn every_begin_line_is_counted() {
        assert_eq!(begin_lines(b""), 0);
        assert_eq!(
            begin_lines(b"-----BEGIN A-----\nTWFu\n-----END A-----\n"),
            1
        );
        assert_eq!(
            begin_lines(b"-----BEGIN A-----\n-----BEGIN B-----\n-----END A-----\n"),
            2
        );
        assert_eq!(begin_lines(b"x\n-----BEGIN A-----\n-----BEGIN A-----"), 2);
    }
}
