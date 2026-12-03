//! The wire format of the forwarder: RFC 5425 octet-counted framing of RFC
//! 5424 messages that carry the IR-056 envelope and hash (D6 proposal,
//! "Wire format").

use std::fmt;

use crate::persistence::registry::AuditEvent;

/// The largest frame the forwarder sends, in bytes, the octet count and
/// its space included: 8 KiB, the message size RFC 5425 says a receiver
/// SHOULD accept. A larger frame is never truncated: the forwarder stalls
/// before its event.
pub(super) const MAX_FRAME: usize = 8 * 1024;

/// The fixed part of every message before its timestamp: PRI 110
/// (facility 13, log audit; severity 6, informational) and version 1.
const PRI_VERSION: &str = "<110>1 ";

/// The fixed part after the timestamp: HOSTNAME `-`, APP-NAME `skyoauth`,
/// PROCID `-`, MSGID `audit` and STRUCTURED-DATA `-`, each after one space,
/// and the space before MSG.
const AFTER_TIMESTAMP: &str = " - skyoauth - audit - ";

/// Why an event cannot be framed. Either way the forwarder stalls before
/// the event and alerts with its `sequence` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The envelope cannot encode the event (a year outside `0000` to
    /// `9999`, or a number above `2^53 - 1`).
    Unencodable,
    /// The frame would exceed 8 KiB.
    TooLarge,
}

impl FrameError {
    /// The reason's name, for logs and alerts: `unencodable` or
    /// `frame_too_large`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unencodable => "unencodable",
            Self::TooLarge => "frame_too_large",
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lowercase hex of `bytes`.
pub(super) fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The MSG of an event: the envelope's canonical JSON (RFC 8785) with
/// `hash` and `prev_hash` appended as its last two members, in that order,
/// as lowercase hex strings (`prev_hash` `null` for the first event).
/// Dropping those two members and re-canonicalizing gives the envelope
/// back, byte for byte.
fn message(event: &AuditEvent) -> Result<String, FrameError> {
    let envelope = event.envelope().map_err(|_| FrameError::Unencodable)?;
    // The envelope is a JSON object: it ends with its closing brace.
    let Some(members) = envelope.strip_suffix('}') else {
        return Err(FrameError::Unencodable);
    };
    let mut out = String::with_capacity(envelope.len() + 160);
    out.push_str(members);
    out.push_str(",\"hash\":\"");
    out.push_str(&hex(&event.hash));
    out.push_str("\",\"prev_hash\":");
    match &event.prev_hash {
        Some(prev_hash) => {
            out.push('"');
            out.push_str(&hex(prev_hash));
            out.push('"');
        }
        None => out.push_str("null"),
    }
    out.push('}');
    Ok(out)
}

/// The RFC 5425 frame of `event`: `MSG-LEN SP SYSLOG-MSG`, where
/// SYSLOG-MSG is the RFC 5424 message
/// `<110>1 TIMESTAMP - skyoauth - audit - MSG`, TIMESTAMP the event's own
/// time (RFC 3339 in UTC, six fractional digits) and MSG one JSON object in
/// UTF-8 without a byte order mark (MSG-ANY; see [`message`]). The event's
/// `hash` is the one it carries: the reader recomputed it from the stored
/// row with the chain's own code.
pub(super) fn frame(event: &AuditEvent) -> Result<Vec<u8>, FrameError> {
    let timestamp = event
        .rfc3339_timestamp()
        .map_err(|_| FrameError::Unencodable)?;
    let message = message(event)?;
    let mut syslog = String::with_capacity(
        PRI_VERSION.len() + timestamp.len() + AFTER_TIMESTAMP.len() + message.len(),
    );
    syslog.push_str(PRI_VERSION);
    syslog.push_str(&timestamp);
    syslog.push_str(AFTER_TIMESTAMP);
    syslog.push_str(&message);
    let frame = format!("{} {syslog}", syslog.len()).into_bytes();
    if frame.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::persistence::registry::{AuditActor, MAX_ENVELOPE_INTEGER};

    /// An event at `2026-11-21T09:30:00.123456Z` with its real hash.
    fn event(sequence: i64, prev_hash: Option<[u8; 32]>, outcome: &str) -> AuditEvent {
        let mut event = AuditEvent {
            id: "aud_1".into(),
            tenant_id: None,
            sequence,
            prev_hash,
            timestamp: UNIX_EPOCH + Duration::from_micros(1_795_253_400_123_456),
            actor: AuditActor::Operator("adm_1".into()),
            action: "tenant.create".into(),
            object_id: "ten_a".into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: outcome.into(),
            hash: [0; 32],
        };
        event.hash = event.compute_hash().unwrap();
        event
    }

    /// The frame's octet count and message.
    fn split(frame: &[u8]) -> (usize, &str) {
        let text = std::str::from_utf8(frame).unwrap();
        let (count, message) = text.split_once(' ').unwrap();
        (count.parse().unwrap(), message)
    }

    #[test]
    fn the_first_event_frames_with_a_null_prev_hash() {
        let event = event(1, None, "success");
        let frame = frame(&event).unwrap();
        let (count, message) = split(&frame);
        assert_eq!(count, message.len());
        let hash = hex(&event.hash);
        let expected = format!(
            "<110>1 2026-11-21T09:30:00.123456Z - skyoauth - audit - \
             {{\"action\":\"tenant.create\",\"actor\":{{\"id\":\"adm_1\",\"type\":\"operator\"}},\
             \"id\":\"aud_1\",\"new_revision\":1,\"object_id\":\"ten_a\",\"outcome\":\"success\",\
             \"previous_revision\":null,\"sequence\":1,\"tenant_id\":null,\
             \"timestamp\":\"2026-11-21T09:30:00.123456Z\",\"hash\":\"{hash}\",\"prev_hash\":null}}"
        );
        assert_eq!(message, expected);
        assert!(!frame.starts_with(&[0xef, 0xbb, 0xbf]));
        assert!(
            !message
                .as_bytes()
                .windows(3)
                .any(|w| w == [0xef, 0xbb, 0xbf])
        );
    }

    /// What a receiver does (proposal, "Wire format"): parse MSG, drop
    /// `hash` and `prev_hash`, re-canonicalize and hash with the previous
    /// event's hash.
    #[test]
    fn a_receiver_recomputes_the_hash_and_the_link_from_the_frames() {
        let first = event(1, None, "success");
        let second = event(2, Some(first.hash), "a \"quoted\"\noutcome \u{20ac}");
        let mut previous: Option<[u8; 32]> = None;
        for event in [&first, &second] {
            let frame = frame(event).unwrap();
            let (count, message) = split(&frame);
            // The octet count counts bytes, not characters (the second
            // event's euro sign is three bytes).
            assert_eq!(count, message.len());
            let json = message.split_once(" - audit - ").unwrap().1;
            let mut object: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(json).unwrap();
            assert_eq!(object.len(), 12);
            let hash = object.remove("hash").unwrap();
            let prev_hash = object.remove("prev_hash").unwrap();
            assert_eq!(
                prev_hash,
                previous.map_or(serde_json::Value::Null, |h| hex(&h).into())
            );
            // The rest is the envelope: its canonical text is the prefix
            // of the message's JSON.
            let envelope = event.envelope().unwrap();
            assert!(json.starts_with(&envelope[..envelope.len() - 1]));
            assert_eq!(
                serde_json::Value::Object(object),
                serde_json::from_str::<serde_json::Value>(&envelope).unwrap()
            );
            let mut hasher = Sha256::new();
            hasher.update(b"skyoauth.audit.v1\0");
            if let Some(previous) = previous {
                hasher.update(previous);
            }
            hasher.update(envelope.as_bytes());
            let computed: [u8; 32] = hasher.finalize().into();
            assert_eq!(hash, serde_json::Value::from(hex(&computed)));
            assert_eq!(computed, event.hash);
            previous = Some(computed);
        }
    }

    #[test]
    fn the_frame_carries_the_hash_it_was_given() {
        // The forwarder computes no hash of its own: the frame holds the
        // event's `hash` as read.
        let mut event = event(1, None, "success");
        event.hash = [0xab; 32];
        let frame = frame(&event).unwrap();
        let text = String::from_utf8(frame).unwrap();
        assert!(text.contains(&format!("\"hash\":\"{}\"", "ab".repeat(32))));
    }

    #[test]
    fn a_frame_is_at_most_8_kib_and_never_truncated() {
        let base = frame(&event(1, None, "")).unwrap().len();
        // The count grows from three to four digits on the way, so start
        // below the limit and add one byte at a time.
        let mut fits = MAX_FRAME - base - 4;
        while frame(&event(1, None, &"x".repeat(fits + 1))).is_ok() {
            fits += 1;
        }
        let largest = frame(&event(1, None, &"x".repeat(fits))).unwrap();
        assert_eq!(largest.len(), MAX_FRAME);
        assert_eq!(
            frame(&event(1, None, &"x".repeat(fits + 1))),
            Err(FrameError::TooLarge)
        );
        assert_eq!(
            frame(&event(1, None, &"x".repeat(20_000))),
            Err(FrameError::TooLarge)
        );
    }

    #[test]
    fn an_unencodable_event_has_no_frame() {
        let mut far = event(1, None, "success");
        far.timestamp = UNIX_EPOCH + Duration::from_secs(253_402_300_800);
        assert_eq!(frame(&far), Err(FrameError::Unencodable));
        let mut large = event(1, None, "success");
        large.sequence = MAX_ENVELOPE_INTEGER + 1;
        assert_eq!(frame(&large), Err(FrameError::Unencodable));
        let mut early = event(1, None, "success");
        early.timestamp = SystemTime::UNIX_EPOCH - Duration::from_secs(62_167_219_201);
        assert_eq!(frame(&early), Err(FrameError::Unencodable));
        assert_eq!(FrameError::Unencodable.to_string(), "unencodable");
        assert_eq!(FrameError::TooLarge.to_string(), "frame_too_large");
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex(&[0x00, 0x0f, 0xab, 0xff]), "000fabff");
    }
}
