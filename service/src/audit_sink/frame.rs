//! The wire format of the forwarder: RFC 5425 octet-counted framing of RFC
//! 5424 messages that carry the IR-056 envelope and hash (D6 proposal,
//! "Wire format").

use std::{fmt, time::SystemTime};

use crate::persistence::registry::{AuditEvent, rfc3339_utc};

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

/// As [`AFTER_TIMESTAMP`], for a heartbeat: MSGID `heartbeat` (D6d).
const AFTER_HEARTBEAT_TIMESTAMP: &str = " - skyoauth - heartbeat - ";

/// As [`AFTER_TIMESTAMP`], for a signature issuance record: MSGID
/// `issuance` (`docs/proposals/issuance-log.md`, "Delivery and tamper
/// detection").
const AFTER_ISSUANCE_TIMESTAMP: &str = " - skyoauth - issuance - ";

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
pub(crate) fn hex(bytes: &[u8]) -> String {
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
    let frame = syslog_frame(&timestamp, AFTER_TIMESTAMP, &message(event)?);
    if frame.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    Ok(frame)
}

/// `MSG-LEN SP SYSLOG-MSG` of the message `<110>1 TIMESTAMP` `after`
/// `MSG`.
fn syslog_frame(timestamp: &str, after: &str, message: &str) -> Vec<u8> {
    let mut syslog =
        String::with_capacity(PRI_VERSION.len() + timestamp.len() + after.len() + message.len());
    syslog.push_str(PRI_VERSION);
    syslog.push_str(timestamp);
    syslog.push_str(after);
    syslog.push_str(message);
    format!("{} {syslog}", syslog.len()).into_bytes()
}

/// The RFC 5425 frame of a heartbeat (D6d): the RFC 5424 message
/// `<110>1 TIMESTAMP - skyoauth - heartbeat - MSG`, TIMESTAMP `now` as the
/// event frames write a time (`-`, the NILVALUE, for a clock outside the
/// years `0000` to `9999`), MSG the canonical JSON (RFC 8785)
/// `{"head_hash":...,"head_sequence":N}` of the audit chain head:
/// `head_hash` lowercase hex, `null` at sequence 0. It is never larger
/// than about 200 bytes.
pub(super) fn heartbeat(
    head_sequence: i64,
    head_hash: Option<&[u8; 32]>,
    now: SystemTime,
) -> Vec<u8> {
    let timestamp = rfc3339_utc(now).unwrap_or_else(|_| "-".to_owned());
    let hash = head_hash.map_or_else(|| "null".to_owned(), |hash| format!("\"{}\"", hex(hash)));
    let message = format!("{{\"head_hash\":{hash},\"head_sequence\":{head_sequence}}}");
    syslog_frame(&timestamp, AFTER_HEARTBEAT_TIMESTAMP, &message)
}

/// The RFC 5425 frame of one signature issuance record sent with its seal
/// event (`docs/proposals/issuance-log.md`, "Delivery and tamper
/// detection"): the RFC 5424 message
/// `<110>1 TIMESTAMP - skyoauth - issuance - MSG`, TIMESTAMP the record's
/// `issued_at` as the event frames write a time (inferred: a record's own
/// time, as an event's), and MSG the canonical JSON (RFC 8785)
/// `{"batch_size":N,"record":R,"seal_sequence":S}`: `R` the record's
/// canonical JSON (`record`, which the caller gives canonical), `S` the
/// `sequence` of the `issuance_record.seal` event that sealed it and `N`
/// the number of records sent with that event, at most a seal's 100.
///
/// # Errors
///
/// [`FrameError::Unencodable`] for an `issued_at` outside the years `0000`
/// to `9999`, or a sequence or batch size outside `1` to `2^53 - 1`;
/// [`FrameError::TooLarge`] for a frame above 8 KiB.
pub(crate) fn issuance_frame(
    record: &str,
    issued_at: SystemTime,
    seal_sequence: i64,
    batch_size: i64,
) -> Result<Vec<u8>, FrameError> {
    let timestamp = rfc3339_utc(issued_at).map_err(|_| FrameError::Unencodable)?;
    let range = 1..=crate::persistence::registry::MAX_ENVELOPE_INTEGER;
    if !range.contains(&seal_sequence) || !range.contains(&batch_size) {
        return Err(FrameError::Unencodable);
    }
    let message = format!(
        "{{\"batch_size\":{batch_size},\"record\":{record},\"seal_sequence\":{seal_sequence}}}"
    );
    let frame = syslog_frame(&timestamp, AFTER_ISSUANCE_TIMESTAMP, &message);
    if frame.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    Ok(frame)
}

/// The frame of a record that has no [`issuance_frame`]: MSGID `issuance`
/// with the canonical JSON
/// `{"batch_size":N,"id":I,"record_sha256":H,"seal_sequence":S}`, `H` the
/// record's hash in lowercase hex, so that a receiver still checks the seal
/// event's digest (`null` for a record without a canonical JSON), stamped
/// with the seal event's time. It is never larger than about 300 bytes.
pub(super) fn issuance_stub_frame(
    id: i64,
    record_hash: Option<&[u8; 32]>,
    sealed_at: SystemTime,
    seal_sequence: i64,
    batch_size: i64,
) -> Vec<u8> {
    let timestamp = rfc3339_utc(sealed_at).unwrap_or_else(|_| "-".to_owned());
    let hash = record_hash.map_or_else(|| "null".to_owned(), |hash| format!("\"{}\"", hex(hash)));
    let message = format!(
        "{{\"batch_size\":{batch_size},\"id\":{id},\"record_sha256\":{hash},\
         \"seal_sequence\":{seal_sequence}}}"
    );
    syslog_frame(&timestamp, AFTER_ISSUANCE_TIMESTAMP, &message)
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
    fn a_heartbeat_frames_the_head_with_its_own_msgid() {
        let now = UNIX_EPOCH + Duration::from_micros(1_795_253_400_123_456);
        let frame = heartbeat(7, Some(&[0xab; 32]), now);
        let (count, message) = split(&frame);
        assert_eq!(count, message.len());
        assert_eq!(
            message,
            format!(
                "<110>1 2026-11-21T09:30:00.123456Z - skyoauth - heartbeat - \
                 {{\"head_hash\":\"{}\",\"head_sequence\":7}}",
                "ab".repeat(32)
            )
        );
        // MSG is JSON with exactly the two members.
        let json = message.split_once(" - heartbeat - ").unwrap().1;
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 2);
        // An audit-frame reader finds no audit frame in it.
        assert!(!message.contains(" - audit - "));
        assert!(!message.contains("\"sequence\":"));
    }

    #[test]
    fn a_heartbeat_at_sequence_0_has_a_null_hash_and_a_far_clock_no_time() {
        let now = UNIX_EPOCH + Duration::from_secs(1);
        let frame = heartbeat(0, None, now);
        let (_, message) = split(&frame);
        assert_eq!(
            message,
            "<110>1 1970-01-01T00:00:01.000000Z - skyoauth - heartbeat - \
             {\"head_hash\":null,\"head_sequence\":0}"
        );
        let far = UNIX_EPOCH + Duration::from_secs(253_402_300_800);
        let frame = heartbeat(3, None, far);
        let (count, message) = split(&frame);
        assert_eq!(count, message.len());
        assert!(message.starts_with("<110>1 - - skyoauth - heartbeat - {"));
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex(&[0x00, 0x0f, 0xab, 0xff]), "000fabff");
    }

    #[test]
    fn an_issuance_record_frames_with_its_seal_and_batch() {
        let issued_at = UNIX_EPOCH + Duration::from_secs(1_795_253_400);
        let frame = issuance_frame("{\"id\":7}", issued_at, 42, 100).unwrap();
        let (count, message) = split(&frame);
        assert_eq!(count, message.len());
        assert_eq!(
            message,
            "<110>1 2026-11-21T09:30:00.000000Z - skyoauth - issuance - \
             {\"batch_size\":100,\"record\":{\"id\":7},\"seal_sequence\":42}"
        );
        assert!(!message.contains(" - audit - "));
        for (sequence, batch) in [(0, 1), (1, 0), (MAX_ENVELOPE_INTEGER + 1, 1), (1, -1)] {
            assert_eq!(
                issuance_frame("{}", issued_at, sequence, batch),
                Err(FrameError::Unencodable)
            );
        }
        let far = UNIX_EPOCH + Duration::from_secs(253_402_300_800);
        assert_eq!(
            issuance_frame("{}", far, 1, 1),
            Err(FrameError::Unencodable)
        );
    }

    #[test]
    fn an_issuance_frame_is_at_most_8_kib() {
        let issued_at = UNIX_EPOCH + Duration::from_secs(1_795_253_400);
        let empty = issuance_frame("\"\"", issued_at, 1, 1).unwrap().len();
        // The octet count grows by one digit between the two.
        let fits = "a".repeat(MAX_FRAME - empty - 1);
        let record = format!("\"{fits}\"");
        let frame = issuance_frame(&record, issued_at, 1, 1).unwrap();
        assert_eq!(frame.len(), MAX_FRAME);
        let over = format!("\"{fits}a\"");
        assert_eq!(
            issuance_frame(&over, issued_at, 1, 1),
            Err(FrameError::TooLarge)
        );
    }
}
