//! The request line encoder ([`Request::encode`]) and the reply line
//! parser ([`parse_reply`]); see the [module documentation](super).
//!
//! Both sides of the wire are closed shapes, so neither needs a general
//! JSON library. The encoder writes the one form the golden lines fix: the
//! `op` member first, then the operation's members in the service's order,
//! no whitespace, strings escaped as the service's JSON writer escapes
//! them. The parser reads the one form the service writes (its replies are
//! `serde_json`'s compact output of fixed shapes): the members of the
//! request's own success in their order, or the single `error` member, with
//! no whitespace, only the escapes that writer uses and integers in their
//! shortest form. Anything else is [`UnknownOutcome::Malformed`]: a reply
//! the client cannot read exactly is never taken as a success or a refusal.
//!
//! A `status` request writes every member, `null` for an absent value; its
//! reply has every member, each of them but `server_time` a value or
//! `null`. Its current recovery key is checked against itself (see
//! `check_recovery_key`): the algorithm a known name, the key of that
//! algorithm's length, and the identity the one the key gives; a reply
//! that fails is [`UnknownOutcome::Malformed`]. A list of revoked
//! credential IDs (a `restore`'s or a
//! `status`'s) is read only when it holds at most
//! [`MAX_REVOKED_IDS_PER_REPLY`] IDs in strictly increasing byte order:
//! the parser checks the shape and the order within the one reply (lead
//! ruling (e)), never the list against the count or another page.

use super::{
    BootstrapRequest, Bootstrapped, CallError, EnrolledState, ErrorCode, IssueChallengeRequest,
    Issued, MAX_REPLY_BYTES, MAX_REQUEST_BYTES, MAX_REVOKED_IDS_PER_REPLY, NotSent, Op,
    OperationState, Previewed, Reply, Request, RequestLine, ResponseRequest, Restored, Status,
    StatusRequest, UnknownOutcome,
};
use crate::{
    recovery::{
        PAIR_PUBLIC_KEY_LENGTH, RECOVERY_PUBLIC_KEY_LENGTH, RecoveryKeyAlgorithm,
        recovery_key_identity,
    },
    text::{decode_hex, encode_hex},
};

/// The member that names the operation, first in every request.
const OP_MEMBER: &str = "op";

/// The one member of a refusal.
const ERROR_MEMBER: &str = "error";

impl Request {
    /// The request line: one JSON object, the `op` member first and then
    /// the operation's members in the service's order (as the fixture's
    /// golden lines fix them), with no whitespace, and the newline. Byte
    /// values are lowercase hexadecimal; strings are escaped as the
    /// service's JSON writer escapes them, so the line never holds a raw
    /// newline before its end. The values are not checked: the server
    /// decides, and refuses a bad one with `invalid_request`.
    ///
    /// # Errors
    ///
    /// [`NotSent::TooLarge`] when the line, its newline included, is longer
    /// than [`MAX_REQUEST_BYTES`]: such a request must not be written, and
    /// no connection is made for it. A request whose values alone are
    /// longer than that is refused before anything is built, so an
    /// oversized credential is never expanded to hexadecimal.
    pub fn encode(&self) -> Result<RequestLine, NotSent> {
        fits(self.encoded_len_lower_bound())?;
        let mut line = String::with_capacity(256);
        line.push('{');
        push_name(&mut line, OP_MEMBER);
        push_string(&mut line, self.op().as_str());
        match self {
            Self::Bootstrap(request) => {
                push_member(&mut line, "instance_id", &request.instance_id);
                push_member(
                    &mut line,
                    "credential_spki",
                    &encode_hex(&request.credential_spki),
                );
                push_member(&mut line, "trust_anchor_ref", &request.trust_anchor_ref);
                push_member(
                    &mut line,
                    "recovery_key_algorithm",
                    request.recovery_public_key.algorithm().name(),
                );
                push_member(
                    &mut line,
                    "recovery_public_key",
                    &request.recovery_public_key.to_hex(),
                );
            }
            Self::IssueChallenge(request) => {
                push_member(
                    &mut line,
                    "credential_spki",
                    &encode_hex(&request.credential_spki),
                );
                push_member(&mut line, "trust_anchor_ref", &request.trust_anchor_ref);
                push_member(
                    &mut line,
                    "new_recovery_key_algorithm",
                    request.new_recovery_public_key.algorithm().name(),
                );
                push_member(
                    &mut line,
                    "new_recovery_public_key",
                    &request.new_recovery_public_key.to_hex(),
                );
            }
            Self::Preview(request) | Self::Restore(request) => {
                push_member(&mut line, "operation_id", &request.operation_id);
                push_member(&mut line, "signature", &encode_hex(&request.signature));
            }
            Self::Status(request) => {
                push_nullable(&mut line, "operation_id", request.operation_id.as_deref());
                push_nullable(
                    &mut line,
                    "credential_spki",
                    request
                        .credential_spki
                        .as_deref()
                        .map(encode_hex)
                        .as_deref(),
                );
                push_nullable(&mut line, "revoked_after", request.revoked_after.as_deref());
            }
        }
        line.push_str("}\n");
        if line.len() > MAX_REQUEST_BYTES {
            return Err(NotSent::TooLarge);
        }
        Ok(RequestLine(line.into_bytes()))
    }
}

impl Request {
    /// A lower bound of the encoded line's length, from the values' lengths
    /// alone: a string is written with at least its own bytes (escaping only
    /// adds), a byte value with two hexadecimal digits per byte, and the
    /// names, quotes and fixed-length keys come on top. Saturating, so it
    /// cannot overflow. Only a refusal is decided from it: a line that may
    /// fit is built and measured.
    fn encoded_len_lower_bound(&self) -> usize {
        match self {
            Self::Bootstrap(request) => request.encoded_len_lower_bound(),
            Self::IssueChallenge(request) => request.encoded_len_lower_bound(),
            Self::Preview(request) | Self::Restore(request) => request.encoded_len_lower_bound(),
            Self::Status(request) => request.encoded_len_lower_bound(),
        }
    }
}

/// [`NotSent::TooLarge`] when a line at least `lower_bound` long is longer
/// than [`MAX_REQUEST_BYTES`]. Also checked by the client's typed calls
/// before they copy the caller's values into a [`Request`], so an oversized
/// value is refused without being copied.
pub(super) const fn fits(lower_bound: usize) -> Result<(), NotSent> {
    if lower_bound > MAX_REQUEST_BYTES {
        Err(NotSent::TooLarge)
    } else {
        Ok(())
    }
}

impl BootstrapRequest {
    /// The lower bound of its request line's length (see
    /// [`Request::encoded_len_lower_bound`]).
    pub(super) const fn encoded_len_lower_bound(&self) -> usize {
        self.instance_id
            .len()
            .saturating_add(self.credential_spki.len().saturating_mul(2))
            .saturating_add(self.trust_anchor_ref.len())
    }
}

impl IssueChallengeRequest {
    /// The lower bound of its request line's length (see
    /// [`Request::encoded_len_lower_bound`]).
    pub(super) const fn encoded_len_lower_bound(&self) -> usize {
        self.credential_spki
            .len()
            .saturating_mul(2)
            .saturating_add(self.trust_anchor_ref.len())
    }
}

impl ResponseRequest {
    /// The lower bound of its request line's length (see
    /// [`Request::encoded_len_lower_bound`]).
    pub(super) const fn encoded_len_lower_bound(&self) -> usize {
        self.operation_id
            .len()
            .saturating_add(self.signature.len().saturating_mul(2))
    }
}

impl StatusRequest {
    /// The lower bound of its request line's length (see
    /// [`Request::encoded_len_lower_bound`]).
    pub(super) fn encoded_len_lower_bound(&self) -> usize {
        let text = |value: &Option<String>| value.as_ref().map_or(0, String::len);
        text(&self.operation_id)
            .saturating_add(
                self.credential_spki
                    .as_ref()
                    .map_or(0, |spki| spki.len().saturating_mul(2)),
            )
            .saturating_add(text(&self.revoked_after))
    }
}

/// Appends `,"name":` and `value` as a JSON string.
fn push_member(out: &mut String, name: &str, value: &str) {
    out.push(',');
    push_name(out, name);
    push_string(out, value);
}

/// Appends `,"name":` and `value` as a JSON string, or `null` when absent.
fn push_nullable(out: &mut String, name: &str, value: Option<&str>) {
    match value {
        Some(value) => push_member(out, name, value),
        None => {
            out.push(',');
            push_name(out, name);
            out.push_str("null");
        }
    }
}

/// Appends a member name and its colon.
fn push_name(out: &mut String, name: &str) {
    push_string(out, name);
    out.push(':');
}

/// Appends `value` as a JSON string, escaped as `serde_json` escapes it:
/// `"` and `\` after a reverse solidus, the five short control escapes,
/// any other character below U+0020 as `\u` and four lowercase
/// hexadecimal digits, and every other character as is. (The same escapes
/// as the recovery challenge's canonical writer.)
fn push_string(out: &mut String, value: &str) {
    out.push('"');
    for character in value.chars() {
        match character {
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if control < '\u{20}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(control)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// The reply line in `line`, everything the client read on the
/// connection, for a request of `op`.
///
/// It must be one line, at most [`MAX_REPLY_BYTES`] with its newline, and
/// nothing after the newline; the line must be UTF-8 and exactly what the
/// service writes for either `op`'s success (its members in their order,
/// [`Reply`]) or a refusal, `{"error":"<code>"}`.
///
/// # Errors
///
/// - [`CallError::Refused`] with the code of a refusal of the closed set;
/// - [`CallError::Unknown`] for everything else, checked in this order:
///   [`UnknownOutcome::TooLarge`], [`UnknownOutcome::Truncated`] (no
///   newline, no byte at all included), [`UnknownOutcome::TrailingBytes`],
///   [`UnknownOutcome::NotUtf8`], then [`UnknownOutcome::Malformed`] or
///   [`UnknownOutcome::UnknownCode`].
///
/// Never [`CallError::NotSent`]: a reply means the request was written.
pub fn parse_reply(op: Op, line: &[u8]) -> Result<Reply, CallError> {
    if line.len() > MAX_REPLY_BYTES {
        return Err(CallError::Unknown(UnknownOutcome::TooLarge));
    }
    let Some(newline) = line.iter().position(|byte| *byte == b'\n') else {
        return Err(CallError::Unknown(UnknownOutcome::Truncated));
    };
    if newline + 1 != line.len() {
        return Err(CallError::Unknown(UnknownOutcome::TrailingBytes));
    }
    let body = std::str::from_utf8(&line[..newline])
        .map_err(|_| CallError::Unknown(UnknownOutcome::NotUtf8))?;
    let mut reader = Reader { text: body, at: 0 };
    reader.token("{")?;
    if reader.member(ERROR_MEMBER, true).is_ok() {
        let code = reader.string()?;
        reader.close()?;
        return Err(ErrorCode::ALL
            .into_iter()
            .find(|known| known.as_str() == code)
            .map_or(
                CallError::Unknown(UnknownOutcome::UnknownCode),
                CallError::Refused,
            ));
    }
    // The members in the service's order: a struct expression's fields are
    // evaluated in the order they are written.
    let reply = match op {
        Op::Bootstrap => Reply::Bootstrapped(Bootstrapped {
            instance_id: reader.text("instance_id", true)?,
            admin_id: reader.text("admin_id", false)?,
            credential_id: reader.text("credential_id", false)?,
            binding_id: reader.text("binding_id", false)?,
            recovery_key_epoch: reader.integer_member("recovery_key_epoch")?,
        }),
        Op::IssueChallenge => Reply::Issued(Issued {
            operation_id: reader.text("operation_id", true)?,
            expires_at: reader.integer_member("expires_at")?,
            expected_revision: reader.integer_member("expected_revision")?,
            challenge: decode_hex(&reader.text("challenge", false)?).ok_or(Malformed)?,
        }),
        Op::Preview => Reply::Previewed(Previewed {
            admin_id: reader.text("admin_id", true)?,
            credential_id: reader.text("credential_id", false)?,
            binding_id: reader.text("binding_id", false)?,
            new_recovery_key_epoch: reader.integer_member("new_recovery_key_epoch")?,
            expires_at: reader.integer_member("expires_at")?,
        }),
        Op::Restore => Reply::Restored(Restored {
            admin_id: reader.text("admin_id", true)?,
            credential_id: reader.text("credential_id", false)?,
            binding_id: reader.text("binding_id", false)?,
            revoked_credential_count: reader.integer_member("revoked_credential_count")?,
            revoked_credential_ids: {
                reader.member("revoked_credential_ids", false)?;
                reader.revoked_ids()?
            },
            recovery_key_epoch: reader.integer_member("recovery_key_epoch")?,
            recovery_state_revision: reader.integer_member("recovery_state_revision")?,
        }),
        Op::Status => Reply::Status(Box::new(Status {
            server_time: {
                reader.member("server_time", true)?;
                reader.integer()?
            },
            instance_id: reader.nullable("instance_id", Reader::string)?,
            recovery_key_epoch: reader.nullable("recovery_key_epoch", Reader::integer)?,
            recovery_state_revision: reader.nullable("recovery_state_revision", Reader::integer)?,
            recovery_key_algorithm: reader.nullable("recovery_key_algorithm", Reader::string)?,
            recovery_public_key: reader.nullable("recovery_public_key", Reader::hex)?,
            recovery_key_identity: reader.nullable("recovery_key_identity", Reader::string)?,
            operation_state: reader.nullable("operation_state", |reader| {
                reader.named(&OperationState::ALL, |state| state.as_str())
            })?,
            expires_at: reader.nullable("expires_at", Reader::integer)?,
            settles_at: reader.nullable("settles_at", Reader::integer)?,
            restored_at: reader.nullable("restored_at", Reader::integer)?,
            admin_id: reader.nullable("admin_id", Reader::string)?,
            credential_id: reader.nullable("credential_id", Reader::string)?,
            binding_id: reader.nullable("binding_id", Reader::string)?,
            revoked_credential_count: reader
                .nullable("revoked_credential_count", Reader::integer)?,
            revoked_credential_ids: reader
                .nullable("revoked_credential_ids", Reader::revoked_ids)?,
            enrolled_state: reader.nullable("enrolled_state", |reader| {
                reader.named(&EnrolledState::ALL, |state| state.as_str())
            })?,
            enrolled_admin_id: reader.nullable("enrolled_admin_id", Reader::string)?,
            enrolled_credential_id: reader.nullable("enrolled_credential_id", Reader::string)?,
            enrolled_trust_anchor_sha256: reader
                .nullable("enrolled_trust_anchor_sha256", Reader::hex)?,
        })),
    };
    reader.close()?;
    if let Reply::Status(status) = &reply {
        check_recovery_key(status)?;
    }
    Ok(reply)
}

/// The current recovery key of a `status` reply, checked against itself
/// (docs/proposals/recovery-hybrid-key.md, section 3): its algorithm, key
/// and identity are all `null` (no recovery state) or all present; the
/// algorithm is `ed25519` or `mldsa87+p384`, whatever this build's
/// features; the key is of that algorithm's length (32 or 2695 bytes); and
/// the identity is the one [`recovery_key_identity`] gives for them. So
/// the identity the binary shows is always the key's. The key's bytes are
/// not checked as a key: the service enrolled it.
fn check_recovery_key(status: &Status) -> Result<(), Malformed> {
    match (
        status.recovery_key_algorithm.as_deref(),
        status.recovery_public_key.as_deref(),
        status.recovery_key_identity.as_deref(),
    ) {
        (None, None, None) => Ok(()),
        (Some(algorithm), Some(key), Some(identity)) => {
            let algorithm = RecoveryKeyAlgorithm::from_name(algorithm).ok_or(Malformed)?;
            let length = match algorithm {
                RecoveryKeyAlgorithm::Ed25519 => RECOVERY_PUBLIC_KEY_LENGTH,
                RecoveryKeyAlgorithm::MlDsa87P384 => PAIR_PUBLIC_KEY_LENGTH,
            };
            if key.len() == length && recovery_key_identity(algorithm, key) == identity {
                Ok(())
            } else {
                Err(Malformed)
            }
        }
        _ => Err(Malformed),
    }
}

/// The reply line is not what the service writes.
struct Malformed;

impl From<Malformed> for CallError {
    fn from(_: Malformed) -> Self {
        Self::Unknown(UnknownOutcome::Malformed)
    }
}

/// Reads the service's compact JSON, byte by byte: no whitespace anywhere.
struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    /// Consumes `token`, which must come next.
    fn token(&mut self, token: &str) -> Result<(), Malformed> {
        if self.text.as_bytes()[self.at..].starts_with(token.as_bytes()) {
            self.at += token.len();
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    /// Consumes the name of the member `name` and its colon, after a comma
    /// unless it is the `first` member. Consumes nothing when they do not
    /// come next.
    fn member(&mut self, name: &str, first: bool) -> Result<(), Malformed> {
        let start = self.at;
        let read = (|| {
            if !first {
                self.token(",")?;
            }
            self.token("\"")?;
            self.token(name)?;
            self.token("\":")
        })();
        if read.is_err() {
            self.at = start;
        }
        read
    }

    /// The end of the object, which must be the end of the line.
    fn close(&mut self) -> Result<(), Malformed> {
        self.token("}")?;
        if self.at == self.text.len() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    /// The string member `name`.
    fn text(&mut self, name: &str, first: bool) -> Result<String, Malformed> {
        self.member(name, first)?;
        self.string()
    }

    /// The integer member `name`, never the first.
    fn integer_member(&mut self, name: &str) -> Result<i64, Malformed> {
        self.member(name, false)?;
        self.integer()
    }

    /// A string, its escapes decoded. Only the escapes the service's
    /// writer uses are read (see `push_string`): `\/`, a `\u` escape of a
    /// character that is not a control character or has a short escape,
    /// and upper-case digits are refused, as is a raw control character.
    fn string(&mut self) -> Result<String, Malformed> {
        self.token("\"")?;
        let mut out = String::new();
        let mut run = self.at;
        loop {
            match self.peek() {
                Some(b'"') => {
                    out.push_str(&self.text[run..self.at]);
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    out.push_str(&self.text[run..self.at]);
                    self.at += 1;
                    out.push(self.escape()?);
                    run = self.at;
                }
                Some(0x20..) => self.at += 1,
                // A raw control character, or the end of the line.
                _ => return Err(Malformed),
            }
        }
    }

    /// The character of the escape after a reverse solidus.
    fn escape(&mut self) -> Result<char, Malformed> {
        Ok(match self.next() {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let mut unit = 0;
                for _ in 0..4 {
                    let digit = match self.next() {
                        Some(digit @ b'0'..=b'9') => digit - b'0',
                        Some(digit @ b'a'..=b'f') => digit - b'a' + 10,
                        _ => return Err(Malformed),
                    };
                    unit = (unit << 4) | u32::from(digit);
                }
                match char::from_u32(unit) {
                    Some(control @ ('\0'..='\u{7}' | '\u{b}' | '\u{e}'..='\u{1f}')) => control,
                    _ => return Err(Malformed),
                }
            }
            _ => return Err(Malformed),
        })
    }

    /// An integer in its shortest decimal form (an optional minus, then `0`
    /// or a nonzero digit and more digits; not `-0`) in the `i64` range. A
    /// fraction or an exponent is refused by what must follow.
    fn integer(&mut self) -> Result<i64, Malformed> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.next() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                    self.at += 1;
                }
            }
            _ => return Err(Malformed),
        }
        let digits = &self.text[start..self.at];
        if digits == "-0" {
            return Err(Malformed);
        }
        digits.parse().map_err(|_| Malformed)
    }

    /// The member `name`, never the first: `null`, or a value `read` reads.
    fn nullable<T>(
        &mut self,
        name: &str,
        read: impl FnOnce(&mut Self) -> Result<T, Malformed>,
    ) -> Result<Option<T>, Malformed> {
        self.member(name, false)?;
        if self.token("null").is_ok() {
            Ok(None)
        } else {
            read(self).map(Some)
        }
    }

    /// A string of lowercase hexadecimal digits, decoded.
    fn hex(&mut self) -> Result<Vec<u8>, Malformed> {
        decode_hex(&self.string()?).ok_or(Malformed)
    }

    /// A string that is the wire value of one of `values`.
    fn named<T: Copy>(
        &mut self,
        values: &[T],
        name: fn(T) -> &'static str,
    ) -> Result<T, Malformed> {
        let read = self.string()?;
        values
            .iter()
            .copied()
            .find(|value| name(*value) == read)
            .ok_or(Malformed)
    }

    /// A page of revoked credential IDs: an array of strings, maybe empty,
    /// of at most [`MAX_REVOKED_IDS_PER_REPLY`], each greater than the one
    /// before it in byte order (so none repeated). Checked as it is read:
    /// the first ID past the limit or out of order ends the read.
    fn revoked_ids(&mut self) -> Result<Vec<String>, Malformed> {
        self.token("[")?;
        let mut ids: Vec<String> = Vec::new();
        if self.token("]").is_ok() {
            return Ok(ids);
        }
        loop {
            let id = self.string()?;
            if ids.len() == MAX_REVOKED_IDS_PER_REPLY || ids.last().is_some_and(|last| *last >= id)
            {
                return Err(Malformed);
            }
            ids.push(id);
            match self.next() {
                Some(b',') => {}
                Some(b']') => return Ok(ids),
                _ => return Err(Malformed),
            }
        }
    }
}
