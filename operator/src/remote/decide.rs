//! The decisions on a pending operation (S9b PR 1b-a;
//! `docs/proposals/operator-cli-remote.md`, "Instance binding", "D3 gated
//! writes" and "Timeouts"): `remote operations approve`, `cancel` and
//! `reject`, each over two connections ([`decide`]).
//!
//! 1. The first connection: the instance read, then the operation read
//!    (`GET .../operations/{operation}`, its 200 of the operation's exact
//!    shape, [`Object::operation`]), the connection's last. The operation
//!    is shown for review (the caller's `review`, before any check), then
//!    an approve checks it: the digest recomputed from its envelope
//!    ([`recomputed_digest`], the preimage of public-api OQ-API-14) must
//!    equal both its `request_digest` and `--request-digest`, its
//!    `expected_revision` `--expected-revision`, and its `outcome` must be
//!    `pending`. Any mismatch is [`RemoteError::Mismatch`], exit 1, and
//!    nothing more is sent. A cancel and a reject check nothing of it.
//! 2. The second connection: its handshake's end-entity certificate must
//!    be the first's, byte for byte (else exit 6, nothing sent on it);
//!    then the instance read, and the decision, the connection's last
//!    ([`Session::write`]): an approve's body exactly
//!    `{"request_digest":"...","expected_revision":N}`, a cancel's and a
//!    reject's exactly `{}`.
//!
//! The answer must be the decision's exact 200: an approve's
//! `{"result":"applied","operation_id":"<--operation>","object":{...}}`, a
//! cancel's `{"id":"<--operation>","outcome":"cancelled"}`, a reject's
//! `"rejected"`. Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! decision may have been applied. One `--total-wait` spans both
//! connections. No error holds a byte of a response or a value of the
//! command line.

use std::fmt;

use sha2::{Digest as _, Sha256};

use super::{
    client::{Deadline, NotSent, ReadFailure, RemoteError, Session, Step, Waits},
    config::{
        DIGEST_TEXT_BYTES, Endpoint, ExpectedRevision, InstanceId, PathValue, RequestDigest,
        ServerName,
    },
    http::Request,
    json::{self, Value},
    reads::Object,
    tls::ClientTls,
};

/// What an approve's operation read does not match: the approve is never
/// sent (exit 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mismatch {
    /// The digest recomputed from the operation's envelope is not its
    /// `request_digest`.
    Digest,
    /// The recomputed digest is not `--request-digest`.
    RequestDigest,
    /// The operation's `expected_revision` is not `--expected-revision`.
    ExpectedRevision,
    /// The operation's `outcome` is not `pending`.
    Outcome,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Digest => {
                "the operation's request_digest is not the digest of its envelope as read"
            }
            Self::RequestDigest => "the operation's digest is not --request-digest",
            Self::ExpectedRevision => {
                "the operation's expected_revision is not --expected-revision"
            }
            Self::Outcome => "the operation is not pending",
        })
    }
}

/// The decision a command sends on the pending operation `operation` (the
/// instance's without `tenant`, the tenant's with it). `Debug` prints the
/// type's name only.
pub struct Decision {
    /// `--tenant`.
    pub tenant: Option<PathValue>,
    /// `--operation`.
    pub operation: PathValue,
    /// Which decision.
    pub kind: DecisionKind,
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Decision(..)")
    }
}

/// Which decision, with what an approve echoes.
#[derive(Clone, PartialEq, Eq)]
pub enum DecisionKind {
    /// `approve`: the operation's `request_digest` and `expected_revision`,
    /// as reviewed.
    Approve {
        /// `--request-digest`.
        request_digest: RequestDigest,
        /// `--expected-revision`.
        expected_revision: ExpectedRevision,
    },
    /// `cancel`.
    Cancel,
    /// `reject`.
    Reject,
}

/// Where a remote command connects and with what: the client's TLS
/// configuration, `--endpoint`, `--server-name`, `--instance-id` and the
/// waits.
pub struct Remote<'a> {
    /// The client's TLS configuration.
    pub tls: &'a ClientTls,
    /// `--endpoint`.
    pub endpoint: &'a Endpoint,
    /// `--server-name`.
    pub server_name: &'a ServerName,
    /// `--instance-id`.
    pub instance_id: &'a InstanceId,
    /// `--total-wait` and `--idle-wait`.
    pub waits: Waits,
}

impl fmt::Debug for Remote<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Remote(..)")
    }
}

impl Decision {
    /// The decision's request.
    fn request(&self) -> Request {
        let tenant = self.tenant.as_ref();
        match &self.kind {
            DecisionKind::Approve {
                request_digest,
                expected_revision,
            } => Request::approve(tenant, &self.operation, request_digest, *expected_revision),
            DecisionKind::Cancel => Request::cancel(tenant, &self.operation),
            DecisionKind::Reject => Request::reject(tenant, &self.operation),
        }
    }

    /// Checks the reviewed `operation` against what the decision requires.
    ///
    /// # Errors
    ///
    /// [`RemoteError::Mismatch`]: the decision must not be sent.
    pub fn check(&self, operation: &Object) -> Result<(), RemoteError> {
        let DecisionKind::Approve {
            request_digest,
            expected_revision,
        } = &self.kind
        else {
            return Ok(());
        };
        let mismatch = |mismatch| Err(RemoteError::Mismatch(mismatch));
        let recomputed = recomputed_digest(operation);
        if recomputed.is_none() || recomputed.as_deref() != text(operation, "request_digest") {
            return mismatch(Mismatch::Digest);
        }
        if recomputed.as_deref() != Some(request_digest.as_str()) {
            return mismatch(Mismatch::RequestDigest);
        }
        let revision = expected_revision.get().to_string();
        if member(operation, "expected_revision") != Some(&Value::Number(revision)) {
            return mismatch(Mismatch::ExpectedRevision);
        }
        if text(operation, "outcome") != Some("pending") {
            return mismatch(Mismatch::Outcome);
        }
        Ok(())
    }

    /// The decision's answer of `status` with `body`, checked: its members
    /// but an approve's `result` (which must be `applied`).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Object, RemoteError> {
        let shape = RemoteError::WriteFailed(ReadFailure::Shape);
        let Some(Value::Object(members)) = json::parse(body).filter(|_| status == 200) else {
            return Err(shape);
        };
        let id = Value::String(self.operation.as_str().to_owned());
        let fits = match (&self.kind, members.as_slice()) {
            (
                DecisionKind::Approve { .. },
                [
                    (result, Value::String(applied)),
                    (operation_id, value),
                    (object, Value::Object(_)),
                ],
            ) => {
                result == "result"
                    && applied == "applied"
                    && operation_id == "operation_id"
                    && *value == id
                    && object == "object"
            }
            (
                DecisionKind::Cancel | DecisionKind::Reject,
                [(name, value), (outcome, Value::String(revoked))],
            ) => {
                let expected = if self.kind == DecisionKind::Cancel {
                    "cancelled"
                } else {
                    "rejected"
                };
                name == "id" && *value == id && outcome == "outcome" && revoked == expected
            }
            _ => false,
        };
        if !fits {
            return Err(shape);
        }
        let shown = match self.kind {
            DecisionKind::Approve { .. } => members.into_iter().skip(1).collect(),
            DecisionKind::Cancel | DecisionKind::Reject => members,
        };
        Ok(Object::of_members(shown))
    }
}

/// Sends `decision` at `remote` over two connections (the module docs):
/// the operation read and its review and checks on the first, the
/// decision after the instance read on the second, whose server
/// certificate must be the first's. `review` is shown the operation as
/// read, before any check; `progress` is told each step as it starts.
/// The checked answer's members ([`Decision::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1, the review's mismatches included),
/// a write's unknown outcome ([`RemoteError::is_unknown`], exit 5), else
/// exit 6: nothing was changed.
pub fn decide(
    remote: &Remote<'_>,
    decision: &Decision,
    review: &mut dyn FnMut(&Object),
    progress: &mut dyn FnMut(Step),
) -> Result<Object, RemoteError> {
    let deadline = Deadline::new(remote.waits);
    let tenant = decision.tenant.as_ref();
    let mut first = Session::connect_within(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        deadline,
        progress,
    )?;
    first.read_instance(remote.instance_id, false, progress)?;
    let body = first.read(
        &Request::operation(tenant, &decision.operation),
        true,
        progress,
    )?;
    let operation = Object::operation(body.as_bytes(), tenant, &decision.operation)?;
    review(&operation);
    decision.check(&operation)?;
    let certificate = first.end_entity().map(<[u8]>::to_vec);
    // The first connection ends (its `close_notify` was sent after the
    // operation read) before the second is made.
    drop(first);
    let mut second = Session::connect_within(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        deadline,
        progress,
    )
    .map_err(|error| match error {
        RemoteError::NotSent(not_sent) => RemoteError::WriteNotSent(not_sent),
        error => error,
    })?;
    if certificate.is_none() || second.end_entity() != certificate.as_deref() {
        return Err(RemoteError::WriteNotSent(NotSent::OtherCertificate));
    }
    second.read_instance(remote.instance_id, false, progress)?;
    let (status, answer) = second.write(&decision.request(), progress)?;
    decision.answer(status, answer.as_bytes())
}

/// The digest of the operation's envelope, as the server computes its
/// `request_digest` (public-api OQ-API-14): SHA-256 of
/// `skyoauth.administrative_operation.v1`, an LF, and `C`, the members
/// `actor_id`, `expected_revision`, `expires_at`, `id`, `kind`, `plan` and
/// `tenant_id` in that order, no whitespace, the strings escaped as RFC
/// 8785 escapes them, the integers as read, the `plan` string's value
/// spliced in verbatim; then unpadded base64url. `None` when a member is
/// not of the operation's shape.
#[must_use]
pub fn recomputed_digest(operation: &Object) -> Option<String> {
    let mut c = String::from("{\"actor_id\":");
    push_string(&mut c, text(operation, "actor_id")?);
    for name in ["expected_revision", "expires_at"] {
        let Some(Value::Number(number)) = member(operation, name) else {
            return None;
        };
        c.push_str(&format!(",\"{name}\":{number}"));
    }
    c.push_str(",\"id\":");
    push_string(&mut c, text(operation, "id")?);
    c.push_str(",\"kind\":");
    push_string(&mut c, text(operation, "kind")?);
    c.push_str(",\"plan\":");
    c.push_str(text(operation, "plan")?);
    c.push_str(",\"tenant_id\":");
    match member(operation, "tenant_id")? {
        Value::Null => c.push_str("null"),
        Value::String(tenant) => push_string(&mut c, tenant),
        _ => return None,
    }
    c.push('}');
    let digest = Sha256::new()
        .chain_update(b"skyoauth.administrative_operation.v1\n")
        .chain_update(c.as_bytes())
        .finalize();
    let text = base64url(&digest);
    debug_assert_eq!(text.len(), DIGEST_TEXT_BYTES);
    Some(text)
}

/// The member `name` of `object`.
fn member<'a>(object: &'a Object, name: &str) -> Option<&'a Value> {
    object
        .members()
        .iter()
        .find(|(member, _)| member == name)
        .map(|(_, value)| value)
}

/// The string member `name` of `object`.
fn text<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    member(object, name).and_then(Value::as_str)
}

/// Writes `text` as a JSON string as RFC 8785 escapes it: `\"`, `\\`, the
/// five short control escapes, `\u00XX` (lowercase) for another character
/// below U+0020, every other character as itself.
fn push_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            control if control < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(control))),
            other => out.push(other),
        }
    }
    out.push('"');
}

/// The base64url alphabet (RFC 4648 section 5).
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `bytes` as unpadded base64url.
fn base64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk.iter().enumerate().fold(0_u32, |group, (at, byte)| {
            group | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..=chunk.len() {
            let index = (group >> (18 - 6 * at)) & 63;
            out.push(char::from(BASE64URL[index as usize]));
        }
    }
    out
}

#[cfg(test)]
mod tests;
