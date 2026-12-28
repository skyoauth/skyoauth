//! The enrollment and the credential add (S9b PR 5d;
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP", "D3 gated
//! writes" and "S9b PR 5d, enrollment and credential add, as built"):
//! `remote operators enroll` and `remote credentials add`, each over one
//! connection ([`write_enroll`]) as a role binding write's: the instance
//! read, then the write, the connection's last ([`Session::write`], with
//! `Connection: close`). Both rows are the instance's.
//!
//! - An enrollment: `POST /admin/v1/operators`; a credential add: `POST
//!   /admin/v1/operators/{admin}/credentials`. Each body is the client's
//!   own, exactly `{"public_key_der":"<K>","trust_anchor_ref":<T>}`: `K`
//!   the `--public-key` file's DER as canonical unpadded base64url, `T` the
//!   `--trust-anchor-ref` as a JSON string (its `"` and `\` escaped), and
//!   `,"acknowledge_widening":true` before its `}` for
//!   `--acknowledge-widening` (`service/src/admin_http/operators.rs`,
//!   `KeyBody`). Whether the service takes the key is its check (400).
//! - The answer: 201 `{"result":"applied","object":<O>}` or 202
//!   `{"result":"pending","operation":<operation>}` of kind [`ENROLL_KIND`]
//!   or [`CREDENTIAL_ADD_KIND`]. An enrollment's `O` is
//!   `{"operator":<operator>,"credential":<credential>}`
//!   (`EnrolledObject`), each of its read's shape: the operator `enabled`,
//!   the credential its (`admin_id` the operator's `id`). A credential
//!   add's `O` is the credential, its `admin_id` the `--operator`. Either
//!   credential is `enabled`, its `revoked_at` `null`, its
//!   `public_identity` the one the key derives ([`PublicKey`]) and its
//!   `trust_anchor_ref` the one sent. The IDs are the server's: their
//!   shape only is checked.
//! - A pending `operation` must be of the operation read's exact shape,
//!   the instance's (`tenant_id` `null`), of the write's kind, its
//!   `outcome` `pending`, its own `revision` 1, its `expected_revision` 0,
//!   its `plan` exactly the service's members ([`KeyPlan`]), whose
//!   `public_key_der` is the client's text byte for byte, whose
//!   `trust_anchor_ref` is the one sent and, for a credential add, whose
//!   `admin_id` is the `--operator`.
//!
//! Any other 2xx, or one of another shape, is [`RemoteError::WriteFailed`]
//! with [`ReadFailure::Shape`]: exit 5. A 2xx (success) status to a write
//! sent without `--acknowledge-widening`, whole or failed after its status
//! line, is exit 5 of [`ReadFailure::Unacknowledged`]: the service refuses
//! every such write before it reads a row or checks the key
//! (`service/src/admin/operator.rs`, `enroll_operator` and
//! `add_operator_credential`: the gate's `widening_mode` first). No error
//! holds a byte of the key, of the body, of the answer or of the command
//! line.

use std::fmt;

use crate::identity::public_identity_of_spki;
use crate::recovery::canonical::push_string;

use super::{
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{PathValue, TrustAnchorRef},
    credential::PublicKey,
    decide::{Remote, base64url},
    dry_run::{self, Change, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    pem,
    reads::{MAX_ID_BYTES, Object, is_destination, is_integer, is_operator_id, is_stored_id},
    source_write::{Written, classified, is_integer as is_number, text},
};

/// The kind of the pending operation of an enrollment.
pub const ENROLL_KIND: &str = "operator_enroll";
/// The kind of the pending operation of a credential add.
pub const CREDENTIAL_ADD_KIND: &str = "operator_credential_add";

/// The members of an enrollment's plan, in their canonical order
/// (`service/src/operation/operator_plan.rs`, `EnrollPlan`).
const ENROLL_PLAN: [&str; 7] = [
    "admin_id",
    "created_at_us",
    "credential_event_id",
    "credential_id",
    "public_key_der",
    "requester_credential_id",
    "trust_anchor_ref",
];

/// The members of a credential add's plan, in their canonical order
/// (`CredentialAddPlan`).
const ADD_PLAN: [&str; 5] = [
    "admin_id",
    "credential_id",
    "public_key_der",
    "requester_credential_id",
    "trust_anchor_ref",
];

/// An enrollment or a credential add, its body built. `Debug` prints the
/// type's name only.
pub struct EnrollWrite {
    /// `None` for an enrollment, the `--operator` of a credential add.
    operator: Option<PathValue>,
    body: Vec<u8>,
    /// The key as the body sends it.
    public_key_der: String,
    /// `None` for a key over the service's bound ([`PublicKey`]): no
    /// answer is then of the route's shape.
    public_identity: Option<String>,
    trust_anchor_ref: TrustAnchorRef,
    acknowledge_widening: bool,
}

impl fmt::Debug for EnrollWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnrollWrite(..)")
    }
}

impl EnrollWrite {
    /// The enrollment of a new operator with its first credential, `key`
    /// under `trust_anchor_ref` (the module docs).
    #[must_use]
    pub fn enroll(
        key: &PublicKey,
        trust_anchor_ref: TrustAnchorRef,
        acknowledge_widening: bool,
    ) -> Self {
        Self::new(None, key, trust_anchor_ref, acknowledge_widening)
    }

    /// The add of a credential, `key` under `trust_anchor_ref`, to the
    /// operator `operator` (the module docs).
    #[must_use]
    pub fn add(
        operator: PathValue,
        key: &PublicKey,
        trust_anchor_ref: TrustAnchorRef,
        acknowledge_widening: bool,
    ) -> Self {
        Self::new(Some(operator), key, trust_anchor_ref, acknowledge_widening)
    }

    fn new(
        operator: Option<PathValue>,
        key: &PublicKey,
        trust_anchor_ref: TrustAnchorRef,
        acknowledge_widening: bool,
    ) -> Self {
        let public_key_der = base64url(key.der());
        let mut body = format!("{{\"public_key_der\":\"{public_key_der}\",\"trust_anchor_ref\":");
        push_string(&mut body, trust_anchor_ref.as_str());
        if acknowledge_widening {
            body.push_str(",\"acknowledge_widening\":true");
        }
        body.push('}');
        Self {
            operator,
            body: body.into_bytes(),
            public_key_der,
            public_identity: key.public_identity().map(str::to_owned),
            trust_anchor_ref,
            acknowledge_widening,
        }
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.operator {
            None => Request::operator_enroll(self.body.clone()),
            Some(operator) => Request::credential_add(operator, self.body.clone()),
        }
    }

    /// What the write's dry run must answer: the operator and its
    /// credential created, or the credential added, the key itself in no
    /// object; or the operation the write would leave pending.
    fn expected(&self) -> Expected<'_> {
        let expected = match &self.operator {
            None => Expected::applied(vec![
                Change::Create("admin_identity"),
                Change::Create("admin_credential"),
            ])
            .or_pending(ENROLL_KIND, None, 0),
            Some(_) => {
                Expected::create("admin_credential").or_pending(CREDENTIAL_ADD_KIND, None, 0)
            }
        };
        expected.not_shown(&["public_key_der"])
    }

    /// The write's dry run at `remote` (public-api API-164): its request
    /// at the dry-run path, its answer checked against what the write would
    /// do (the `dry_run` module). Nothing is changed.
    ///
    /// # Errors
    ///
    /// [`RemoteError`]: a refusal (exit 1), an answer that is not a dry
    /// run's ([`ReadFailure::NotDryRun`], exit 5), else exit 6.
    pub fn dry_run(
        &self,
        remote: &Remote<'_>,
        progress: &mut dyn FnMut(Step),
    ) -> Result<Preview, RemoteError> {
        dry_run::run(remote, self.request(), &self.expected(), progress)
    }

    /// The write's answer of `status` with `body`, checked (the module
    /// docs): applied (the object) or pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5. Any 2xx to a write sent without
    /// `--acknowledge-widening` is exit 5 of [`ReadFailure::Unacknowledged`].
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        classified(
            (status, body),
            201,
            |value| self.is_applied(value),
            |value| self.is_pending(value),
        )
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: any 2xx (success) status to a write sent
    /// without `--acknowledge-widening`, [`ReadFailure::Unacknowledged`];
    /// else none. A 201 or a 202 to a write sent with the flag is the
    /// service's.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        if !self.acknowledge_widening && matches!(seen, Seen::Success | Seen::Pending) {
            Some(ReadFailure::Unacknowledged)
        } else {
            None
        }
    }

    /// The failure `error` of the write once sent, `seen` what its
    /// response had shown of its status ([`Session::write_seen`]): a status
    /// that contradicts the service ([`Self::contradicted`]) whatever failed
    /// after it is that failure; else `error`.
    fn failed(&self, error: RemoteError, seen: Seen) -> RemoteError {
        self.contradicted(seen)
            .map_or(error, RemoteError::WriteFailed)
    }

    /// Whether `value` is what the write applied: an enrollment's operator,
    /// `enabled`, and its credential; a credential add's credential of the
    /// `--operator`; either credential of the key and reference sent,
    /// unrevoked and `enabled`.
    fn is_applied(&self, value: &Value) -> bool {
        let new = |credential: &Value, admin_id: &str| {
            self.public_identity
                .as_deref()
                .is_some_and(|identity| is_new_credential(credential, admin_id, identity))
                && text(credential, "trust_anchor_ref") == Some(self.trust_anchor_ref.as_str())
        };
        match &self.operator {
            None => enrolled(value).is_some_and(|(operator, credential)| {
                text(operator, "status") == Some("enabled")
                    && text(operator, "id").is_some_and(|id| new(credential, id))
            }),
            Some(operator) => Object::is_credential(value) && new(value, operator.as_str()),
        }
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it (the module docs).
    fn is_pending(&self, value: &Value) -> bool {
        let kind = if self.operator.is_some() {
            CREDENTIAL_ADD_KIND
        } else {
            ENROLL_KIND
        };
        Object::is_operation(value, None)
            && text(value, "kind") == Some(kind)
            && text(value, "outcome") == Some("pending")
            && is_number(value, "revision", 1)
            && is_number(value, "expected_revision", 0)
            && text(value, "plan")
                .and_then(|plan| KeyPlan::parse(plan, kind))
                .is_some_and(|plan| {
                    plan.public_key_der == self.public_key_der
                        && plan.trust_anchor_ref == self.trust_anchor_ref.as_str()
                        && self
                            .operator
                            .as_ref()
                            .is_none_or(|operator| plan.admin_id == operator.as_str())
                })
    }
}

/// The operator and the credential of an enrollment's `object`: exactly
/// those two members, in that order, each of its read's shape.
fn enrolled(value: &Value) -> Option<(&Value, &Value)> {
    let Value::Object(members) = value else {
        return None;
    };
    let [(first, operator), (second, credential)] = members.as_slice() else {
        return None;
    };
    (first == "operator"
        && Object::is_operator(operator)
        && second == "credential"
        && Object::is_credential(credential))
    .then_some((operator, credential))
}

/// Whether `credential` (of the credential read's shape) is a new one of
/// the operator `admin_id` for the key of `public_identity`: `enabled`, its
/// `revoked_at` `null`.
fn is_new_credential(credential: &Value, admin_id: &str, public_identity: &str) -> bool {
    text(credential, "admin_id") == Some(admin_id)
        && text(credential, "public_identity") == Some(public_identity)
        && text(credential, "status") == Some("enabled")
        && credential.member("revoked_at") == Some(&Value::Null)
}

/// The plan of an enrollment or a credential add
/// (`service/src/operation/operator_plan.rs`), as an approve compares its
/// object with it ([`super::decide`]).
pub(super) struct KeyPlan {
    admin_id: String,
    credential_id: String,
    public_key_der: String,
    /// The identity the plan's key derives.
    public_identity: String,
    trust_anchor_ref: String,
    /// An enrollment's `created_at_us`, `None` for a credential add.
    created_at_us: Option<Value>,
}

impl KeyPlan {
    /// The plan of the text `plan` of an operation of `kind` when it is
    /// exactly the service's members of that kind in their canonical
    /// order, with the bounds of the service's `from_plan` and the
    /// columns': `admin_id` an operator's ID ([`is_operator_id`]), every
    /// other ID a stored one ([`is_stored_id`], at most [`MAX_ID_BYTES`]),
    /// `public_key_der` canonical unpadded base64url of 1 to 4096 bytes,
    /// `trust_anchor_ref` of the service's format (checked before the
    /// operation is queued) and an enrollment's `created_at_us` a 64-bit
    /// integer; else `None`, as for any other kind.
    pub(super) fn parse(plan: &str, kind: &str) -> Option<Self> {
        let names: &[&str] = match kind {
            ENROLL_KIND => &ENROLL_PLAN,
            CREDENTIAL_ADD_KIND => &ADD_PLAN,
            _ => return None,
        };
        let Some(Value::Object(members)) = json::parse(plan.as_bytes()) else {
            return None;
        };
        if members.len() != names.len()
            || members
                .iter()
                .zip(names)
                .any(|((name, _), expected)| name != expected)
        {
            return None;
        }
        let string = |name| string_in(&members, name);
        // `credential_id`, `requester_credential_id` and an enrollment's
        // `credential_event_id`.
        let stored = names
            .iter()
            .filter(|name| name.ends_with("_id") && **name != "admin_id")
            .all(|name| string(name).is_some_and(|id| is_stored_id(id, MAX_ID_BYTES)));
        let created_at_us = match json::member_in(&members, "created_at_us") {
            Some(number @ Value::Number(text)) if is_integer(text) => Some(number.clone()),
            None => None,
            Some(_) => return None,
        };
        let admin_id = string("admin_id").filter(|id| is_operator_id(id))?;
        let credential_id = string("credential_id")?;
        let public_key_der = string("public_key_der")?;
        let public_identity = public_identity_of_spki(&decoded(public_key_der)?).ok()?;
        let trust_anchor_ref = string("trust_anchor_ref").filter(|text| is_destination(text))?;
        stored.then(|| Self {
            admin_id: admin_id.to_owned(),
            credential_id: credential_id.to_owned(),
            public_key_der: public_key_der.to_owned(),
            public_identity,
            trust_anchor_ref: trust_anchor_ref.to_owned(),
            created_at_us,
        })
    }

    /// Whether the approve's `object` is the plan's: an enrollment's
    /// operator of the plan's `admin_id` and `created_at_us`, `enabled`,
    /// with its credential; a credential add's credential; the credential
    /// of the plan's `credential_id`, `admin_id`, key and trust anchor
    /// reference, `enabled` and unrevoked.
    pub(super) fn is_object(&self, object: &Value) -> bool {
        let credential = match &self.created_at_us {
            Some(created_at) => match enrolled(object) {
                Some((operator, credential))
                    if text(operator, "id") == Some(self.admin_id.as_str())
                        && text(operator, "status") == Some("enabled")
                        && operator.member("created_at") == Some(created_at) =>
                {
                    credential
                }
                _ => return false,
            },
            None if Object::is_credential(object) => object,
            None => return false,
        };
        text(credential, "id") == Some(self.credential_id.as_str())
            && is_new_credential(credential, &self.admin_id, &self.public_identity)
            && text(credential, "trust_anchor_ref") == Some(self.trust_anchor_ref.as_str())
    }
}

/// The string member `name` of `members`.
fn string_in<'a>(members: &'a [(String, Value)], name: &str) -> Option<&'a str> {
    json::member_in(members, name).and_then(Value::as_str)
}

/// The bytes of `text` when it is canonical unpadded base64url of at
/// least one byte, as the service decodes a plan's key: decoded as the
/// standard alphabet's padded form ([`pem::decode`], which refuses a
/// non-zero unused bit).
fn decoded(text: &str) -> Option<Vec<u8>> {
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    let mut standard: Vec<u8> = text
        .bytes()
        .map(|byte| match byte {
            b'-' => b'+',
            b'_' => b'/',
            byte => byte,
        })
        .collect();
    standard.resize(text.len().div_ceil(4) * 4, b'=');
    let mut out = vec![0_u8; standard.len() / 4 * 3];
    let length = pem::decode(&standard, &mut out).ok()?;
    out.truncate(length);
    Some(out)
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`EnrollWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_enroll(
    remote: &Remote<'_>,
    write: &EnrollWrite,
    progress: &mut dyn FnMut(Step),
) -> Result<Written, RemoteError> {
    let deadline = Deadline::new(remote.waits);
    let mut session = Session::connect_within(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        deadline,
        progress,
    )?;
    // A refusal or another instance is exit 1; every other failure of this
    // read is exit 6: the write is not sent.
    session.read_instance(remote.instance_id, false, progress)?;
    let (status, answer) = session
        .write_seen(&write.request(), progress)
        .map_err(|(error, seen)| write.failed(error, seen))?;
    write.answer(status, answer.as_bytes())
}

#[cfg(test)]
mod tests;
