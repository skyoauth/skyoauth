//! The issuer key writes (the M2 decision record, "Operator CLI commands
//! for issuer keys"; `service/src/admin_http/issuer_keys.rs`): `remote
//! issuer-keys enroll`, `promote`, `retire` and `disable`, each over one
//! connection ([`write_issuer_key`]): the instance read, then the write,
//! the connection's last ([`Session::write`], with `Connection: close`). An
//! issuer key is the instance's: no tenant. Every body is the client's own:
//!
//! - An enrollment: `POST /admin/v1/issuer-keys` with exactly
//!   `{"algorithm":"ES256"|"ES384","public_key_der":"<K>",
//!   "signing_key_reference":<R>}`, then `,"valid_until":<T>` when given:
//!   `K` the `--public-key` file's DER as canonical unpadded base64url (the
//!   key file of an operator enrollment, [`PublicKey`]), `R` the
//!   `--signing-key-reference` as a JSON string ([`KeyReference`]), `T` the
//!   `--valid-until` in whole microseconds since the Unix epoch.
//! - A promotion: `PATCH /admin/v1/issuer-keys/{kid}` with exactly
//!   `{"signing_state":"active","expected_revision":N}`; a retirement the
//!   same with `"retired"`; a disable exactly
//!   `{"status":"disabled","expected_revision":N}`. The service enables no
//!   key again and takes no other change.
//!
//! None is gated (an issuer key write is the instance `security_admin`'s,
//! never queued), so no write takes `--acknowledge-widening` and its answer
//! is `{"result":"applied","object":<issuer key>}` only: 201 for an
//! enrollment, 200 for every other. The `object` must be of the issuer key
//! read's exact shape ([`Object::is_issuer_key`]), its `revision` the one
//! the service writes: 1 for an enrollment, `--expected-revision` plus one
//! for every other (from 1: [`ExpectedRevision::is_stored`]); an
//! enrollment's `algorithm`, `public_key_der` and
//! `"signing_key_reference"` the ones sent, its `valid_until` the one sent
//! or `null` without one, an enabled standby; a promotion's, a
//! retirement's and a disable's `id` the `--kid`, a promotion's an enabled
//! active key, a retirement's a retired key, a disable's a disabled key.
//! Any other 2xx, or one of another shape, is [`RemoteError::WriteFailed`]
//! with [`ReadFailure::Shape`]: exit 5, the write may have been applied.
//! A promotion also retires the key that was active, which its answer does
//! not show.
//!
//! The service takes exactly one layout of a key's DER for each algorithm
//! (`issuer_key_coordinates`, `service/src/admin/issuer_key.rs`): the 91
//! bytes of a P-256 `SubjectPublicKeyInfo` for `ES256` and the 120 bytes of
//! a P-384 one for `ES384`, the named curve, the point uncompressed and on
//! the curve; and a `valid_until` in the registry's range only. Any other
//! enrollment (another layout or curve, a point off the curve, a time out
//! of range) it refuses, 400. Such an enrollment is still sent
//! ([`IssuerKeyWrite::sends_unaccepted_body`]), the service's refusal the
//! caller's answer; any 2xx (success) status to it, whole or failed after
//! it, is exit 5 of [`ReadFailure::UnacceptedBody`]. The 202 (pending)
//! status to any other write, whole or failed after it, is exit 5 of
//! [`ReadFailure::NeverPending`]: the service applies each write at once
//! and never queues one. No error holds a byte of the body, of the answer
//! or of the command line.
//!
//! The service answers one 409 `conflict` to an enrollment for three
//! causes it does not tell apart: no audit sink set and validated
//! (IR-053), an audit forwarder that failed to start, and a public key that
//! another key holds, whatever its state. To a promotion it is a key that
//! is not an enabled standby inside its window, to a retirement a key that
//! is not a standby. The caller names them.

use std::fmt;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, EcdsaVerificationAlgorithm, ParsedPublicKey,
};

use crate::recovery::canonical::push_string;

use super::{
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, IssuerAlgorithm, KeyReference, PathValue},
    credential::PublicKey,
    decide::{Remote, base64url},
    dry_run::{self, Change, Expected, Id, Preview},
    http::{Request, Seen},
    json::Value,
    reads::{Object, is_stored_micros},
    source_write::{Written, classified, is_integer, stored_successor, text},
};

/// The kind of an issuer key's change in a dry run's preview: its table.
const KIND: &str = "issuer_key_version";

/// The member of an enrollment's body and of an issuer key that names its
/// private key's file, as a JSON string.
const REFERENCE_MEMBER: &str = r#""signing_key_reference""#;

/// A P-256 `SubjectPublicKeyInfo` up to and including its point's `0x04`:
/// `id-ecPublicKey` and the named curve `prime256v1`.
const P256_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// A P-384 `SubjectPublicKeyInfo` up to and including its point's `0x04`:
/// `id-ecPublicKey` and the named curve `secp384r1`.
const P384_PREFIX: [u8; 24] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
];

/// Which issuer key write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerKeyVerb {
    /// `remote issuer-keys enroll`.
    Enroll,
    /// `remote issuer-keys promote`.
    Promote,
    /// `remote issuer-keys retire`.
    Retire,
    /// `remote issuer-keys disable`.
    Disable,
}

/// One issuer key write, its body built. `Debug` prints the type's name
/// only.
pub struct IssuerKeyWrite {
    target: Target,
}

impl fmt::Debug for IssuerKeyWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuerKeyWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// An enrollment: its body, what it sends that the key holds, and
    /// whether the service takes it.
    Enroll {
        body: Vec<u8>,
        algorithm: IssuerAlgorithm,
        /// The key as the body sends it.
        public_key_der: String,
        reference: KeyReference,
        valid_until: Option<i64>,
        accepted: bool,
    },
    /// A promotion, a retirement or a disable of the key `kid`.
    Change {
        verb: IssuerKeyVerb,
        kid: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl IssuerKeyWrite {
    /// The enrollment of the public key `key` under `algorithm`, its
    /// private key's file `reference`, valid until `valid_until`, if given
    /// (whole microseconds since the Unix epoch). A key or a time the
    /// service refuses is still sent ([`Self::sends_unaccepted_body`]).
    #[must_use]
    pub fn enroll(
        algorithm: IssuerAlgorithm,
        key: &PublicKey,
        reference: KeyReference,
        valid_until: Option<i64>,
    ) -> Self {
        let public_key_der = base64url(key.der());
        let mut body = format!(
            "{{\"algorithm\":\"{}\",\"public_key_der\":\"{public_key_der}\",{REFERENCE_MEMBER}:",
            algorithm.as_str()
        );
        push_string(&mut body, reference.as_str());
        if let Some(end) = valid_until {
            body.push_str(",\"valid_until\":");
            body.push_str(&end.to_string());
        }
        body.push('}');
        let accepted =
            is_accepted_key(algorithm, key.der()) && valid_until.is_none_or(is_stored_micros);
        Self {
            target: Target::Enroll {
                body: body.into_bytes(),
                algorithm,
                public_key_der,
                reference,
                valid_until,
                accepted,
            },
        }
    }

    /// The promotion of the key `kid` to the active one, which retires the
    /// key that was. A stored key is at a revision from 1
    /// ([`ExpectedRevision::is_stored`]): the command line refuses an
    /// `expected_revision` of 0 before any connection.
    #[must_use]
    pub const fn promote(kid: PathValue, expected_revision: ExpectedRevision) -> Self {
        Self::change(IssuerKeyVerb::Promote, kid, expected_revision)
    }

    /// The retirement of the standby key `kid`. As for [`Self::promote`],
    /// the command line refuses an `expected_revision` of 0.
    #[must_use]
    pub const fn retire(kid: PathValue, expected_revision: ExpectedRevision) -> Self {
        Self::change(IssuerKeyVerb::Retire, kid, expected_revision)
    }

    /// The disable of the key `kid`, in any state. As for
    /// [`Self::promote`], the command line refuses an `expected_revision`
    /// of 0.
    #[must_use]
    pub const fn disable(kid: PathValue, expected_revision: ExpectedRevision) -> Self {
        Self::change(IssuerKeyVerb::Disable, kid, expected_revision)
    }

    const fn change(
        verb: IssuerKeyVerb,
        kid: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            target: Target::Change {
                verb,
                kid,
                expected_revision,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> IssuerKeyVerb {
        match &self.target {
            Target::Enroll { .. } => IssuerKeyVerb::Enroll,
            Target::Change { verb, .. } => *verb,
        }
    }

    /// Whether the write is an enrollment the service never applies as
    /// sent: a key that is not the accepted layout of its algorithm, or not
    /// on its curve, or a `valid_until` out of the registry's range. It is
    /// sent all the same; its unknown outcome is reconciled by checking the
    /// flags, not by the reads of a write the service may have applied.
    #[must_use]
    pub const fn sends_unaccepted_body(&self) -> bool {
        matches!(
            self.target,
            Target::Enroll {
                accepted: false,
                ..
            }
        )
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.target {
            Target::Enroll { body, .. } => Request::issuer_key_enroll(body.clone()),
            Target::Change {
                verb,
                kid,
                expected_revision,
            } => {
                let change = match verb {
                    IssuerKeyVerb::Promote => "\"signing_state\":\"active\"",
                    IssuerKeyVerb::Retire => "\"signing_state\":\"retired\"",
                    IssuerKeyVerb::Enroll | IssuerKeyVerb::Disable => "\"status\":\"disabled\"",
                };
                let body = format!(
                    "{{{change},\"expected_revision\":{}}}",
                    expected_revision.get()
                );
                Request::issuer_key_patch(kid, body.into_bytes())
            }
        }
    }

    /// What the write's dry run must answer: the key created, or the
    /// `--kid` updated, a promotion's after the update of the key it
    /// retires when one is active; never pending.
    fn expected(&self) -> Expected<'_> {
        match &self.target {
            Target::Enroll { .. } => Expected::create(KIND),
            Target::Change {
                verb: IssuerKeyVerb::Promote,
                kid,
                ..
            } => Expected::update(KIND, kid).maybe_first(Change::Update(KIND, Id::Other(kid))),
            Target::Change { kid, .. } => Expected::update(KIND, kid),
        }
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
    /// docs): the applied issuer key.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with [`ReadFailure::UnacceptedBody`]
    /// for any 2xx to an enrollment the service refuses; with
    /// [`ReadFailure::NeverPending`] for a 202 to any other.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        let applied_status = match self.target {
            Target::Enroll { .. } => 201,
            Target::Change { .. } => 200,
        };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |_| false,
        )
    }

    /// Whether `value` is the issuer key the write applied (the module
    /// docs).
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_issuer_key(value) {
            return false;
        }
        let state = text(value, "signing_state");
        let enabled = text(value, "status") == Some("enabled");
        match &self.target {
            Target::Enroll {
                algorithm,
                public_key_der,
                reference,
                valid_until,
                ..
            } => {
                let end = match valid_until {
                    Some(end) => is_integer(value, "valid_until", *end),
                    None => value.member("valid_until") == Some(&Value::Null),
                };
                text(value, "algorithm") == Some(algorithm.as_str())
                    && text(value, "public_key_der") == Some(public_key_der.as_str())
                    && text(value, "signing_key_reference") == Some(reference.as_str())
                    && end
                    && state == Some("standby")
                    && enabled
                    && is_integer(value, "revision", 1)
            }
            Target::Change {
                verb,
                kid,
                expected_revision,
            } => {
                let changed = match verb {
                    IssuerKeyVerb::Promote => state == Some("active") && enabled,
                    IssuerKeyVerb::Retire => state == Some("retired"),
                    IssuerKeyVerb::Enroll | IssuerKeyVerb::Disable => {
                        text(value, "status") == Some("disabled")
                    }
                };
                changed
                    && text(value, "id") == Some(kid.as_str())
                    && stored_successor(*expected_revision)
                        .is_some_and(|revision| is_integer(value, "revision", revision))
            }
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for an enrollment the service refuses
    /// ([`Self::sends_unaccepted_body`]), any 2xx (success) status,
    /// [`ReadFailure::UnacceptedBody`]; else the 202 (pending), which the
    /// service never answers to an issuer key write (`create` and `update`
    /// in `service/src/admin_http/issuer_keys.rs`: `Written::Created` and
    /// `Written::Updated` only), [`ReadFailure::NeverPending`]; else none.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (self.sends_unaccepted_body(), seen) {
            (true, Seen::Success | Seen::Pending) => Some(ReadFailure::UnacceptedBody),
            (false, Seen::Pending) => Some(ReadFailure::NeverPending),
            _ => None,
        }
    }

    /// The failure `error` of the write once sent, `seen` what its
    /// response had shown of its status ([`Session::write_seen`]): a status
    /// [`Self::contradicted`] refuses, whatever failed after it, is that
    /// failure, exit 5 as any; else `error`.
    fn failed(&self, error: RemoteError, seen: Seen) -> RemoteError {
        self.contradicted(seen)
            .map_or(error, RemoteError::WriteFailed)
    }
}

/// Whether `der` is the one `SubjectPublicKeyInfo` the service takes for a
/// key of `algorithm`, as `issuer_key_coordinates` checks it
/// (`service/src/admin/issuer_key.rs`): the curve's prefix, the point's two
/// coordinates and nothing after them, the point on the curve as
/// `aws-lc-rs` parses it (the service's own parse).
fn is_accepted_key(algorithm: IssuerAlgorithm, der: &[u8]) -> bool {
    let (prefix, coordinates, verification): (&[u8], usize, &'static EcdsaVerificationAlgorithm) =
        match algorithm {
            IssuerAlgorithm::Es256 => (&P256_PREFIX, 64, &ECDSA_P256_SHA256_FIXED),
            IssuerAlgorithm::Es384 => (&P384_PREFIX, 96, &ECDSA_P384_SHA384_FIXED),
        };
    der.strip_prefix(prefix)
        .is_some_and(|rest| rest.len() == coordinates)
        && der
            .get(prefix.len() - 1..)
            .is_some_and(|point| ParsedPublicKey::new(verification, point).is_ok())
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`IssuerKeyWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_issuer_key(
    remote: &Remote<'_>,
    write: &IssuerKeyWrite,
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
