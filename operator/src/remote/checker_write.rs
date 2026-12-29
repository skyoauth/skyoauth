//! The checker identity writes (S10b-4; `docs/proposals/workload-admin-routes.md`,
//! "S10b", and `docs/proposals/operator-cli-remote.md`, "Commands" and
//! "HTTP"): `remote checkers create`, `update`, `tenants add` and
//! `tenants remove`, each over one connection ([`write_checker`]): the
//! instance read, then the write, the connection's last
//! ([`Session::write`], with `Connection: close`). A checker is a resource
//! server's, named in its path. Every body is the client's own:
//!
//! - A create: `POST /admin/v1/resource-servers/{rs}/checker-identities`
//!   with exactly `{"public_key_der":"<K>","status":"enabled"|"disabled"}`,
//!   `K` the `--public-key` file's DER as canonical unpadded base64url (the
//!   key file of an enrollment, [`PublicKey`]).
//! - An update: `PATCH .../checker-identities/{checker}` with exactly
//!   `{"public_key_der":"<K>"|null,"status":...,"expected_revision":N}`:
//!   `null` without `--public-key` (the stored key kept), the new key with
//!   it (a rotation). The service has no short disable of a checker
//!   (`service/src/admin_http/checkers.rs`: `disable_resource_server_checker`
//!   is served by no route), so there is no `disable` command: a disable is
//!   an update with `--status disabled` and no `--public-key`.
//! - A tenant add: `POST .../{checker}/tenants` with exactly
//!   `{"tenant_id":"<T>","expected_revision":N}`; a tenant removal:
//!   `DELETE .../{checker}/tenants/{tenant}` with exactly
//!   `{"expected_revision":N}` (OQ-WR-8).
//!
//! None is gated (a checker write is in D3's open group), so no write takes
//! `--acknowledge-widening` and its answer is
//! `{"result":"applied","object":<checker>}` only: 201 for a create, 200
//! for every other. The `object` must be of the checker read's exact shape,
//! its `resource_server_id` the `--resource-server` ([`Object::is_checker`]),
//! its `id` the `--checker` (all but a create), its `revision` the one the
//! service writes: 1 for a create, `--expected-revision` plus one for every
//! other (from 1: [`ExpectedRevision::is_stored`]); a create's and an
//! update's `status` the one sent, a create's tenant set empty, and, for a
//! key sent, its `public_mtls_identity` the one the key derives
//! ([`PublicKey::public_identity`]) and its `key_algorithm` the key's
//! (`ed25519` or `p256`, read from its layout); a tenant add's
//! `allowed_tenant_ids` holding the tenant and at most 1,024 tenants (the
//! service refuses an add to a full set), a removal's not holding it
//! (whatever its size: a set written outside the service can be larger).
//! Any other 2xx,
//! or one of another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5, the write may have been applied.
//!
//! The service takes exactly two layouts of a key's DER
//! (`check_accepted_key`, `service/src/identity.rs`): the 44 bytes of an
//! Ed25519 `SubjectPublicKeyInfo` with a canonical point not of small
//! order, and the 91 bytes of a P-256 one with its uncompressed point on
//! the curve; any other key (another algorithm or curve, another encoding,
//! a key over its 4096 bytes, a point it refuses) it refuses, 400 after
//! authorization. Such a key is still sent ([`CheckerWrite::sends_unaccepted_body`]),
//! the service's refusal the caller's answer; any 2xx (success) status to
//! it, whole or failed after it, is exit 5 of
//! [`ReadFailure::UnacceptedBody`]. A key whose check cannot run (the
//! provider cannot start the P-256 point check, as when its random source
//! fails) is neither taken nor refused: no write is built, so nothing is
//! sent and no connection is made ([`NotSent::KeyCheck`], exit 6). The 202
//! (pending) status to any other write, whole or failed after it, is exit
//! 5 of [`ReadFailure::NeverPending`]: the service applies each write at
//! once and never queues one. No error holds a byte of the body, of the
//! answer or of the command line.

use std::fmt;

use rustls::crypto::SupportedKxGroup;

use super::{
    client::{Deadline, NotSent, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    credential::PublicKey,
    decide::{Remote, base64url},
    der::KeyKind,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::Value,
    reads::Object,
    source_write::{Written, classified, is_integer, stored_successor, text},
    tls::{P256_POINT_GROUP, canonical_kind, is_p256_point},
};
use crate::recovery::RecoveryPublicKey;

/// Which checker write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckerVerb {
    /// `remote checkers create`.
    Create,
    /// `remote checkers update`.
    Update,
    /// `remote checkers tenants add`.
    TenantAdd,
    /// `remote checkers tenants remove`.
    TenantRemove,
}

/// What a write changes.
enum Change {
    /// A create (`stored` none) or an update of the checker and at the
    /// revision `stored` names: the status sent, and the key, if one is
    /// sent (a create always sends one).
    Checker {
        stored: Option<(PathValue, ExpectedRevision)>,
        enabled: bool,
        key: Option<SentKey>,
    },
    /// A tenant add (`added`) or removal of `tenant`, to or from the
    /// checker `checker` at `expected_revision`.
    Tenant {
        checker: PathValue,
        expected_revision: ExpectedRevision,
        tenant: PathValue,
        added: bool,
    },
}

/// A `--public-key` as sent: its DER as canonical unpadded base64url, and
/// what the service derives from it, `None` for a key it refuses.
struct SentKey {
    der: String,
    derived: Option<Derived>,
}

/// What the service derives from a key it takes and stores with it.
struct Derived {
    /// `public_mtls_identity`.
    identity: String,
    /// `key_algorithm`.
    algorithm: &'static str,
}

/// One checker write, its body built. `Debug` prints the type's name only.
pub struct CheckerWrite {
    /// The resource server the checker is of (`--resource-server`).
    server: PathValue,
    /// The revision the service writes: 1 for a create, the successor of a
    /// stored `--expected-revision` for every other write (none for 0,
    /// which no stored checker has).
    revision: Option<i64>,
    /// What the write changes.
    change: Change,
}

impl fmt::Debug for CheckerWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CheckerWrite(..)")
    }
}

impl CheckerWrite {
    /// The create of a checker of the resource server `server` with the
    /// key `key` and the status `enabled` (or `disabled`).
    ///
    /// # Errors
    ///
    /// [`RemoteError::NotSent`] with [`NotSent::KeyCheck`] when the key
    /// cannot be checked as the service checks one (the provider cannot
    /// run the P-256 point check, as when its random source fails): no
    /// write is built, so nothing is sent (exit 6).
    pub fn create(server: PathValue, key: &PublicKey, enabled: bool) -> Result<Self, RemoteError> {
        Self::with_key_group(server, None, Some(key), enabled, P256_POINT_GROUP)
    }

    /// The update of the checker `checker` of the resource server `server`:
    /// the status `enabled` (or `disabled`), and the key `key` (a rotation)
    /// or, without one, the stored key kept (`null`). A stored checker is at
    /// a revision from 1 ([`ExpectedRevision::is_stored`]): the command
    /// line refuses an `expected_revision` of 0 before any connection.
    ///
    /// # Errors
    ///
    /// As [`Self::create`], for a key that cannot be checked.
    pub fn update(
        server: PathValue,
        checker: PathValue,
        key: Option<&PublicKey>,
        enabled: bool,
        expected_revision: ExpectedRevision,
    ) -> Result<Self, RemoteError> {
        Self::with_key_group(
            server,
            Some((checker, expected_revision)),
            key,
            enabled,
            P256_POINT_GROUP,
        )
    }

    /// A create (`stored` none) or an update of the checker `stored` names,
    /// its key checked with `group` ([`SentKey::of`]).
    fn with_key_group(
        server: PathValue,
        stored: Option<(PathValue, ExpectedRevision)>,
        key: Option<&PublicKey>,
        enabled: bool,
        group: &dyn SupportedKxGroup,
    ) -> Result<Self, RemoteError> {
        let key = key
            .map(|key| SentKey::of(key, group))
            .transpose()
            .map_err(RemoteError::NotSent)?;
        let revision = match &stored {
            None => Some(1),
            Some((_, expected_revision)) => stored_successor(*expected_revision),
        };
        Ok(Self {
            server,
            revision,
            change: Change::Checker {
                stored,
                enabled,
                key,
            },
        })
    }

    /// The add (`added`) or the removal of the tenant `tenant` to or from
    /// the tenant set of the checker `checker` of the resource server
    /// `server`.
    #[must_use]
    pub fn tenant(
        server: PathValue,
        checker: PathValue,
        tenant: PathValue,
        added: bool,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            server,
            revision: stored_successor(expected_revision),
            change: Change::Tenant {
                checker,
                expected_revision,
                tenant,
                added,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> CheckerVerb {
        match &self.change {
            Change::Checker { stored: None, .. } => CheckerVerb::Create,
            Change::Checker {
                stored: Some(_), ..
            } => CheckerVerb::Update,
            Change::Tenant { added: true, .. } => CheckerVerb::TenantAdd,
            Change::Tenant { added: false, .. } => CheckerVerb::TenantRemove,
        }
    }

    /// The checker written (`--checker`), none for a create.
    const fn checker(&self) -> Option<&PathValue> {
        match &self.change {
            Change::Checker { stored, .. } => match stored {
                Some((checker, _)) => Some(checker),
                None => None,
            },
            Change::Tenant { checker, .. } => Some(checker),
        }
    }

    /// Whether the write sends a key the service never takes (another
    /// layout than its two, a key over its bound, an Ed25519 or P-256
    /// point it refuses). It is sent all the same; its unknown outcome is reconciled
    /// by checking the key file, not by the reads of a write the service
    /// may have applied.
    #[must_use]
    pub const fn sends_unaccepted_body(&self) -> bool {
        self.refused().is_some()
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let server = &self.server;
        match &self.change {
            Change::Tenant {
                checker,
                expected_revision,
                tenant,
                added: true,
            } => Request::checker_tenant_add(server, checker, tenant, *expected_revision),
            Change::Tenant {
                checker,
                expected_revision,
                tenant,
                added: false,
            } => Request::checker_tenant_remove(server, checker, tenant, *expected_revision),
            Change::Checker {
                stored,
                enabled,
                key,
            } => {
                let key = key
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), |key| format!("\"{}\"", key.der));
                let status = if *enabled { "enabled" } else { "disabled" };
                let body = format!("{{\"public_key_der\":{key},\"status\":\"{status}\"");
                match stored {
                    None => Request::checker_create(server, format!("{body}}}").into_bytes()),
                    Some((checker, revision)) => {
                        let body = format!("{body},\"expected_revision\":{}}}", revision.get());
                        Request::checker_update(server, checker, body.into_bytes())
                    }
                }
            }
        }
    }

    /// What the write's dry run must answer: the checker created, or the
    /// `--checker` updated (a tenant write updates its set), a key sent in
    /// no object; never pending.
    fn expected(&self) -> Expected<'_> {
        const KIND: &str = "resource_server_checker";
        let (expected, key) = match &self.change {
            Change::Checker {
                stored: None, key, ..
            } => (Expected::create(KIND), key.is_some()),
            Change::Checker {
                stored: Some((checker, _)),
                key,
                ..
            } => (Expected::update(KIND, checker), key.is_some()),
            Change::Tenant { checker, .. } => (Expected::update(KIND, checker), false),
        };
        if key {
            expected.not_shown(&["public_key_der"])
        } else {
            expected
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
    /// docs): the applied checker.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with [`ReadFailure::UnacceptedBody`]
    /// for any 2xx to a key the service refuses (`Self::refused`); with
    /// [`ReadFailure::NeverPending`] for a 202 to any other.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        let applied_status = if self.checker().is_some() { 200 } else { 201 };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |_| false,
        )
    }

    /// Whether `value` is the checker the write applied (the module docs).
    fn is_applied(&self, value: &Value) -> bool {
        let base = Object::is_checker(value, &self.server)
            && self
                .checker()
                .is_none_or(|checker| text(value, "id") == Some(checker.as_str()))
            && self
                .revision
                .is_some_and(|revision| is_integer(value, "revision", revision));
        base && match &self.change {
            Change::Checker {
                stored,
                enabled,
                key,
            } => {
                let status = if *enabled { "enabled" } else { "disabled" };
                text(value, "status") == Some(status)
                    && (stored.is_some()
                        || value.member("allowed_tenant_ids") == Some(&Value::Array(Vec::new())))
                    && key.as_ref().is_none_or(|key| {
                        key.derived.as_ref().is_some_and(|derived| {
                            text(value, "public_mtls_identity") == Some(derived.identity.as_str())
                                && text(value, "key_algorithm") == Some(derived.algorithm)
                        })
                    })
            }
            Change::Tenant { tenant, added, .. } => {
                holds_tenant(value, tenant) == *added && (!*added || holds_at_most_added(value))
            }
        }
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a key the service
    /// never takes; else none.
    const fn refused(&self) -> Option<ReadFailure> {
        match &self.change {
            Change::Checker {
                key: Some(SentKey { derived: None, .. }),
                ..
            } => Some(ReadFailure::UnacceptedBody),
            _ => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; else
    /// the 202 (pending), which the service never answers to a checker
    /// write (`service/src/admin_http/checkers.rs`: `Written::Created` and
    /// `Written::Updated` only), [`ReadFailure::NeverPending`]; else none.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (self.refused(), seen) {
            (Some(failure), Seen::Success | Seen::Pending) => Some(failure),
            (None, Seen::Pending) => Some(ReadFailure::NeverPending),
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

impl SentKey {
    /// The key `key` as sent, and what the service derives from it when it
    /// takes it: one of its two layouts ([`canonical_kind`]), an Ed25519
    /// point checked as the service checks one (canonical, not of small
    /// order: [`RecoveryPublicKey::from_bytes`], the same check), a P-256
    /// point on its curve ([`is_p256_point`] with `group`), within its
    /// bound ([`PublicKey::public_identity`]).
    ///
    /// # Errors
    ///
    /// [`NotSent::KeyCheck`] when the P-256 point check cannot run: the key
    /// is then neither taken nor refused, and no write is built.
    fn of(key: &PublicKey, group: &dyn SupportedKxGroup) -> Result<Self, NotSent> {
        let der = key.der();
        let algorithm = match canonical_kind(der) {
            Some(KeyKind::Ed25519)
                if der
                    .get(der.len().saturating_sub(32)..)
                    .is_some_and(|point| RecoveryPublicKey::from_bytes(point).is_ok()) =>
            {
                Some("ed25519")
            }
            Some(KeyKind::EcdsaP256) => is_p256_point(der, group)?.then_some("p256"),
            _ => None,
        };
        let derived = algorithm
            .zip(key.public_identity())
            .map(|(algorithm, identity)| Derived {
                identity: identity.to_owned(),
                algorithm,
            });
        Ok(Self {
            der: base64url(der),
            derived,
        })
    }
}

/// The most tenants a checker's set holds after an add the service applied:
/// it refuses an add to a set of 1,024 (`conflict`). A set written outside
/// the service can hold more, so reads and a removal take any size.
const MAX_TENANTS_AFTER_ADD: usize = 1_024;

/// Whether the checker `value`'s `allowed_tenant_ids` holds at most
/// [`MAX_TENANTS_AFTER_ADD`] tenants.
fn holds_at_most_added(value: &Value) -> bool {
    matches!(value.member("allowed_tenant_ids"), Some(Value::Array(tenants))
        if tenants.len() <= MAX_TENANTS_AFTER_ADD)
}

/// Whether the checker `value`'s `allowed_tenant_ids` holds `tenant`.
fn holds_tenant(value: &Value, tenant: &PathValue) -> bool {
    matches!(value.member("allowed_tenant_ids"), Some(Value::Array(tenants))
        if tenants.iter().any(|item| item.as_str() == Some(tenant.as_str())))
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`CheckerWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_checker(
    remote: &Remote<'_>,
    write: &CheckerWrite,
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
