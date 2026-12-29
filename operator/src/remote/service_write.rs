//! The service identity writes (S10b-7;
//! `docs/proposals/workload-admin-routes.md`, "S10b", and
//! `docs/proposals/operator-cli-remote.md`, "Commands" and "HTTP"):
//! `remote services create`, `update`, `disable`, `audiences add` and
//! `audiences remove`, each over one connection ([`write_service`]): the
//! instance read, then the write, the connection's last ([`Session::write`],
//! with `Connection: close`). A service identity is a tenant's, named in its
//! path with the tenant.
//!
//! - A create: `POST /admin/v1/tenants/{tenant}/services`, its body the
//!   `--body` file as [`super::body`] checks it, sent as given. It makes a
//!   service principal and its service identity, one ID for both, the
//!   service's.
//! - An update: `PATCH .../services/{service}`, its body the file with
//!   `"expected_revision":N` appended: the full replace of `name`,
//!   `max_scopes`, `max_resource_constraints` and `status` (the audiences
//!   change only through their own routes, and the principal keeps its
//!   name), or the short disable.
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`.
//! - An audience add: `POST .../{service}/audiences` with exactly
//!   `{"resource_server_id":"<rs>","expected_revision":N}`; an audience
//!   removal: `DELETE .../{service}/audiences/{rs}` with exactly
//!   `{"expected_revision":N}` (OQ-WR-8).
//!
//! None is gated (`service/src/admin_http/services.rs`: a service identity
//! write is in D3's open group), so no write takes `--acknowledge-widening`
//! and its answer is `{"result":"applied","object":<service identity>}`
//! only: 201 for a create, 200 for every other. The `object` must be of the
//! service read's exact shape, its `tenant_id` the `--tenant`
//! ([`Object::is_service`]), its `id` the `--service` (all but a create),
//! its `revision` the one the service writes: 1 for a create,
//! `--expected-revision` plus one for every other (from 1:
//! [`ExpectedRevision::is_stored`]); for a create and a full replace, its
//! `name`, `status` and `max_scopes` (element for element, in order) those
//! sent, its `max_resource_constraints` an object equal to the one sent as
//! a JSON value (members in any order, a number by its value as the
//! service reads it, [`same_json`]: the service stores it as `jsonb`), and a create's
//! `resource_server_ids` the ones sent, sorted byte-wise; for the short
//! disable, its `status` `disabled`; for an audience add, the
//! `--resource-server` among its `resource_server_ids`, at most 1,024 of
//! them (the service refuses an add to a full set); for a removal, the
//! `--resource-server` not among them (whatever their number: a set
//! written outside the service can be larger). `max_resource_constraints`
//! may be `null` only in the answer of the short disable or of a removal (a
//! stored value the service cannot render; its create, full replace and
//! audience add read it strictly). Any other 2xx, or one of another shape,
//! is [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! write may have been applied.
//!
//! A create or full replace whose body the service never applies as sent
//! ([`ServiceBody::Unaccepted`]) is still sent
//! ([`ServiceWrite::sends_unaccepted_body`]), the refusal the service or
//! the database gives the caller's answer; any 2xx (success) status to it,
//! whole or failed after it, is exit 5 of [`ReadFailure::UnacceptedBody`].
//! An audience is a path value ([`PathValue`]), which the command line
//! checks, so an audience write never sends a value the service refuses as
//! such. The 202 (pending) status to any other write, whole or failed after
//! it, is exit 5 of [`ReadFailure::NeverPending`]: the service applies each
//! write at once and never queues one. No error holds a byte of the body,
//! of the answer or of the command line.

use std::fmt;

use super::{
    body::{
        BodyError, MAX_SERVICE_AUDIENCES, ServiceBody, ServiceCopied, service_create_body,
        service_update_body, whole_number,
    },
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Change, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::Object,
    resource_server_write::holds_list,
    source_write::{Written, classified, is_integer, stored_successor, text},
};

/// Which service identity write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceVerb {
    /// `remote services create`.
    Create,
    /// `remote services update`.
    Update,
    /// `remote services disable`.
    Disable,
    /// `remote services audiences add`.
    AudienceAdd,
    /// `remote services audiences remove`.
    AudienceRemove,
}

/// One service identity write, its body built and checked. `Debug` prints
/// the type's name only.
pub struct ServiceWrite {
    /// The tenant the service is of (`--tenant`).
    tenant: PathValue,
    /// What the write sends.
    target: Target,
}

impl fmt::Debug for ServiceWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServiceWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body and what the service reads of it
    /// ([`service_create_body`]).
    Create { body: Vec<u8>, read: ServiceBody },
    /// An update of `service`, its body (the revision appended to it) and
    /// what the service reads of it ([`service_update_body`]): the short
    /// disable or a full replace.
    Update {
        service: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        read: ServiceBody,
    },
    /// The short disable of `service`.
    Disable {
        service: PathValue,
        expected_revision: ExpectedRevision,
    },
    /// The add (`added`) or the removal of the audience `server` to or from
    /// `service` at `expected_revision`.
    Audience {
        service: PathValue,
        expected_revision: ExpectedRevision,
        server: PathValue,
        added: bool,
    },
}

impl ServiceWrite {
    /// The create of a service of `tenant` from the `--body` file `file`.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn create(tenant: PathValue, file: &[u8]) -> Result<Self, BodyError> {
        let (body, read) = service_create_body(file)?;
        Ok(Self {
            tenant,
            target: Target::Create { body, read },
        })
    }

    /// The update of the service `service` of `tenant` from the `--body`
    /// file `file`, `"expected_revision":N` appended. A stored service is
    /// at a revision from 1 ([`ExpectedRevision::is_stored`]): the command
    /// line refuses an `expected_revision` of 0 before any connection.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn update(
        tenant: PathValue,
        service: PathValue,
        file: &[u8],
        expected_revision: ExpectedRevision,
    ) -> Result<Self, BodyError> {
        let (body, read) = service_update_body(file, expected_revision)?;
        Ok(Self {
            tenant,
            target: Target::Update {
                service,
                expected_revision,
                body,
                read,
            },
        })
    }

    /// The short disable of the service `service` of `tenant`. As for
    /// [`Self::update`], the command line refuses an `expected_revision` of
    /// 0.
    #[must_use]
    pub const fn disable(
        tenant: PathValue,
        service: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Disable {
                service,
                expected_revision,
            },
        }
    }

    /// The add (`added`) or the removal of the audience `server` to or from
    /// the service `service` of `tenant`. As for [`Self::update`], the
    /// command line refuses an `expected_revision` of 0.
    #[must_use]
    pub const fn audience(
        tenant: PathValue,
        service: PathValue,
        server: PathValue,
        added: bool,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Audience {
                service,
                expected_revision,
                server,
                added,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> ServiceVerb {
        match self.target {
            Target::Create { .. } => ServiceVerb::Create,
            Target::Update { .. } => ServiceVerb::Update,
            Target::Disable { .. } => ServiceVerb::Disable,
            Target::Audience { added: true, .. } => ServiceVerb::AudienceAdd,
            Target::Audience { added: false, .. } => ServiceVerb::AudienceRemove,
        }
    }

    /// Whether the write sends the service's short disable: a disable, or
    /// an update whose body file holds `{"status":"disabled"}` alone (a
    /// short disable's body). Its applied state is a disabled
    /// service, whatever else it holds.
    #[must_use]
    pub const fn is_short_disable(&self) -> bool {
        matches!(
            self.target,
            Target::Disable { .. }
                | Target::Update {
                    read: ServiceBody::ShortDisable,
                    ..
                }
        )
    }

    /// Whether the write is a create or full replace whose body the service
    /// never applies as sent (a member missing, one more, or a value the
    /// service or its database refuses). It is sent all
    /// the same; its unknown outcome is reconciled by checking the body, not
    /// by the reads of a write the service may have applied.
    #[must_use]
    pub const fn sends_unaccepted_body(&self) -> bool {
        self.refused().is_some()
    }

    /// Whether the write may send an audience: an audience write, or a
    /// create whose body lists one or that the service does not take as
    /// sent (whatever it holds). An update and a disable never do.
    #[must_use]
    pub fn sends_audiences(&self) -> bool {
        match &self.target {
            Target::Create {
                read: ServiceBody::Copied(copied),
                ..
            } => copied
                .resource_server_ids
                .as_ref()
                .is_some_and(|ids| !ids.is_empty()),
            Target::Create { .. } | Target::Audience { .. } => true,
            Target::Update { .. } | Target::Disable { .. } => false,
        }
    }

    /// The service written (`--service`), none for a create.
    const fn service(&self) -> Option<&PathValue> {
        match &self.target {
            Target::Create { .. } => None,
            Target::Update { service, .. }
            | Target::Disable { service, .. }
            | Target::Audience { service, .. } => Some(service),
        }
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let tenant = &self.tenant;
        match &self.target {
            Target::Create { body, .. } => Request::service_create(tenant, body.clone()),
            Target::Update { service, body, .. } => {
                Request::service_update(tenant, service, body.clone())
            }
            Target::Disable {
                service,
                expected_revision,
            } => Request::service_disable(tenant, service, *expected_revision),
            Target::Audience {
                service,
                expected_revision,
                server,
                added: true,
            } => Request::service_audience_add(tenant, service, server, *expected_revision),
            Target::Audience {
                service,
                expected_revision,
                server,
                added: false,
            } => Request::service_audience_remove(tenant, service, server, *expected_revision),
        }
    }

    /// What the write's dry run must answer: the service principal and the
    /// service identity created, or the `--service` updated (an audience
    /// write updates its set); never pending.
    fn expected(&self) -> Expected<'_> {
        match &self.target {
            Target::Create { .. } => Expected::applied(vec![
                Change::Create("principal"),
                Change::Create("service_identity"),
            ]),
            Target::Update { service, .. }
            | Target::Disable { service, .. }
            | Target::Audience { service, .. } => Expected::update("service_identity", service),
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
    /// docs): the applied service identity.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with [`ReadFailure::UnacceptedBody`]
    /// for any 2xx to a body the service refuses (`Self::refused`); with
    /// [`ReadFailure::NeverPending`] for a 202 to any other.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        let applied_status = if self.service().is_some() { 200 } else { 201 };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |_| false,
        )
    }

    /// Whether `value` is the service identity the write applied (the
    /// module docs).
    fn is_applied(&self, value: &Value) -> bool {
        let revision = match &self.target {
            Target::Create { .. } => Some(1),
            Target::Update {
                expected_revision, ..
            }
            | Target::Disable {
                expected_revision, ..
            }
            | Target::Audience {
                expected_revision, ..
            } => stored_successor(*expected_revision),
        };
        let base = Object::is_service(value, &self.tenant)
            && self
                .service()
                .is_none_or(|service| text(value, "id") == Some(service.as_str()))
            && revision.is_some_and(|revision| is_integer(value, "revision", revision));
        let rendered = matches!(
            value.member("max_resource_constraints"),
            Some(Value::Object(_))
        );
        base && match &self.target {
            Target::Create { read, .. } | Target::Update { read, .. } => match read {
                ServiceBody::Copied(copied) => holds(value, copied),
                ServiceBody::ShortDisable => text(value, "status") == Some("disabled"),
                ServiceBody::Unaccepted => false,
            },
            Target::Disable { .. } => text(value, "status") == Some("disabled"),
            Target::Audience {
                server,
                added: true,
                ..
            } => rendered && holds_audience(value, server) && holds_at_most_added(value),
            Target::Audience {
                server,
                added: false,
                ..
            } => !holds_audience(value, server),
        }
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a create or full
    /// replace whose body the service never applies as sent
    /// ([`ServiceBody::Unaccepted`]); else none.
    const fn refused(&self) -> Option<ReadFailure> {
        match self.target {
            Target::Create {
                read: ServiceBody::Unaccepted,
                ..
            }
            | Target::Update {
                read: ServiceBody::Unaccepted,
                ..
            } => Some(ReadFailure::UnacceptedBody),
            _ => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; else
    /// the 202 (pending), which the service never answers to a service
    /// identity write (`service/src/admin_http/services.rs`:
    /// `Written::Created` and `Written::Updated` only),
    /// [`ReadFailure::NeverPending`]; else none.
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

/// Whether the service identity `value` holds what a create or a full
/// replace sent that the service copies (`copied`): `name` and `status`,
/// `max_scopes` element for element, in order ([`holds_list`]),
/// `max_resource_constraints` an object equal to the one sent as a JSON
/// value ([`same_json`]; never `null`: the service answers a create and a
/// full replace with the object it stored, read strictly), and a create's
/// `resource_server_ids` the ones sent, sorted byte-wise.
fn holds(value: &Value, copied: &ServiceCopied) -> bool {
    text(value, "name") == Some(copied.name.as_str())
        && text(value, "status") == Some(copied.status.as_str())
        && holds_list(value, "max_scopes", &copied.max_scopes)
        && value
            .member("max_resource_constraints")
            .is_some_and(|stored| {
                matches!(stored, Value::Object(_))
                    && same_json(&copied.max_resource_constraints, stored)
            })
        && copied
            .resource_server_ids
            .as_ref()
            .is_none_or(|ids| holds_list(value, "resource_server_ids", ids))
}

/// Whether `stored`, a value the service answers, is `sent`, a value of a
/// body, as `jsonb` keeps it: the same kind; a string, a `true`, a `false`
/// or a `null` the same; an array's elements each the same, in order; an
/// object's members the same names, each value the same, in any order
/// (`jsonb` orders an object's members its own way, and the body names
/// none twice); and a number of the same value ([`same_number`]). A grant
/// write's `resource_constraints` too ([`super::grant_write`]).
pub(super) fn same_json(sent: &Value, stored: &Value) -> bool {
    match (sent, stored) {
        (Value::Number(sent), Value::Number(stored)) => same_number(sent, stored),
        (Value::Array(sent), Value::Array(stored)) => {
            sent.len() == stored.len()
                && sent
                    .iter()
                    .zip(stored)
                    .all(|(sent, stored)| same_json(sent, stored))
        }
        (Value::Object(sent), Value::Object(stored)) => {
            sent.len() == stored.len()
                && sent.iter().all(|(name, sent)| {
                    json::member_in(stored, name).is_some_and(|stored| same_json(sent, stored))
                })
        }
        (sent, stored) => sent == stored,
    }
}

/// Whether the number written `stored` is the number written `sent` as the
/// service stores it. `serde_json` (without `arbitrary_precision`) keeps
/// an integer of 64 bits whole ([`whole_number`]), which `jsonb` keeps and
/// the service writes again as that integer: then `stored` must be that
/// integer, written as one. It reads any other number as a binary64,
/// correctly rounded (`-0` included), which the service writes again in
/// its own form (`1e20`, `100.0`, `0.0`): then `stored` must be of the
/// same binary64 value, and, where `stored` is a whole integer, that
/// integer must be the one the binary64 is written as ([`written_integer`]),
/// which no rounding of `stored` can show.
fn same_number(sent: &str, stored: &str) -> bool {
    if let Some(sent) = whole_number(sent) {
        return whole_number(stored) == Some(sent);
    }
    let Ok(sent) = sent.parse::<f64>() else {
        return false;
    };
    match whole_number(stored) {
        Some(stored) => written_integer(sent) == Some(stored),
        None => stored.parse::<f64>().is_ok_and(|stored| stored == sent),
    }
}

/// The integer the binary64 `value` is written as: its fewest digits that
/// read back as it (what the service stores), if they name an integer.
fn written_integer(value: f64) -> Option<i128> {
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e')?;
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let scale = exponent
        .parse::<i64>()
        .ok()?
        .checked_sub(i64::try_from(fraction.len()).ok()?)?;
    let digits: i128 = format!("{whole}{fraction}").parse().ok()?;
    digits.checked_mul(10_i128.checked_pow(u32::try_from(scale).ok()?)?)
}

/// Whether the service identity `value`'s `resource_server_ids` holds
/// `server`.
fn holds_audience(value: &Value, server: &PathValue) -> bool {
    matches!(value.member("resource_server_ids"), Some(Value::Array(servers))
        if servers.iter().any(|item| item.as_str() == Some(server.as_str())))
}

/// Whether the service identity `value`'s `resource_server_ids` holds at
/// most [`MAX_SERVICE_AUDIENCES`] audiences: the service refuses an add to
/// a full set (`conflict`). A set written outside the service can hold
/// more, so reads and a removal take any size.
fn holds_at_most_added(value: &Value) -> bool {
    matches!(value.member("resource_server_ids"), Some(Value::Array(servers))
        if servers.len() <= MAX_SERVICE_AUDIENCES)
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`ServiceWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_service(
    remote: &Remote<'_>,
    write: &ServiceWrite,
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
