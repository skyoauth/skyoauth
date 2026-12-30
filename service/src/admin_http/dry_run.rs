//! The dry run of an admin write (T13.3; docs/proposals/dry-run-and-diff.md,
//! section 6; public-api API-164): [`run_dry_run`],
//! [`run_write`](super::write::run_write)'s twin, which runs the same write
//! and always rolls it back, and [`Dry`], the [`Runner`] of the routes under
//! `/admin/v1/dry-run/`, which calls it.
//!
//! The answer of a write that would apply names the rows it changes, each
//! read with the renderer and under the read authorization of the `GET`
//! route of its object ([`Target`]): `before` is read first, in the write's
//! transaction, then the write runs, then `after` is read. Only the members
//! that differ are shown. A write that would go pending answers its
//! operation ([`PendingPreview`]).

use std::{fmt, sync::Mutex};

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::{Map, Value};
use sqlx::{PgConnection, Postgres, Transaction};
use tracing::Instrument;

use super::objects::IssuerKeyObject;
use super::operations::{OperationBody, PendingPreview, authorized, store, without_ids};
use super::page_body::unwritable;
use super::write::{
    AcknowledgeWidening, CallFuture, Runner, WriteCall, Written, failed, open_write,
};
use super::{
    AdminHttpError, AdminPeer, AdminState, ErrorCode, actions, assignments, bindings, checkers,
    egress, grants, issuer_keys, keyset_parents, keysets, operators, policy, principals,
    resource_servers, services, sources, tenants,
};
use crate::ids::{IdError, IdGenerator, IdKind};
use crate::operation::{OUTCOME_SUCCESS_SINGLE_ACTOR, OUTCOME_SUCCESS_WIDENING};
use crate::persistence::registry::{
    AdminRole, OperatorScope, RegistryError, get_active_issuer_key,
};

use uncommitted::Uncommitted;

/// The write's transaction, behind a type that cannot commit it: the field
/// is private to this module, which has no method that commits.
mod uncommitted {
    use sqlx::{Postgres, Transaction};

    pub(super) struct Uncommitted(Transaction<'static, Postgres>);

    impl Uncommitted {
        pub(super) fn new(transaction: Transaction<'static, Postgres>) -> Self {
            Self(transaction)
        }

        /// For the write, which takes `&mut`: `commit` takes the
        /// transaction by value, so this cannot give it one to commit.
        pub(super) fn transaction(&mut self) -> &mut Transaction<'static, Postgres> {
            &mut self.0
        }

        /// Rolls back. A failed rollback is not reported: the connection is
        /// discarded with its transaction, which never commits.
        pub(super) async fn discard(self) {
            let _ = self.0.rollback().await;
        }
    }
}

/// The state's generator, keeping every ID it gave: the IDs of a dry run
/// name nothing afterwards, so its answer must not show them.
struct Recorded<'a> {
    generator: &'a dyn IdGenerator,
    ids: Mutex<Vec<String>>,
}

impl Recorded<'_> {
    /// The IDs given so far.
    fn ids(&self) -> Vec<String> {
        // A poisoned lock still holds the IDs: a push does not leave them
        // half-written.
        self.ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl IdGenerator for Recorded<'_> {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        let id = self.generator.new_id(kind)?;
        self.ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(id.clone());
        Ok(id)
    }
}

/// The [`Runner`] of the dry-run routes: [`run_dry_run`], answering
/// [`DryAnswer`]. The body it is given is marked acknowledged
/// ([`AcknowledgeWidening`]), so a widening write runs as acknowledged and
/// the answer says whether it needed it.
#[derive(Debug)]
pub(super) enum Dry {}

impl Runner for Dry {
    type Answer<O, P>
        = DryAnswer
    where
        O: Serialize + Send,
        P: Serialize + Send;

    const COMMITS: bool = false;

    fn prepare<T: AcknowledgeWidening>(body: &mut T) {
        body.acknowledge_widening();
    }

    fn run<'a, const N: usize, O, P, E, F>(
        state: &'a AdminState,
        peer: &'a AdminPeer,
        kinds: [IdKind; N],
        preview: Preview<O>,
        call: F,
    ) -> impl Future<Output = Result<DryAnswer, AdminHttpError>> + Send + 'a
    where
        O: Serialize + Send + 'a,
        P: Previewed + Serialize + Send + 'a,
        E: fmt::Debug + Send + 'a,
        for<'e> AdminHttpError: From<&'e E>,
        F: for<'t> FnOnce(
                &'t mut Transaction<'static, Postgres>,
                WriteCall<'t, N>,
            ) -> CallFuture<'t, Result<Written<O, P>, E>>
            + Send
            + 'a,
    {
        run_dry_run(state, peer, kinds, preview, call)
    }
}

/// What a write would go pending with: the operation it returned
/// ([`OperationBody`]), previewed. A write that never goes pending returns
/// `()`, which is never previewed.
pub(super) trait Previewed {
    /// The preview of the pending operation, without the IDs in `ids`;
    /// `acknowledgement_required` as [`PendingPreview`] shows it.
    fn preview(
        self,
        ids: &[String],
        acknowledgement_required: bool,
    ) -> Result<PendingPreview, RegistryError>;
}

impl Previewed for OperationBody {
    fn preview(
        self,
        ids: &[String],
        acknowledgement_required: bool,
    ) -> Result<PendingPreview, RegistryError> {
        OperationBody::preview(self, ids, acknowledgement_required)
    }
}

impl Previewed for () {
    fn preview(self, _: &[String], _: bool) -> Result<PendingPreview, RegistryError> {
        Err(RegistryError::Other(sqlx::Error::Decode(
            "a write that never goes pending went pending".into(),
        )))
    }
}

/// The rows a write changes, as its handler names them for a dry run: the
/// object of its path, or the objects it creates, found in what it returns.
/// A write's own route ignores it.
pub(super) struct Preview<O> {
    rows: Rows<O>,
    /// The members of the request that no answer shows (a keyset version's
    /// `public_jwks`), so the dry run cannot show them either.
    not_shown: &'static [&'static str],
    /// Whether the write is refused without `acknowledge_widening`, where
    /// the handler knows it from the request alone (a policy toggle:
    /// exactly when it sets `false`). Otherwise the write needs it exactly
    /// when it is widening: when its mode is not `success`.
    acknowledgement_required: Option<bool>,
    /// Whether the write also retires the issuer key that is active, a row
    /// its path does not name (a promotion).
    retires_active_key: bool,
}

enum Rows<O> {
    /// The path's object, which the write changes, or deletes, when the
    /// basis holds.
    Changed {
        target: Target,
        basis: Basis,
        deleted: bool,
    },
    /// The objects the write creates, named by what it returns.
    Created(Creates<O>),
}

/// The objects a create's answer names.
type Creates<O> = Box<dyn FnOnce(&O) -> Vec<Target> + Send>;

/// What `before` must show for the write to have changed the very row it
/// was read from: the write checked the same under its row lock, so a
/// `before` read before another write committed does not hold it.
enum Basis {
    /// The body's `expected_revision`.
    Revision(i64),
    /// `status` `enabled`, for an operator, which has no revision and whose
    /// one change is its disable (the disable's compare-and-set).
    Enabled,
    /// `revoked_at` `null`, for a credential, which has no revision and
    /// whose one change is its revocation (the revocation's compare-and-set,
    /// whatever its `status`).
    Unrevoked,
}

impl Basis {
    fn holds(&self, before: &Value) -> bool {
        match self {
            Self::Revision(revision) => {
                before.get("revision").and_then(Value::as_i64) == Some(*revision)
            }
            Self::Enabled => before.get("status").and_then(Value::as_str) == Some("enabled"),
            Self::Unrevoked => before.get("revoked_at") == Some(&Value::Null),
        }
    }
}

impl<O> Preview<O> {
    /// An update of `target` at `expected_revision`.
    pub(super) fn update(target: Target, expected_revision: i64) -> Self {
        Self::changed(target, Basis::Revision(expected_revision), false)
    }

    /// A disable of `target`, an operator, which has no revision and must be
    /// enabled.
    pub(super) fn disable(target: Target) -> Self {
        Self::changed(target, Basis::Enabled, false)
    }

    /// The revocation of `target`, a credential, which has no revision and
    /// must be unrevoked.
    pub(super) fn revoke(target: Target) -> Self {
        Self::changed(target, Basis::Unrevoked, false)
    }

    /// The delete of `target` at `expected_revision`.
    pub(super) fn delete(target: Target, expected_revision: i64) -> Self {
        Self::changed(target, Basis::Revision(expected_revision), true)
    }

    /// A create, whose objects `created` names from the write's answer.
    pub(super) fn create(created: impl FnOnce(&O) -> Vec<Target> + Send + 'static) -> Self {
        Self {
            rows: Rows::Created(Box::new(created)),
            not_shown: &[],
            acknowledgement_required: None,
            retires_active_key: false,
        }
    }

    /// With the issuer key that is active, which the write retires: its
    /// change comes before the path's object, as the write's events do.
    pub(super) fn retiring_active_issuer_key(self) -> Self {
        Self {
            retires_active_key: true,
            ..self
        }
    }

    /// With the request members `names`, which no answer shows.
    pub(super) fn not_shown(self, names: &'static [&'static str]) -> Self {
        Self {
            not_shown: names,
            ..self
        }
    }

    /// With `required`: whether the write is refused without
    /// `acknowledge_widening`, whatever its mode.
    pub(super) fn acknowledgement_required(self, required: bool) -> Self {
        Self {
            acknowledgement_required: Some(required),
            ..self
        }
    }

    fn changed(target: Target, basis: Basis, deleted: bool) -> Self {
        Self {
            rows: Rows::Changed {
                target,
                basis,
                deleted,
            },
            not_shown: &[],
            acknowledgement_required: None,
            retires_active_key: false,
        }
    }
}

/// An object a write changes, by its path: each is read as the `GET` route
/// of its path reads it, with the same authorization ([`Target::roles`])
/// and renderer ([`Target::read`]).
#[derive(Debug)]
pub(super) enum Target {
    Policy,
    Keyset {
        tenant: String,
        keyset: String,
    },
    KeysetVersion {
        tenant: String,
        keyset: String,
        version: String,
    },
    Source {
        tenant: String,
        source: String,
    },
    Operator {
        admin: String,
    },
    Credential {
        admin: String,
        credential: String,
    },
    RoleBinding {
        binding: String,
    },
    Egress {
        entry: String,
    },
    ResourceServer {
        server: String,
    },
    Assignment {
        server: String,
        assignment: String,
    },
    Action {
        server: String,
        action: String,
    },
    Checker {
        server: String,
        checker: String,
    },
    Tenant {
        tenant: String,
    },
    Principal {
        tenant: String,
        principal: String,
    },
    Service {
        tenant: String,
        service: String,
    },
    Binding {
        tenant: String,
        binding: String,
    },
    Grant {
        tenant: String,
        grant: String,
    },
    IssuerKey {
        kid: String,
    },
}

impl Target {
    /// The object's kind in a change: its table's name.
    fn kind(&self) -> &'static str {
        match self {
            Self::Policy => "instance_security_policy",
            Self::Keyset { .. } => "trust_keyset",
            Self::KeysetVersion { .. } => "trust_keyset_version",
            Self::Source { .. } => "trust_source",
            Self::Operator { .. } => "admin_identity",
            Self::Credential { .. } => "admin_credential",
            Self::RoleBinding { .. } => "admin_role_binding",
            Self::Egress { .. } => "egress_allowlist_entry",
            Self::ResourceServer { .. } => "resource_server",
            Self::Assignment { .. } => "audience_tenant_assignment",
            Self::Action { .. } => "resource_action",
            Self::Checker { .. } => "resource_server_checker",
            Self::Tenant { .. } => "tenant",
            Self::Principal { .. } => "principal",
            Self::Service { .. } => "service_identity",
            Self::Binding { .. } => "principal_binding",
            Self::Grant { .. } => "service_grant",
            Self::IssuerKey { .. } => "issuer_key_version",
        }
    }

    /// The read class of the object's `GET` route: the caller holds an
    /// enabled binding of one of these.
    fn roles(&self) -> Vec<(OperatorScope<'_>, AdminRole)> {
        match self {
            Self::Policy
            | Self::Operator { .. }
            | Self::Credential { .. }
            | Self::RoleBinding { .. }
            | Self::Egress { .. }
            | Self::ResourceServer { .. }
            | Self::Assignment { .. }
            | Self::Action { .. }
            | Self::Checker { .. }
            | Self::IssuerKey { .. } => operators::security_admin().to_vec(),
            Self::Keyset { tenant, .. }
            | Self::KeysetVersion { tenant, .. }
            | Self::Source { tenant, .. }
            | Self::Principal { tenant, .. }
            | Self::Service { tenant, .. }
            | Self::Binding { tenant, .. }
            | Self::Grant { tenant, .. } => keysets::trust_admin(tenant).to_vec(),
            Self::Tenant { tenant } => tenants::readers(tenant).to_vec(),
        }
    }

    /// The members the object shows from another row, which no write of the
    /// object changes. Its revision does not cover them, so another write
    /// committed between the two reads must not show as this one's change.
    fn mirrored(&self) -> &'static [&'static str] {
        match self {
            Self::Tenant { .. } => &["single_actor_mode", "widening_second_approver"],
            // The policy's own row, but written without a revision by the
            // start's mirror (`single_actor_mode`) and the sink forwarder's
            // validation record (the other two); no toggle changes them.
            Self::Policy => &[
                "single_actor_mode",
                "audit_sink_config_digest",
                "audit_sink_validated_at",
            ],
            _ => &[],
        }
    }

    /// The object as its `GET` route answers it, read on `connection`.
    async fn read(&self, connection: &mut PgConnection) -> Result<Value, AdminHttpError> {
        use serde_json::to_value;
        let value = match self {
            Self::Policy => to_value(policy::object(connection).await?),
            Self::Keyset { tenant, keyset } => {
                to_value(keyset_parents::object(connection, tenant, keyset).await?)
            }
            Self::KeysetVersion {
                tenant,
                keyset,
                version,
            } => to_value(keysets::object(connection, tenant, keyset, version).await?),
            Self::Source { tenant, source } => {
                to_value(sources::object(connection, tenant, source).await?)
            }
            Self::Operator { admin } => to_value(operators::operator(connection, admin).await?),
            Self::Credential { admin, credential } => {
                to_value(operators::credential(connection, admin, credential).await?)
            }
            Self::RoleBinding { binding } => {
                to_value(operators::role_binding(connection, binding).await?)
            }
            Self::Egress { entry } => to_value(egress::object(connection, entry).await?),
            Self::ResourceServer { server } => {
                to_value(resource_servers::object(connection, server).await?)
            }
            Self::Assignment { server, assignment } => {
                to_value(assignments::object(connection, server, assignment).await?)
            }
            Self::Action { server, action } => {
                to_value(actions::object(connection, server, action).await?)
            }
            Self::Checker { server, checker } => {
                to_value(checkers::object(connection, server, checker).await?)
            }
            Self::Tenant { tenant } => to_value(tenants::object(connection, tenant).await?),
            Self::Principal { tenant, principal } => {
                to_value(principals::object(connection, tenant, principal).await?)
            }
            Self::Service { tenant, service } => {
                to_value(services::object(connection, tenant, service).await?)
            }
            Self::Binding { tenant, binding } => {
                to_value(bindings::object(connection, tenant, binding).await?)
            }
            Self::Grant { tenant, grant } => {
                to_value(grants::object(connection, tenant, grant).await?)
            }
            Self::IssuerKey { kid } => to_value(issuer_keys::object(connection, kid).await?),
        };
        value.map_err(unwritable)
    }
}

/// A dry run's answer, 200 either way: what an applied write would change,
/// or the operation a pending one would store.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(super) enum DryAnswer {
    Applied(AppliedPreview),
    Pending(PendingPreview),
}

impl IntoResponse for DryAnswer {
    fn into_response(self) -> Response {
        (StatusCode::OK, Json(self)).into_response()
    }
}

/// The answer of a dry run of a write that would apply (public-api
/// API-164).
#[derive(Debug, Serialize)]
pub(super) struct AppliedPreview {
    dry_run: bool,
    /// `success`, `success_widening` or `success_single_actor`: the outcome
    /// of the write's audit events.
    mode: &'static str,
    /// Whether the write would be refused without `acknowledge_widening`.
    acknowledgement_required: bool,
    /// The actions of the audit events the write appended, in order.
    events: Vec<String>,
    /// Each row the write changes: `kind`, `id`, and `before` and `after`
    /// with the members that differ (`null` for a row created or deleted,
    /// and the whole object on its other side).
    changes: Value,
    /// The request members that no answer shows.
    not_shown: &'static [&'static str],
    /// The members of `changes` that held an ID generated by the run, each
    /// a dotted path, sorted; they are `null`.
    generated: Vec<String>,
}

/// The audit events a dry run's write appended, by action and outcome, in
/// order: every event from the first whose ID the run generated, since the
/// write holds the audit chain head until it rolls back. An event of the
/// signature algorithm policy may take an ID the run did not generate.
const EVENTS: &str = "SELECT action, outcome, object_id FROM audit_event \
     WHERE sequence >= (SELECT min(sequence) FROM audit_event WHERE id = ANY($1)) \
     ORDER BY sequence";

/// Runs one write as a dry run: [`run_write`](super::write::run_write)'s
/// steps 1 to 4 (the same function, [`open_write`]), then, in the write's
/// transaction:
///
/// 1. For a write that changes the object of its path, that object as its
///    `GET` route reads it, authorization included. A refusal of this read
///    waits for the write's answer, which wins; a statement that failed (the
///    transaction can run no other) is answered at once.
/// 2. `call`, then `SET CONSTRAINTS ALL IMMEDIATE`, so that the deferred
///    constraint triggers run now rather than at a `COMMIT` that never
///    comes. An error of `call` maps as `run_write` maps it, and one of a
///    deferred trigger as `run_write` maps a failed `COMMIT` that has a
///    SQLSTATE.
/// 3. A pending write answers its operation ([`PendingPreview`]). An
///    applied one: the basis check (the object read in step 1 is the one the
///    write changed, else the retryable 503 `auth_unavailable`), then each
///    object it changed or created read again (a created one under its
///    `GET` route's authorization), then its audit events ([`EVENTS`]).
/// 4. `ROLLBACK`, on every path.
///
/// The write's row locks and the audit chain head's are held until the
/// rollback, as a write holds them until its `COMMIT`. What the run logs is
/// logged all the same: a rollback takes back no log line
/// (`signature_algorithm.flagged` names an object that the dry run did not
/// keep). The whole run is inside a `dry_run` span, which marks them.
pub(super) async fn run_dry_run<const N: usize, O, P, E>(
    state: &AdminState,
    peer: &AdminPeer,
    kinds: [IdKind; N],
    preview: Preview<O>,
    call: impl for<'t> FnOnce(
        &'t mut Transaction<'static, Postgres>,
        WriteCall<'t, N>,
    ) -> CallFuture<'t, Result<Written<O, P>, E>>,
) -> Result<DryAnswer, AdminHttpError>
where
    P: Previewed,
    E: fmt::Debug,
    for<'e> AdminHttpError: From<&'e E>,
{
    let run = async move {
        let recorded = Recorded {
            generator: state.ids.as_ref(),
            ids: Mutex::new(Vec::new()),
        };
        let (transaction, input) = open_write(state, peer, kinds, &recorded).await?;
        let mut held = Uncommitted::new(transaction);
        let answer = observed(held.transaction(), input, preview, call, &recorded).await;
        held.discard().await;
        answer
    };
    run.instrument(tracing::warn_span!("dry_run")).await
}

/// [`run_dry_run`]'s steps 1 to 3, in `transaction`.
async fn observed<const N: usize, O, P, E>(
    transaction: &mut Transaction<'static, Postgres>,
    input: WriteCall<'_, N>,
    preview: Preview<O>,
    call: impl for<'t> FnOnce(
        &'t mut Transaction<'static, Postgres>,
        WriteCall<'t, N>,
    ) -> CallFuture<'t, Result<Written<O, P>, E>>,
    recorded: &Recorded<'_>,
) -> Result<DryAnswer, AdminHttpError>
where
    P: Previewed,
    E: fmt::Debug,
    for<'e> AdminHttpError: From<&'e E>,
{
    let identity = input.public_identity;
    let Preview {
        rows,
        not_shown,
        acknowledgement_required,
        retires_active_key,
    } = preview;
    // A write goes pending only through the gate, which a widening write
    // passes acknowledged.
    let pending_acknowledged = acknowledgement_required.unwrap_or(true);
    let changes = match rows {
        Rows::Changed {
            target,
            basis,
            deleted,
        } => {
            let before = seen(transaction, identity, &target).await;
            if let Err(err) = before
                && !usable(transaction).await
            {
                return Err(err);
            }
            // Read only for a caller who may read the path's key.
            let retiring = if retires_active_key && before.is_ok() {
                active_issuer_key(transaction).await?
            } else {
                None
            };
            let written = written(transaction, input, call).await?;
            // The write found the object, so a `before` that did not was
            // read before the object's create committed.
            let before = before.map_err(|err| {
                if err == AdminHttpError::NOT_FOUND {
                    AdminHttpError::retry(ErrorCode::AuthUnavailable)
                } else {
                    err
                }
            })?;
            if let Err(operation) = written {
                return pending(operation, recorded, pending_acknowledged);
            }
            if !basis.holds(&before) {
                // Another write committed between the read and the write's
                // lock: `before` is not what the write changed.
                return Err(AdminHttpError::retry(ErrorCode::AuthUnavailable));
            }
            let after = if deleted {
                None
            } else {
                let after = target.read(transaction).await?;
                Some(carried(target.mirrored(), &before, after))
            };
            let mut changes = vec![change(target.kind(), Some(before), after)];
            if let Some((active, was)) = retiring {
                let is = active.read(transaction).await?;
                if revision(&is) != revision(&was).map(|was| was + 1) {
                    // Another write changed it before the write's lock.
                    return Err(AdminHttpError::retry(ErrorCode::AuthUnavailable));
                }
                changes.insert(0, change(active.kind(), Some(was), Some(is)));
            }
            changes
        }
        Rows::Created(created) => {
            let object = match written(transaction, input, call).await? {
                Ok(object) => object,
                Err(operation) => return pending(operation, recorded, pending_acknowledged),
            };
            let mut changes = Vec::new();
            for target in created(&object) {
                let after = seen(transaction, identity, &target).await?;
                changes.push(change(target.kind(), None, Some(after)));
            }
            changes
        }
    };
    let ids = recorded.ids();
    let events: Vec<(String, String, String)> = sqlx::query_as(EVENTS)
        .bind(ids.as_slice())
        .fetch_all(&mut **transaction)
        .await
        .map_err(|err| failed::<RegistryError>(&RegistryError::from(err)))?;
    // A promotion's events name the keys it wrote, one each: the changes
    // must be those, or another promotion committed before this one's lock
    // and the key read as active is not the one it retired.
    if retires_active_key
        && !changes
            .iter()
            .map(|change| change["id"].as_str())
            .eq(events.iter().map(|(_, _, object)| Some(object.as_str())))
    {
        return Err(AdminHttpError::retry(ErrorCode::AuthUnavailable));
    }
    let mode = events
        .iter()
        .find_map(|(_, outcome, _)| {
            [OUTCOME_SUCCESS_SINGLE_ACTOR, OUTCOME_SUCCESS_WIDENING]
                .into_iter()
                .find(|mode| mode == outcome)
        })
        .unwrap_or("success");
    let mut changes = Value::Array(changes);
    let mut generated = Vec::new();
    without_ids(&mut changes, "changes", &ids, &mut generated);
    generated.sort();
    Ok(DryAnswer::Applied(AppliedPreview {
        dry_run: true,
        mode,
        acknowledgement_required: acknowledgement_required.unwrap_or(mode != "success"),
        events: events.into_iter().map(|(action, ..)| action).collect(),
        changes,
        not_shown,
        generated,
    }))
}

/// The active issuer key, as its `GET` route answers it; the caller has been
/// authorized for another key's.
async fn active_issuer_key(
    transaction: &mut Transaction<'static, Postgres>,
) -> Result<Option<(Target, Value)>, AdminHttpError> {
    let Some(key) = get_active_issuer_key(&mut **transaction)
        .await
        .map_err(store)?
    else {
        return Ok(None);
    };
    let target = Target::IssuerKey {
        kid: key.kid.clone(),
    };
    let was = IssuerKeyObject::try_from(key).map_err(store)?;
    let was = serde_json::to_value(was).map_err(unwritable)?;
    Ok(Some((target, was)))
}

fn revision(object: &Value) -> Option<i64> {
    object.get("revision").and_then(Value::as_i64)
}

/// The write and its deferred constraints: what it returned when it
/// applied, or the operation it would go pending with.
async fn written<const N: usize, O, P, E>(
    transaction: &mut Transaction<'static, Postgres>,
    input: WriteCall<'_, N>,
    call: impl for<'t> FnOnce(
        &'t mut Transaction<'static, Postgres>,
        WriteCall<'t, N>,
    ) -> CallFuture<'t, Result<Written<O, P>, E>>,
) -> Result<Result<O, P>, AdminHttpError>
where
    E: fmt::Debug,
    for<'e> AdminHttpError: From<&'e E>,
{
    let written = call(transaction, input).await.map_err(|err| failed(&err))?;
    sqlx::raw_sql("SET CONSTRAINTS ALL IMMEDIATE")
        .execute(&mut **transaction)
        .await
        .map_err(|err| failed::<RegistryError>(&RegistryError::from(err)))?;
    Ok(match written {
        Written::Created(object) | Written::Updated(object) => Ok(object),
        Written::Pending(operation) => Err(operation),
    })
}

/// The answer of a write that would go pending.
fn pending<P: Previewed>(
    operation: P,
    recorded: &Recorded<'_>,
    acknowledgement_required: bool,
) -> Result<DryAnswer, AdminHttpError> {
    operation
        .preview(&recorded.ids(), acknowledgement_required)
        .map(DryAnswer::Pending)
        .map_err(|err| failed(&err))
}

/// `target` as its `GET` route answers `identity`: its authorization, then
/// its renderer, in `transaction`.
async fn seen(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &str,
    target: &Target,
) -> Result<Value, AdminHttpError> {
    authorized(transaction, identity, &target.roles()).await?;
    target.read(transaction).await
}

/// Whether `transaction` can still run a statement: a refused read (a
/// missing row, a role not held) leaves it so, a failed statement does not.
async fn usable(transaction: &mut Transaction<'static, Postgres>) -> bool {
    sqlx::raw_sql("SELECT 1")
        .execute(&mut **transaction)
        .await
        .is_ok()
}

/// `after` with `before`'s value of each member in `mirrored`.
fn carried(mirrored: &[&str], before: &Value, mut after: Value) -> Value {
    if let Value::Object(members) = &mut after {
        for &name in mirrored {
            if let Some(value) = before.get(name) {
                members.insert(name.to_owned(), value.clone());
            }
        }
    }
    after
}

/// One change: `kind`, the object's `id` (its `instance_id` for the
/// policy), and `before` and `after` with only the members that differ when
/// both exist; a missing side is `null` and the other is whole.
fn change(kind: &str, before: Option<Value>, after: Option<Value>) -> Value {
    let id = after
        .as_ref()
        .or(before.as_ref())
        .and_then(|object| object.get("id").or_else(|| object.get("instance_id")))
        .cloned()
        .unwrap_or(Value::Null);
    let (before, after) = match (before, after) {
        (Some(Value::Object(before)), Some(Value::Object(after))) => {
            let mut old = Map::new();
            let mut new = Map::new();
            for name in before.keys().chain(after.keys()) {
                let was = before.get(name).cloned().unwrap_or(Value::Null);
                let is = after.get(name).cloned().unwrap_or(Value::Null);
                if was != is && !old.contains_key(name) {
                    old.insert(name.clone(), was);
                    new.insert(name.clone(), is);
                }
            }
            (Value::Object(old), Value::Object(new))
        }
        (before, after) => (before.unwrap_or(Value::Null), after.unwrap_or(Value::Null)),
    };
    serde_json::json!({ "kind": kind, "id": id, "before": before, "after": after })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Basis, Target, carried, change};

    /// A change leaves out the members its object shows from writes its
    /// revision does not cover: a tenant's mirrors of the policy, and the
    /// policy's own mirrored and sink members.
    #[test]
    fn a_change_leaves_out_the_mirrored_members() {
        let tenant = Target::Tenant {
            tenant: "ten_a".to_owned(),
        };
        let before = json!({"id": "ten_a", "single_actor_mode": false,
            "widening_second_approver": true, "revision": 1});
        // The policy changed between the two reads.
        let after = json!({"id": "ten_a", "single_actor_mode": true,
            "widening_second_approver": false, "revision": 2});
        let after = carried(tenant.mirrored(), &before, after);
        assert_eq!(
            change("tenant", Some(before), Some(after)),
            json!({
                "kind": "tenant",
                "id": "ten_a",
                "before": {"revision": 1},
                "after": {"revision": 2},
            })
        );

        // The policy's members that the start's mirror and the sink
        // forwarder write without a revision, changed between the two reads.
        let before = json!({"instance_id": "inst_1", "widening_second_approver": false,
            "single_actor_mode": false, "audit_sink_config_digest": null,
            "audit_sink_validated_at": null, "revision": 1});
        let after = json!({"instance_id": "inst_1", "widening_second_approver": true,
            "single_actor_mode": true, "audit_sink_config_digest": "00ff",
            "audit_sink_validated_at": 1_790_000_000_000_000_i64, "revision": 2});
        let after = carried(Target::Policy.mirrored(), &before, after);
        assert_eq!(
            change("instance_security_policy", Some(before), Some(after)),
            json!({
                "kind": "instance_security_policy",
                "id": "inst_1",
                "before": {"widening_second_approver": false, "revision": 1},
                "after": {"widening_second_approver": true, "revision": 2},
            })
        );
    }

    /// The basis of each object kind: its expected revision, an operator's
    /// `enabled` status, a credential's unset `revoked_at` (whatever its
    /// status: a disabled credential can still be revoked).
    #[test]
    fn a_basis_holds_only_for_the_row_the_write_checks() {
        assert!(Basis::Revision(2).holds(&json!({"revision": 2})));
        assert!(!Basis::Revision(2).holds(&json!({"revision": 3})));
        assert!(Basis::Enabled.holds(&json!({"status": "enabled"})));
        assert!(!Basis::Enabled.holds(&json!({"status": "disabled"})));
        let unrevoked = json!({"status": "disabled", "revoked_at": null});
        assert!(Basis::Unrevoked.holds(&unrevoked));
        assert!(!Basis::Unrevoked.holds(&json!({"status": "disabled", "revoked_at": 1})));
    }

    #[test]
    fn a_change_shows_the_members_that_differ() {
        let before = json!({"id": "a", "name": "x", "list": [1, 2], "revision": 1});
        let after = json!({"id": "a", "name": "x", "list": [1, 2, 3], "revision": 2});
        assert_eq!(
            change("tenant", Some(before.clone()), Some(after.clone())),
            json!({
                "kind": "tenant",
                "id": "a",
                "before": {"list": [1, 2], "revision": 1},
                "after": {"list": [1, 2, 3], "revision": 2},
            })
        );
        assert_eq!(
            change("tenant", None, Some(after.clone())),
            json!({"kind": "tenant", "id": "a", "before": null, "after": after})
        );
        assert_eq!(
            change("tenant", Some(before.clone()), None),
            json!({"kind": "tenant", "id": "a", "before": before, "after": null})
        );
        let policy = json!({"instance_id": "inst_1", "revision": 1});
        assert_eq!(
            change(
                "instance_security_policy",
                Some(policy.clone()),
                Some(policy)
            )["id"],
            json!("inst_1")
        );
    }
}
