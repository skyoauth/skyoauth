//! Demo journey M1a-2 (docs/proposals/demo-walkthroughs.md §1, M1a): two
//! tenants, the same labels, crossed references. The viewer sees two
//! tenants give their objects the same names and each object get its own
//! generated ID; each write by one tenant's `trust_admin` that names the
//! other tenant's object refused with the very error the same write gives
//! for an ID never written, so the refusal tells nothing about the other
//! tenant; and tenant B unable to write on or grant tenant A's audience,
//! while tenant A writes and grants on it. It maps to A49, A29 and A43 (the
//! write side; the exchange side is M2), as `security::a49`,
//! `security::a29` and `security::a43` test them, with the same refusals:
//! the audited writes of `skyoauth_service::admin` here, where those tests
//! call the registry writers, and the bare binding writer, as
//! `security::a29` does. It is a walk-through, not evidence: these tests
//! are not scenario tests, no name in them matches `a\d\d_` and no stage
//! lists them; A29's, A43's and A49's own tests stay the proof.
//!
//! Library level, with captioned library calls as `command` records,
//! against a fresh test database, with `widening_second_approver` off. The
//! admin router (`skyoauth_service::admin_http`) registers write handlers
//! for trust sources, keyset versions and operators, but no route yet for
//! the tenant, workload principal, service principal, binding, grant,
//! resource server, audience assignment or egress entry writes this
//! journey makes, and no listener serves the router until S7b:
//!
//! 1. the setup: two tenants (A and B) through the bare tenant writer (the
//!    `secret_namespace` generator awaits a ruling, IR-034), the instance
//!    bootstrapped with the committed test recovery key (its public key;
//!    the seed is never shown), the egress allowlist entry of the sources'
//!    discovery document, and each tenant's `trust_admin` (the bare
//!    writers, `demo::helpers::operator`);
//! 2. two audiences: two resource servers both named `api`, each assigned
//!    to one tenant only, through the audited writes of the instance
//!    `security_admin` (an audience is unique in the instance, so each
//!    tenant's is its own);
//! 3. the same names in both tenants, each written by its own tenant's
//!    `trust_admin`: a workload `release-pipeline`, a service `deploy-api`
//!    on its tenant's audience, a source `ci`, a binding `release-deploy`
//!    (the bare binding writer: no audited binding write exists yet) and a
//!    grant `release-to-deploy`; ten objects, ten distinct generated IDs,
//!    none a name;
//! 4. each ID is found under its own tenant only: under the other tenant
//!    it is `NotFound`, as an ID of its kind never written;
//! 5. a duplicate name within one tenant is refused naming only the unique
//!    key, no tenant, ID or label (the other tenant's same name never
//!    blocked it);
//! 6. crossed references (A29): tenant B's grant write naming tenant A's
//!    workload as its actor, tenant A's service as its target or tenant
//!    A's binding, and tenant B's binding naming tenant A's source or
//!    workload, are each refused by their `0004` composite foreign key,
//!    the same error, value and text, as the same write naming an ID never
//!    written;
//! 7. a write addressed to tenant A's object through tenant B (A49's
//!    probe): a principal update at its revision and at another, a grant
//!    disable and an audience added to a service identity, each the
//!    `NotFound` of an ID never written;
//! 8. tenant B's `trust_admin` writing in tenant A: one `Unauthorized`, a
//!    different error from the `NotFound` of step 7, but the same for
//!    tenant A as for a tenant never written, and for tenant A's principal
//!    as for one never written;
//! 9. tenant A's audience (A43's write side): tenant B's `trust_admin`
//!    registering it again or updating its resource server is the one
//!    `Unauthorized` an audience never registered or a resource server
//!    never written gives; tenant B's grant, service principal and service
//!    audience naming it are each refused by the assignment foreign key, as
//!    for a resource server never written; tenant A's own service and grant
//!    on it apply (the control).
//!
//! After each class of denial, [`unchanged_line`] (`demo::helpers`, as
//! every helper this journey shares with others) reads every table and the
//! audit chain back against the ledger taken before it
//! ([`crate::security::ledger`]) and fails the journey if anything
//! changed. Every transaction is committed whatever the call returned, so a
//! savepoint's leftovers would show, and is first checked to be usable, not
//! aborted, so a write that failed outside its savepoint fails the journey
//! (`committed`).
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if two objects share an ID or an ID is a name, if an ID is
//! found under the other tenant, if a crossed reference is accepted or
//! refused otherwise than the same write naming an ID never written (its
//! `Debug` and its `Display` are compared), if a refusal names a tenant, an
//! ID or a label, if a control does not apply, or if a denial writes
//! anything.
//!
//! Every ID comes from one `SequentialIds` (seed 0) and every time from
//! the fixed clock [`at`], so two runs give the same transcript
//! ([`two_runs_give_byte_identical_transcripts`]); the golden test
//! ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-2.jsonl` (`runner::finish`).
//!
//! Not shown: the exchange side (M2: a proof from one tenant's source with
//! the other tenant's grant, a name in place of a generated ID at
//! exchange); export and reapply (A49, not built); the `0005` guards of
//! `administrative_operation` (A29: an approve, an audit event or a
//! revocation naming another tenant's operation), which only the
//! registry's test-support operation insert reaches, the second-approver
//! flow refusing another tenant's operation as not found first; and the
//! served form, which needs the remaining S4 write routes (those of the
//! writes above other than the source create; the source, keyset and
//! operator write handlers exist) and the admin listener (S7b, into which
//! S6 is folded).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Display};
use std::time::SystemTime;

use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::admin::{
    self, AdminRequest, AdminWriteError, AssignmentCreate, EgressEntryCreate, GrantCreate,
    PrincipalCreate, ResourceServerCreate, ServiceCreate,
};
use skyoauth_service::ids::{IdKind, test_support::SequentialIds};
use skyoauth_service::operation::{Gated, Submission};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, ActivationState, AdminRole, AssertionProfile, BindingProfile, BootstrapRequest,
        EgressPurpose, GrantMode, InvariantKind, JsonObject, NewPrincipalBinding, NewTenant,
        PrincipalPatch, Profile, RegistryError, ResourceServerChanges, Status, TrustSourceKind,
        bootstrap_instance,
    },
};
use skyoauth_service::trust::submit_create_source;
use sqlx::{Acquire, Postgres, Transaction};

use super::helpers::{TRUST_ANCHOR, at, new_id, operator, strings, unchanged_line};
use super::m1a_9::{on_demand_source, test_recovery_public_key};
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{audit_head, ledger};
use crate::security::wire_fixture::key;

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-2",
    title: "Two tenants, the same labels, crossed references",
};

/// The instance's ID, a UUIDv7 (IR-057); not shown.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000002";
/// The seeds of the operators' keys (`security::wire_fixture::key`): the
/// bootstrapped `security_admin` and the two tenants' `trust_admin`s.
const FIRST: u8 = 0x21;
const TRUST_A: u8 = 0x22;
const TRUST_B: u8 = 0x23;
/// The names both tenants give their objects.
const WORKLOAD: &str = "release-pipeline";
const SERVICE: &str = "deploy-api";
const BINDING: &str = "release-deploy";
const GRANT: &str = "release-to-deploy";
/// The name both resource servers share.
const SERVER_NAME: &str = "api";
/// The `sub` every binding names (the one predicate `generic_production`
/// requires).
const PIPELINE_SUB: &str = "pipeline:example/release";
/// An audience no resource server has.
const UNREGISTERED_AUDIENCE: &str = "https://c.api.example";

/// One tenant as the journey built it: its ID, its `trust_admin`'s key, its
/// audience (the resource server assigned to it alone) and its objects,
/// which the other tenant's have the names of.
#[derive(Default)]
struct Side {
    /// `A` or `B`, as the captions name it.
    label: &'static str,
    id: String,
    key: String,
    audience: String,
    workload: String,
    service: String,
    source: String,
    binding: String,
    grant: String,
}

impl Side {
    /// An admin write's request by this tenant's `trust_admin`, at `now`.
    fn request<'a>(&'a self, ids: &'a SequentialIds, now: SystemTime) -> AdminRequest<'a> {
        AdminRequest {
            public_identity: &self.key,
            ids,
            now,
        }
    }
}

/// Runs `steps` in a transaction of its own and commits it, also after an
/// error, so a refusal shows that the write's savepoint left nothing.
///
/// Before the commit, [`usable`] runs a statement on the same transaction
/// and fails the journey if the transaction is aborted. This pins the
/// savepoint guarantee of `skyoauth_service::admin` ("Errors and
/// rollback": an `Err` leaves the caller's transaction usable), which
/// `trust::submit_create_source` gives the same way. Without it, a write
/// that failed with no savepoint would abort the transaction, PostgreSQL
/// would answer the `COMMIT` with a rollback, and the ledger would show
/// nothing changed while a caller lost its earlier work.
async fn committed<T, E>(
    pool: &PgPool,
    steps: impl AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, E>,
) -> Result<T, E> {
    let mut transaction = pool.begin().await.unwrap();
    let result = steps(&mut transaction).await;
    usable(&mut transaction)
        .await
        .unwrap_or_else(|err| panic!("the transaction is not usable after the write: {err}"));
    transaction.commit().await.unwrap();
    result
}

/// Runs `SELECT 1` on `transaction`: an `Err` (SQLSTATE `25P02`) when an
/// earlier statement failed outside a savepoint and aborted it
/// ([`the_probe_finds_an_aborted_transaction`]).
async fn usable(transaction: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1")
        .execute(&mut **transaction)
        .await
        .map(drop)
}

/// A refusal as the transcript shows it, with its `Debug` and `Display`,
/// which two refusals must share to be the same error.
#[derive(Debug, PartialEq, Eq)]
struct Refused {
    shown: String,
    debug: String,
    display: String,
}

impl Refused {
    /// `result`'s refusal; panics if it was accepted.
    #[track_caller]
    fn of<T, E: Debug + Display>(
        what: &str,
        result: Result<T, E>,
        shown: fn(&E) -> String,
    ) -> Self {
        match result {
            Ok(_) => panic!("{what}: accepted"),
            Err(err) => Self {
                shown: shown(&err),
                debug: format!("{err:?}"),
                display: err.to_string(),
            },
        }
    }

    /// An admin write's refusal.
    #[track_caller]
    fn admin<T>(what: &str, result: Result<T, AdminWriteError>) -> Self {
        Self::of(what, result, admin_refusal)
    }

    /// A registry call's refusal.
    #[track_caller]
    fn registry<T>(what: &str, result: Result<T, RegistryError>) -> Self {
        Self::of(what, result, registry_refusal)
    }
}

/// An admin write's error as a transcript shows it.
fn admin_refusal(err: &AdminWriteError) -> String {
    match err {
        AdminWriteError::Unauthorized => "refused: unauthorized".into(),
        AdminWriteError::Registry(err) => registry_refusal(err),
        _ => "refused: another write error".into(),
    }
}

/// A registry error as a transcript shows it: the variant, and the
/// constraint where it names one.
fn registry_refusal(err: &RegistryError) -> String {
    match err {
        RegistryError::NotFound => "refused: not found".into(),
        RegistryError::StaleRevision => "refused: stale revision".into(),
        RegistryError::AlreadyExists { constraint } => {
            format!("refused: already exists {constraint}")
        }
        RegistryError::Invariant {
            kind: InvariantKind::ForeignKey,
            constraint: Some(constraint),
        } => format!("refused: invariant foreign_key {constraint}"),
        _ => "refused: another registry error".into(),
    }
}

/// The lines of one denial and of its twin: the same call naming what does
/// not exist. Asserts that the denial is `expected` and that the twin is
/// the very same error (its `Debug` and its `Display`).
#[track_caller]
fn denial_lines(
    what: &str,
    (named, denied): (String, Refused),
    (twin, twin_denied): (String, Refused),
    expected: &str,
) -> Vec<String> {
    assert!(
        denied.shown == expected,
        "{what}: {}, where {expected} was expected",
        denied.shown
    );
    assert!(
        denied == twin_denied,
        "{what}: {denied:?}, but the twin naming what does not exist gives {twin_denied:?}"
    );
    vec![
        format!("names {named}"),
        format!("  {}", denied.shown),
        format!("names {twin}"),
        format!("  {}, the same error", twin_denied.shown),
    ]
}

/// A grant input: `actor`'s grant listing `binding`, of `audience`, scope
/// `read`; a delegation to `target`, or a direct grant without one.
fn grant_input(
    name: &str,
    actor: &str,
    target: Option<&str>,
    binding: &str,
    audience: &str,
) -> GrantCreate {
    GrantCreate {
        name: name.into(),
        actor_principal_id: actor.into(),
        target_service_id: target.map(str::to_owned),
        mode: if target.is_some() {
            GrantMode::Delegation
        } else {
            GrantMode::Direct
        },
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: JsonObject::new(),
        max_ttl: 300,
        valid_until: None,
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: vec![binding.into()],
        resource_server_ids: vec![audience.into()],
    }
}

/// The binding `name` of `workload` on `source` in `tenant`:
/// `generic_production`, the pipeline's `sub`.
fn binding_input(
    tenant: &str,
    id: String,
    name: &str,
    source: &str,
    workload: &str,
) -> NewPrincipalBinding {
    NewPrincipalBinding {
        id,
        tenant_id: tenant.into(),
        name: name.into(),
        trust_source_id: source.into(),
        profile: BindingProfile::GenericProduction,
        claim_match_policy: BTreeMap::from([("sub".to_string(), PIPELINE_SUB.to_string())]),
        workload_principal_id: workload.into(),
        status: Status::Enabled,
    }
}

/// The grant write of `new` by `side`'s `trust_admin` in `tenant`,
/// acknowledged as widening, in a committed transaction.
async fn grant_write(
    pool: &PgPool,
    ids: &SequentialIds,
    side: &Side,
    tenant: &str,
    new: &GrantCreate,
    now: SystemTime,
) -> Result<admin::Audited<registry::ServiceGrant>, AdminWriteError> {
    let request = side.request(ids, now);
    committed(pool, async |tx| {
        admin::create_service_grant(tx, &request, tenant, new, true).await
    })
    .await
}

/// The service principal write `name` on `audience` by `side`'s
/// `trust_admin` in its tenant, in a committed transaction.
async fn service_write(
    pool: &PgPool,
    ids: &SequentialIds,
    side: &Side,
    name: &str,
    audience: &str,
    now: SystemTime,
) -> Result<admin::ServiceCreated, AdminWriteError> {
    let request = side.request(ids, now);
    let new = ServiceCreate {
        name: name.into(),
        max_scopes: strings(&["read"]),
        max_resource_constraints: JsonObject::new(),
        resource_server_ids: vec![audience.into()],
        status: Status::Enabled,
    };
    committed(pool, async |tx| {
        admin::create_service_principal(tx, &request, &side.id, &new).await
    })
    .await
}

/// The workload principal write `name` by `side`'s `trust_admin` in
/// `tenant`, in a committed transaction.
async fn workload_write(
    pool: &PgPool,
    ids: &SequentialIds,
    side: &Side,
    tenant: &str,
    now: SystemTime,
) -> Result<admin::Audited<registry::Principal>, AdminWriteError> {
    let request = side.request(ids, now);
    let new = PrincipalCreate {
        name: WORKLOAD.into(),
        status: Status::Enabled,
    };
    committed(pool, async |tx| {
        admin::create_workload_principal(tx, &request, tenant, &new).await
    })
    .await
}

/// The rename of the principal `id` of `tenant` at `revision` by `side`'s
/// `trust_admin`, in a committed transaction.
async fn rename_write(
    pool: &PgPool,
    ids: &SequentialIds,
    side: &Side,
    (tenant, id, revision): (&str, &str, i64),
    now: SystemTime,
) -> Result<admin::Audited<registry::Principal>, AdminWriteError> {
    let request = side.request(ids, now);
    let patch = PrincipalPatch {
        name: Some("taken-over".into()),
        status: None,
    };
    committed(pool, async |tx| {
        admin::update_principal(tx, &request, tenant, id, revision, &patch).await
    })
    .await
}

/// The addition of `audience` to the service identity `service` of
/// `side`'s tenant at revision 1, by its `trust_admin`, in a committed
/// transaction.
async fn add_audience_write(
    pool: &PgPool,
    ids: &SequentialIds,
    side: &Side,
    service: &str,
    audience: &str,
    now: SystemTime,
) -> Result<admin::Audited<registry::ServiceIdentity>, AdminWriteError> {
    let request = side.request(ids, now);
    committed(pool, async |tx| {
        admin::add_service_identity_resource_server(tx, &request, &side.id, service, 1, audience)
            .await
    })
    .await
}

/// What a read found, as a transcript shows it.
fn read_outcome<T>(result: &Result<T, RegistryError>) -> String {
    match result {
        Ok(_) => "found".into(),
        Err(RegistryError::NotFound) => "not found".into(),
        Err(_) => "another registry error".into(),
    }
}

/// The reads of `ids` (a principal, a service identity, a source, a
/// binding and a grant, in that order) under `tenant`, as
/// [`read_outcome`] shows each.
async fn reads(pool: &PgPool, tenant: &str, ids: [&str; 5]) -> Vec<String> {
    let [workload, service, source, binding, grant] = ids;
    vec![
        read_outcome(&registry::get_principal(pool, tenant, workload).await),
        read_outcome(&registry::get_service_identity(pool, tenant, service).await),
        read_outcome(&registry::get_trust_source(pool, tenant, source).await),
        read_outcome(&registry::get_principal_binding(pool, tenant, binding).await),
        read_outcome(&registry::get_service_grant(pool, tenant, grant).await),
    ]
}

/// The one outcome every read of `outcomes` had; panics unless they all
/// had `expected`.
#[track_caller]
fn one_outcome(what: &str, outcomes: &[String], expected: &str) -> String {
    let distinct: BTreeSet<&str> = outcomes.iter().map(String::as_str).collect();
    assert!(
        distinct.len() == 1 && distinct.contains(expected),
        "{what}: {outcomes:?}, where {expected} was expected of each"
    );
    expected.into()
}

/// Runs the journey on `pool` (a fresh test database) and returns its
/// transcript. Panics on any outcome the journey does not expect.
async fn journey(pool: &PgPool) -> Transcript {
    let ids = SequentialIds::new();
    let mut t = Transcript::new(&JOURNEY);
    t.caption("Two tenants, the same labels: each object its own generated ID, each crossed reference refused");
    t.note(
        "Captioned library calls, not the wire: the admin router has trust source, keyset and \
         operator write handlers,\nbut no route yet for the tenant, principal, binding, grant, \
         resource server, assignment or egress writes made here,\nand no listener serves the \
         router until S7b",
    );

    // 1. The setup.
    t.caption(
        "Setup: two tenants, the bootstrapped instance, its egress allowlist, a trust_admin each",
    );
    t.command("registry::test_support::create_tenant(name: \"example-a\"), (name: \"example-b\")");
    let mut sides = Vec::new();
    for (label, name, seed) in [("A", "example-a", TRUST_A), ("B", "example-b", TRUST_B)] {
        let id = new_id(&ids, IdKind::Tenant);
        registry::test_support::create_tenant(
            pool,
            &NewTenant {
                id: id.clone(),
                name: name.into(),
                secret_namespace: format!("ns_{name}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        sides.push(Side {
            label,
            id,
            key: key(seed),
            ..Side::default()
        });
    }
    t.output(&[
        format!("tenant A: {}", sides[0].id),
        format!("tenant B: {}", sides[1].id),
    ]);

    let (first, first_credential, first_binding, bootstrap_event) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
        new_id(&ids, IdKind::AuditEvent),
    );
    t.command("registry::bootstrap_instance(first security_admin, the TEST-ONLY recovery key \"recovery\")");
    let first_key = key(FIRST);
    let recovery_public_key = test_recovery_public_key();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: &first,
            credential_id: &first_credential,
            public_identity: &first_key,
            trust_anchor_ref: TRUST_ANCHOR,
            binding_id: &first_binding,
            recovery_public_key: &recovery_public_key,
            audit_event_id: &bootstrap_event,
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    t.output(&[
        format!("security_admin: {first}"),
        "recovery key: the public key of recovery.test-key.json (its seed is never shown)".into(),
        format!(
            "audit chain intact, last sequence {}",
            count(audit_head(pool).await)
        ),
    ]);
    let first_request = |now| AdminRequest {
        public_identity: &first_key,
        ids: &ids,
        now,
    };

    // Both tenants' sources are the shared builder's: its discovery document
    // is the egress entry's destination.
    let discovery = on_demand_source(&sides[0].id, String::new())
        .discovery_url
        .expect("the source's discovery document");
    t.command(format!(
        "admin::create_egress_entry(oidc_discovery, {discovery})"
    ));
    let request = first_request(at(1));
    let new = EgressEntryCreate {
        purpose: EgressPurpose::OidcDiscovery,
        exact_destination: discovery.clone(),
        status: Status::Enabled,
    };
    let outcome = committed(pool, async |tx| {
        admin::create_egress_entry(tx, &request, &new, true).await
    })
    .await;
    // The gate is off: the create applies at once.
    let entry = match outcome {
        Ok(Gated::Applied(entry)) => entry,
        other => panic!("the egress entry: {other:?}"),
    };
    t.output(&[format!(
        "egress entry: {}, {}, outcome {}",
        entry.row.id, entry.event.action, entry.event.outcome
    )]);

    t.command("registry::test_support::create_admin_identity, _credential, _role_binding (trust_admin of A, of B)");
    let mut lines = Vec::new();
    for (side, seed) in sides.iter().zip([TRUST_A, TRUST_B]) {
        let (admin_id, _) = operator(pool, &ids, seed, AdminRole::TrustAdmin, Some(&side.id)).await;
        lines.push(format!("trust_admin of tenant {}: {admin_id}", side.label));
    }
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(!policy.widening_second_approver && !policy.single_actor_mode);
    lines.push("widening_second_approver: off (a widening grant write applies at once)".into());
    t.output(&lines);

    // 2. Two audiences, one per tenant.
    t.caption("Two audiences, by the instance security_admin: both named \"api\", each assigned to one tenant");
    t.command(
        "admin::create_resource_server(\"api\", https://a.api.example), (\"api\", https://b.api.example)",
    );
    let mut lines = Vec::new();
    for (side, audience) in sides
        .iter_mut()
        .zip(["https://a.api.example", "https://b.api.example"])
    {
        let request = first_request(at(2));
        let new = ResourceServerCreate {
            audience: audience.into(),
            name: SERVER_NAME.into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        };
        let server = committed(pool, async |tx| {
            admin::create_resource_server(tx, &request, &new).await
        })
        .await
        .unwrap_or_else(|err| panic!("the resource server {audience}: {err:?}"));
        assert!(server.row.name == SERVER_NAME && server.row.audience == audience);
        lines.push(format!(
            "tenant {}'s audience: {}, name {}, {}",
            side.label, server.row.id, server.row.name, server.row.audience
        ));
        side.audience = server.row.id;
    }
    assert!(sides[0].audience != sides[1].audience);
    lines.push(
        "one name, two IDs; an audience is unique in the instance, so each tenant's is its own"
            .into(),
    );
    t.output(&lines);

    t.command("admin::create_audience_tenant_assignment(A's api, tenant A only), (B's api, tenant B only)");
    let mut lines = Vec::new();
    for side in &sides {
        let request = first_request(at(3));
        let new = AssignmentCreate {
            resource_server_id: side.audience.clone(),
            tenant_id: side.id.clone(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        };
        let assignment = committed(pool, async |tx| {
            admin::create_audience_tenant_assignment(tx, &request, &new).await
        })
        .await
        .unwrap_or_else(|err| panic!("the assignment to tenant {}: {err:?}", side.label));
        lines.push(format!(
            "tenant {}: assignment {} of {} only",
            side.label, assignment.row.id, assignment.row.resource_server_id
        ));
    }
    t.output(&lines);

    // 3. The same names in both tenants.
    t.caption("The same names in both tenants, each written by its own trust_admin: every ID is generated");
    t.command(format!(
        "admin::create_workload_principal(tenant A, \"{WORKLOAD}\"), (tenant B, \"{WORKLOAD}\")"
    ));
    let mut lines = Vec::new();
    for side in &mut sides {
        let principal = workload_write(pool, &ids, side, &side.id, at(4))
            .await
            .unwrap_or_else(|err| panic!("tenant {}'s workload: {err:?}", side.label));
        assert!(principal.row.name == WORKLOAD && principal.row.tenant_id == side.id);
        lines.push(format!("tenant {}: {}", side.label, principal.row.id));
        side.workload = principal.row.id;
    }
    t.output(&lines);

    t.command(format!(
        "admin::create_service_principal(tenant A, \"{SERVICE}\", A's api), (tenant B, \"{SERVICE}\", B's api)"
    ));
    let mut lines = Vec::new();
    for side in &mut sides {
        let created = service_write(pool, &ids, side, SERVICE, &side.audience, at(5))
            .await
            .unwrap_or_else(|err| panic!("tenant {}'s service: {err:?}", side.label));
        let identity = created.identity.row;
        assert!(identity.name == SERVICE && identity.tenant_id == side.id);
        assert!(identity.resource_server_ids == [side.audience.clone()]);
        lines.push(format!(
            "tenant {}: {}, audience {}",
            side.label,
            identity.id,
            identity.resource_server_ids.join(", ")
        ));
        side.service = identity.id;
    }
    t.output(&lines);

    t.command(
        "trust::submit_create_source(tenant A, \"ci\", oidc_discovery, on_demand_jwt), (tenant B, the same)",
    );
    let mut lines = Vec::new();
    for side in &mut sides {
        let new = on_demand_source(&side.id, new_id(&ids, IdKind::TrustSource));
        // The command above names these fields: they are asserted, not taken
        // on trust from the shared builder.
        assert!(
            new.name == "ci"
                && matches!(new.kind, TrustSourceKind::OidcDiscovery)
                && matches!(new.assertion_profile, AssertionProfile::OnDemandJwt)
                && new.discovery_url.as_deref() == Some(discovery.as_str()),
            "the command text names a \"ci\" oidc_discovery, on_demand_jwt source"
        );
        let (operation, event) = (
            new_id(&ids, IdKind::AdministrativeOperation),
            new_id(&ids, IdKind::AuditEvent),
        );
        let submission = Submission {
            public_identity: &side.key,
            acknowledge_widening: true,
            operation_id: &operation,
            event_id: &event,
            now: at(6),
        };
        let outcome = committed(pool, async |tx| {
            submit_create_source(tx, &submission, &new).await
        })
        .await;
        let source = match outcome {
            Ok(Gated::Applied(row)) => row,
            other => panic!("tenant {}'s source: {other:?}", side.label),
        };
        assert!(source.tenant_id == side.id && source.name == "ci");
        lines.push(format!("tenant {}: {}", side.label, source.id));
        side.source = source.id;
    }
    t.output(&lines);

    t.note("The bare binding writer: no audited binding write exists yet");
    t.command(format!(
        "registry::test_support::create_principal_binding(tenant A, \"{BINDING}\", {WORKLOAD} on ci), (B, the same)"
    ));
    let mut lines = Vec::new();
    for side in &mut sides {
        let new = binding_input(
            &side.id,
            new_id(&ids, IdKind::PrincipalBinding),
            BINDING,
            &side.source,
            &side.workload,
        );
        let row = registry::test_support::create_principal_binding(pool, &new)
            .await
            .unwrap_or_else(|err| panic!("tenant {}'s binding: {err:?}", side.label));
        assert!(row.name == BINDING && row.tenant_id == side.id);
        lines.push(format!(
            "tenant {}: {}, {}",
            side.label,
            row.id,
            row.profile.as_str()
        ));
        side.binding = row.id;
    }
    t.output(&lines);

    t.command(format!(
        "admin::create_service_grant(tenant A, \"{GRANT}\", delegation to {SERVICE}, its api), (B, the same)"
    ));
    let mut lines = Vec::new();
    for side in &mut sides {
        let new = grant_input(
            GRANT,
            &side.workload,
            Some(&side.service),
            &side.binding,
            &side.audience,
        );
        let grant = grant_write(pool, &ids, side, &side.id, &new, at(7))
            .await
            .unwrap_or_else(|err| panic!("tenant {}'s grant: {err:?}", side.label));
        let row = &grant.row;
        assert!(row.name == GRANT && row.tenant_id == side.id);
        assert!(
            row.allowed_binding_ids == new.allowed_binding_ids
                && row.resource_server_ids == new.resource_server_ids
        );
        lines.push(format!(
            "tenant {}: {}, {}, outcome {}",
            side.label, row.id, grant.event.action, grant.event.outcome
        ));
        side.grant = grant.row.id;
    }
    let names = [WORKLOAD, SERVICE, "ci", BINDING, GRANT];
    let objects: Vec<&str> = sides
        .iter()
        .flat_map(|side| {
            [
                side.workload.as_str(),
                side.service.as_str(),
                side.source.as_str(),
                side.binding.as_str(),
                side.grant.as_str(),
            ]
        })
        .collect();
    let distinct: BTreeSet<&str> = objects.iter().copied().collect();
    assert!(distinct.len() == objects.len(), "two objects share an ID");
    for id in &objects {
        for label in names.iter().chain(&[SERVER_NAME]) {
            assert!(!id.contains(label), "the ID {id} holds the name {label}");
        }
    }
    lines.push(format!(
        "{} names, {} objects, {} distinct generated IDs; no ID holds a name",
        names.len(),
        objects.len(),
        distinct.len()
    ));
    t.output(&lines);
    let (a, b) = (&sides[0], &sides[1]);

    // 4. Each ID under its own tenant only.
    t.caption("Each ID is found under its own tenant only; under the other, as an ID never written: not found");
    t.command("registry::get_principal, _service_identity, _trust_source, _principal_binding, _service_grant");
    let never_read = [
        new_id(&ids, IdKind::WorkloadPrincipal),
        new_id(&ids, IdKind::ServicePrincipal),
        new_id(&ids, IdKind::TrustSource),
        new_id(&ids, IdKind::PrincipalBinding),
        new_id(&ids, IdKind::ServiceGrant),
    ];
    let mut lines = Vec::new();
    for (owner, other) in [(a, b), (b, a)] {
        let own = [
            owner.workload.as_str(),
            owner.service.as_str(),
            owner.source.as_str(),
            owner.binding.as_str(),
            owner.grant.as_str(),
        ];
        let found = reads(pool, &owner.id, own).await;
        let crossed = reads(pool, &other.id, own).await;
        let what = format!("tenant {}'s IDs", owner.label);
        lines.push(format!(
            "tenant {}'s 5 IDs under tenant {}: {}; under tenant {}: {}",
            owner.label,
            owner.label,
            one_outcome(&what, &found, "found"),
            other.label,
            one_outcome(&what, &crossed, "not found")
        ));
    }
    let never = [
        never_read[0].as_str(),
        never_read[1].as_str(),
        never_read[2].as_str(),
        never_read[3].as_str(),
        never_read[4].as_str(),
    ];
    let mut outcomes = reads(pool, &a.id, never).await;
    outcomes.extend(reads(pool, &b.id, never).await);
    lines.push(format!(
        "an ID of each kind never written, under either tenant: {}",
        one_outcome("the IDs never written", &outcomes, "not found")
    ));
    t.output(&lines);

    // 5. A duplicate name within a tenant.
    t.caption("A name is unique within its tenant only: a duplicate is refused, naming only the unique key");
    let before = ledger(pool).await;
    t.command(format!(
        "admin::create_workload_principal(tenant B, \"{WORKLOAD}\"), a second time"
    ));
    let refused = Refused::admin(
        "the duplicate",
        workload_write(pool, &ids, b, &b.id, at(8)).await,
    );
    assert!(
        refused.shown == "refused: already exists principal_tenant_id_kind_name_key",
        "the duplicate: {refused:?}"
    );
    // Compared token by token (an ID, a name or a constraint is one token),
    // so the constraint's `principal` does not count as the label `ci`.
    for text in [&refused.debug, &refused.display] {
        let tokens: BTreeSet<&str> = text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .collect();
        for value in objects
            .iter()
            .copied()
            .chain([a.id.as_str(), b.id.as_str(), "example-a", "example-b"])
            .chain(names)
        {
            assert!(
                !tokens.contains(value) && (value.len() < 8 || !text.contains(value)),
                "the duplicate's error {text} names {value}"
            );
        }
    }
    t.output(&[
        refused.shown,
        "it names no tenant, ID or label; tenant A's own release-pipeline never blocked B's".into(),
        unchanged_line(pool, "the duplicate", &before).await,
    ]);

    // 6. Crossed references at write.
    t.caption("Crossed references: tenant B's trust_admin names one of tenant A's objects in a tenant B write");
    t.note(
        "Beside each, the same write naming an ID never written: the same error, value and text\n\
         So the refusal tells nothing about tenant A",
    );
    let before = ledger(pool).await;
    let never_workload = new_id(&ids, IdKind::WorkloadPrincipal);
    let never_service = new_id(&ids, IdKind::ServicePrincipal);
    let never_binding = new_id(&ids, IdKind::PrincipalBinding);
    let never_source = new_id(&ids, IdKind::TrustSource);
    // (what, the field named, what it names, the ID never written, B's
    // grant naming A's object, B's grant naming the ID never written, the
    // constraint)
    let grant_crossings: [(&str, &str, &str, &str, GrantCreate, GrantCreate, &str); 3] = [
        (
            "the actor",
            "actor",
            "tenant A's release-pipeline",
            &never_workload,
            grant_input(
                "crossed",
                &a.workload,
                Some(&b.service),
                &b.binding,
                &b.audience,
            ),
            grant_input(
                "crossed",
                &never_workload,
                Some(&b.service),
                &b.binding,
                &b.audience,
            ),
            "service_grant_actor_principal_id_fkey",
        ),
        (
            "the target",
            "target",
            "tenant A's deploy-api",
            &never_service,
            grant_input(
                "crossed",
                &b.workload,
                Some(&a.service),
                &b.binding,
                &b.audience,
            ),
            grant_input(
                "crossed",
                &b.workload,
                Some(&never_service),
                &b.binding,
                &b.audience,
            ),
            "service_grant_target_service_id_fkey",
        ),
        (
            "the binding",
            "binding",
            "tenant A's release-deploy",
            &never_binding,
            grant_input(
                "crossed",
                &b.workload,
                Some(&b.service),
                &a.binding,
                &b.audience,
            ),
            grant_input(
                "crossed",
                &b.workload,
                Some(&b.service),
                &never_binding,
                &b.audience,
            ),
            "service_grant_binding_binding_id_fkey",
        ),
    ];
    for (i, (what, field, named, never, crossed, twin, constraint)) in
        grant_crossings.iter().enumerate()
    {
        let crossed_id = match *field {
            "actor" => &crossed.actor_principal_id,
            "target" => crossed.target_service_id.as_ref().unwrap(),
            _ => &crossed.allowed_binding_ids[0],
        };
        t.command(format!(
            "admin::create_service_grant(tenant B, \"crossed\", {field}: {named}), then {field}: never written"
        ));
        let now = at(10 + i as u64);
        let denied = Refused::admin(what, grant_write(pool, &ids, b, &b.id, crossed, now).await);
        let twin_denied = Refused::admin(what, grant_write(pool, &ids, b, &b.id, twin, now).await);
        t.output(&denial_lines(
            what,
            (format!("{named}: {crossed_id}"), denied),
            (format!("an ID never written: {never}"), twin_denied),
            &format!("refused: invariant foreign_key {constraint}"),
        ));
    }

    // (what, the field named, what it names, A's object, the ID never
    // written, the constraint)
    let binding_crossings: [(&str, &str, &str, &str, &str, &str); 2] = [
        (
            "the binding's source",
            "source",
            "tenant A's ci",
            &a.source,
            &never_source,
            "principal_binding_trust_source_id_fkey",
        ),
        (
            "the binding's workload",
            "workload",
            "tenant A's release-pipeline",
            &a.workload,
            &never_workload,
            "principal_binding_workload_principal_id_fkey",
        ),
    ];
    for (i, (what, field, named, crossed_id, never, constraint)) in
        binding_crossings.into_iter().enumerate()
    {
        t.command(format!(
            "registry::test_support::create_principal_binding(tenant B, {field}: {named}), then never written"
        ));
        let input = |named: &str| {
            let (source, workload) = if field == "source" {
                (named, b.workload.as_str())
            } else {
                (b.source.as_str(), named)
            };
            binding_input(
                &b.id,
                new_id(&ids, IdKind::PrincipalBinding),
                "crossed",
                source,
                workload,
            )
        };
        let denied = Refused::registry(
            what,
            registry::test_support::create_principal_binding(pool, &input(crossed_id)).await,
        );
        let twin_denied = Refused::registry(
            what,
            registry::test_support::create_principal_binding(pool, &input(never)).await,
        );
        let mut lines = denial_lines(
            what,
            (format!("{named}: {crossed_id}"), denied),
            (format!("an ID never written: {never}"), twin_denied),
            &format!("refused: invariant foreign_key {constraint}"),
        );
        if i + 1 == binding_crossings.len() {
            lines.push(unchanged_line(pool, "the crossed references", &before).await);
        }
        t.output(&lines);
    }

    // 7. A write addressed to A's object through B.
    t.caption("A write addressed to tenant A's object through tenant B finds nothing, as an ID never written");
    let before = ledger(pool).await;
    t.command("admin::update_principal(tenant B, tenant A's release-pipeline, revision 1), then never written");
    let denied = Refused::admin(
        "the rename at revision 1",
        rename_write(pool, &ids, b, (&b.id, &a.workload, 1), at(20)).await,
    );
    let at_two = Refused::admin(
        "the rename at revision 2",
        rename_write(pool, &ids, b, (&b.id, &a.workload, 2), at(20)).await,
    );
    assert!(denied == at_two, "another revision gives another error");
    let twin = Refused::admin(
        "the rename of an ID never written",
        rename_write(pool, &ids, b, (&b.id, &never_workload, 1), at(20)).await,
    );
    let mut lines = denial_lines(
        "the rename",
        (
            format!("tenant A's release-pipeline: {}", a.workload),
            denied,
        ),
        (format!("an ID never written: {never_workload}"), twin),
        "refused: not found",
    );
    lines.push(format!(
        "at revision 2 as well: {}, never a stale revision",
        at_two.shown
    ));
    t.output(&lines);

    t.command(
        "admin::disable_service_grant(tenant B, tenant A's release-to-deploy, revision 1), then never written",
    );
    let never_grant = new_id(&ids, IdKind::ServiceGrant);
    let mut denials = Vec::new();
    for grant in [&a.grant, &never_grant] {
        let request = b.request(&ids, at(21));
        denials.push(Refused::admin(
            "the grant disable",
            committed(pool, async |tx| {
                admin::disable_service_grant(tx, &request, &b.id, grant, 1).await
            })
            .await,
        ));
    }
    let twin = denials.pop().unwrap();
    let denied = denials.pop().unwrap();
    t.output(&denial_lines(
        "the grant disable",
        (format!("tenant A's release-to-deploy: {}", a.grant), denied),
        (format!("an ID never written: {never_grant}"), twin),
        "refused: not found",
    ));

    t.command(
        "admin::add_service_identity_resource_server(tenant B, tenant A's deploy-api, B's api), then never written",
    );
    let denied = Refused::admin(
        "the audience added to A's service",
        add_audience_write(pool, &ids, b, &a.service, &b.audience, at(22)).await,
    );
    let twin = Refused::admin(
        "the audience added to a service never written",
        add_audience_write(pool, &ids, b, &never_service, &b.audience, at(22)).await,
    );
    let mut lines = denial_lines(
        "the audience added",
        (format!("tenant A's deploy-api: {}", a.service), denied),
        (format!("an ID never written: {never_service}"), twin),
        "refused: not found",
    );
    lines.push(unchanged_line(pool, "the writes through tenant B", &before).await);
    t.output(&lines);

    // 8. B's trust_admin writing in tenant A.
    t.caption("Tenant B's trust_admin writing in tenant A: one Unauthorized, as in a tenant never written");
    let before = ledger(pool).await;
    let never_tenant = new_id(&ids, IdKind::Tenant);
    t.command(format!(
        "admin::create_workload_principal(tenant A, \"{WORKLOAD}\") by B's trust_admin, then a tenant never written"
    ));
    let denied = Refused::admin(
        "the create in tenant A",
        workload_write(pool, &ids, b, &a.id, at(30)).await,
    );
    let twin = Refused::admin(
        "the create in a tenant never written",
        workload_write(pool, &ids, b, &never_tenant, at(30)).await,
    );
    t.output(&denial_lines(
        "the create in tenant A",
        (format!("tenant A: {}", a.id), denied),
        (format!("a tenant never written: {never_tenant}"), twin),
        "refused: unauthorized",
    ));

    t.command("admin::update_principal(tenant A, its release-pipeline) by B's trust_admin, then one never written");
    let denied = Refused::admin(
        "the rename in tenant A",
        rename_write(pool, &ids, b, (&a.id, &a.workload, 1), at(31)).await,
    );
    let twin = Refused::admin(
        "the rename of a principal never written in tenant A",
        rename_write(pool, &ids, b, (&a.id, &never_workload, 1), at(31)).await,
    );
    let mut lines = denial_lines(
        "the rename in tenant A",
        (
            format!("tenant A's release-pipeline: {}", a.workload),
            denied,
        ),
        (format!("an ID never written: {never_workload}"), twin),
        "refused: unauthorized",
    );
    lines.push(
        "not the not found of a write through tenant B: this key may not write in tenant A, \
         whatever exists there"
            .into(),
    );
    lines.push(unchanged_line(pool, "the writes in tenant A", &before).await);
    t.output(&lines);

    // 9. Tenant A's audience (A43, the write side).
    t.caption("Tenant A's audience: tenant B's trust_admin can neither write on it nor grant it");
    let before = ledger(pool).await;
    let never_server = new_id(&ids, IdKind::ResourceServer);
    let a_audience = registry::get_resource_server(pool, &a.audience)
        .await
        .unwrap();
    t.command(format!(
        "admin::create_resource_server(\"api\", {}) by B's trust_admin, then an audience never registered",
        a_audience.audience
    ));
    let mut denials = Vec::new();
    for audience in [a_audience.audience.as_str(), UNREGISTERED_AUDIENCE] {
        let request = b.request(&ids, at(40));
        let new = ResourceServerCreate {
            audience: audience.into(),
            name: SERVER_NAME.into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        };
        denials.push(Refused::admin(
            "the resource server by B",
            committed(pool, async |tx| {
                admin::create_resource_server(tx, &request, &new).await
            })
            .await,
        ));
    }
    let twin = denials.pop().unwrap();
    let denied = denials.pop().unwrap();
    let mut lines = denial_lines(
        "the resource server by B",
        (
            format!("tenant A's audience: {}", a_audience.audience),
            denied,
        ),
        (
            format!("an audience never registered: {UNREGISTERED_AUDIENCE}"),
            twin,
        ),
        "refused: unauthorized",
    );
    lines.push("instance authority: refused before the audience is looked up".into());
    t.output(&lines);

    t.command("admin::update_resource_server(tenant A's api, revision 1) by B's trust_admin, then never written");
    let mut denials = Vec::new();
    for server in [&a.audience, &never_server] {
        let request = b.request(&ids, at(41));
        let changes = ResourceServerChanges {
            name: "taken-over".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        };
        denials.push(Refused::admin(
            "the resource server update by B",
            committed(pool, async |tx| {
                admin::update_resource_server(tx, &request, server, 1, &changes).await
            })
            .await,
        ));
    }
    let twin = denials.pop().unwrap();
    let denied = denials.pop().unwrap();
    t.output(&denial_lines(
        "the resource server update by B",
        (format!("tenant A's api: {}", a.audience), denied),
        (format!("an ID never written: {never_server}"), twin),
        "refused: unauthorized",
    ));

    t.command("admin::create_service_grant(tenant B, \"crossed\", direct, audience: A's api), then never written");
    let mut denials = Vec::new();
    for server in [&a.audience, &never_server] {
        let new = grant_input("crossed", &b.workload, None, &b.binding, server);
        denials.push(Refused::admin(
            "B's grant of A's audience",
            grant_write(pool, &ids, b, &b.id, &new, at(42)).await,
        ));
    }
    let twin = denials.pop().unwrap();
    let denied = denials.pop().unwrap();
    t.output(&denial_lines(
        "B's grant of A's audience",
        (format!("tenant A's api: {}", a.audience), denied),
        (format!("an ID never written: {never_server}"), twin),
        "refused: invariant foreign_key service_grant_resource_server_assignment_fkey",
    ));

    t.command("admin::create_service_principal(tenant B, \"audit-api\", audience: A's api), then never written");
    let denied = Refused::admin(
        "B's service on A's audience",
        service_write(pool, &ids, b, "audit-api", &a.audience, at(43)).await,
    );
    let twin = Refused::admin(
        "B's service on a resource server never written",
        service_write(pool, &ids, b, "audit-api", &never_server, at(43)).await,
    );
    t.output(&denial_lines(
        "B's service on A's audience",
        (format!("tenant A's api: {}", a.audience), denied),
        (format!("an ID never written: {never_server}"), twin),
        "refused: invariant foreign_key service_identity_resource_server_assignment_fkey",
    ));

    t.command(
        "admin::add_service_identity_resource_server(tenant B, B's deploy-api, A's api), then never written",
    );
    let denied = Refused::admin(
        "A's audience added to B's service",
        add_audience_write(pool, &ids, b, &b.service, &a.audience, at(44)).await,
    );
    let twin = Refused::admin(
        "a resource server never written added to B's service",
        add_audience_write(pool, &ids, b, &b.service, &never_server, at(44)).await,
    );
    let mut lines = denial_lines(
        "A's audience added to B's service",
        (format!("tenant A's api: {}", a.audience), denied),
        (format!("an ID never written: {never_server}"), twin),
        "refused: invariant foreign_key service_identity_resource_server_assignment_fkey",
    );
    lines.push(unchanged_line(pool, "tenant B on tenant A's audience", &before).await);
    t.output(&lines);

    t.caption("Control: tenant A writes and grants on its own audience");
    t.command(
        "admin::create_service_principal(tenant A, \"audit-api\", audience: A's api) by A's trust_admin",
    );
    let created = service_write(pool, &ids, a, "audit-api", &a.audience, at(45))
        .await
        .unwrap_or_else(|err| panic!("A's service on its audience: {err:?}"));
    let identity = &created.identity;
    assert!(identity.row.resource_server_ids == [a.audience.clone()]);
    t.output(&[
        format!(
            "applied: {}, audience {}",
            identity.row.id,
            identity.row.resource_server_ids.join(", ")
        ),
        format!(
            "  {}, outcome {}",
            identity.event.action, identity.event.outcome
        ),
    ]);
    t.command("admin::create_service_grant(tenant A, \"release-direct\", direct, audience: A's api) by A's trust_admin");
    let new = grant_input("release-direct", &a.workload, None, &a.binding, &a.audience);
    let grant = grant_write(pool, &ids, a, &a.id, &new, at(46))
        .await
        .unwrap_or_else(|err| panic!("A's grant of its audience: {err:?}"));
    assert!(
        grant.row.resource_server_ids == [a.audience.clone()]
            && grant.event.outcome == "success_widening"
    );
    t.output(&[
        format!(
            "applied: {}, audience {}",
            grant.row.id,
            grant.row.resource_server_ids.join(", ")
        ),
        format!("  {}, outcome {}", grant.event.action, grant.event.outcome),
    ]);

    t.note(
        "Not shown: the exchange side (M2), export and reapply (not built), and the operation \
         guards of A29\nNot served yet: the remaining write routes (S4) and the admin listener \
         (S7b)",
    );
    t.caption("The same names, distinct IDs; a crossed reference is refused as if the object were never written");
    t
}

/// The journey on a fresh test database, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let transcript = journey(&pool).await;
    let secrets = Secrets::for_database(&db);
    db.drop([pool]).await;
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-2.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// The probe of [`committed`] can fail: after a statement that fails inside
/// a savepoint rolled back, [`usable`] succeeds; after one that fails
/// outside a savepoint, it fails with SQLSTATE `25P02`
/// (`in_failed_sql_transaction`), the aborted transaction whose `COMMIT`
/// would roll back.
#[tokio::test]
async fn the_probe_finds_an_aborted_transaction() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let failing = "SELECT 1 / 0";

    let mut transaction = pool.begin().await.unwrap();
    let mut savepoint = transaction.begin().await.unwrap();
    assert!(sqlx::query(failing).execute(&mut *savepoint).await.is_err());
    savepoint.rollback().await.unwrap();
    usable(&mut transaction)
        .await
        .expect("a failure inside a rolled-back savepoint leaves the transaction usable");
    transaction.rollback().await.unwrap();

    let mut transaction = pool.begin().await.unwrap();
    assert!(
        sqlx::query(failing)
            .execute(&mut *transaction)
            .await
            .is_err()
    );
    let err = usable(&mut transaction)
        .await
        .expect_err("a failure outside a savepoint aborts the transaction");
    let code = err
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned());
    assert_eq!(code.as_deref(), Some("25P02"), "{err}");
    transaction.rollback().await.unwrap();

    db.drop([pool]).await;
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
