//! Demo journey M1a-1 (docs/proposals/demo-walkthroughs.md §1, M1a):
//! provision an empty installation with no SQL. The viewer sees a fresh
//! database with no instance, then the first `security_admin` bootstrapped,
//! an egress allowlist entry, a tenant, its `trust_admin`, an audience, a
//! workload, a service, a trust source and a grant, each created through a
//! library write with a generated ID and its revision; then every object
//! read back with its `get_*` reader, equal to what was written, and the
//! audit chain verified intact. One step shows a missing role refused: the
//! instance `security_admin`, which holds no `trust_admin` binding in the
//! tenant, writes the trust source and is `Unauthorized`, with nothing
//! written (A48's "missing roles deny"; `demo::m1a_6` shows the full set of
//! refusals). It maps to A48 (the workload chain), A32 and A64, partially:
//! `security::a48` and `security::a32` bootstrap through the same
//! `bootstrap_instance`, and `security::a48` also drives the audited admin
//! writes and their `Unauthorized`; of A32 and A64 only the stored recovery
//! key is shown (the signed recovery is `demo::m1a_5`'s, the offline chain
//! A64's own). It is a walk-through, not evidence: these tests are not
//! scenario tests, no name in them matches `a\d\d_` and no stage lists
//! them; A48's, A32's and A64's own tests stay the proof.
//!
//! Library level, with captioned library calls as `command` records,
//! against a fresh test database, with `widening_second_approver` off. No
//! `psql` and no SQL by the viewer: every row comes from a service library
//! writer. The admin router (`skyoauth_service::admin_http`) registers
//! write handlers for trust sources, keyset versions and operators, but no
//! route yet for the tenant, workload principal, service principal,
//! binding, grant, resource server, audience assignment or egress entry
//! writes this journey makes, and no listener serves the router until S7b:
//!
//! 1. the empty database: no recovery state (bootstrap open), an empty
//!    audit chain, and rows only in the four tables the migrations fill
//!    (no operator, no tenant);
//! 2. the bootstrap (`registry::bootstrap_instance`, the library call, not
//!    the deployment-local socket): the first `security_admin` with its
//!    credential and role binding, and the committed TEST-ONLY recovery key
//!    (its public key; the seed is never shown), in one transaction; its
//!    input is the test-only `BootstrapRequest`, which takes the key's
//!    identity string, not a DER SPKI (`InstanceBootstrap` takes one), and
//!    the audited enrollment with a real DER key builder is a tasks row,
//!    not built here;
//! 3. the egress allowlist entry of the trust source's discovery document,
//!    by the `security_admin` (`admin::create_egress_entry`; the gate is
//!    off, so it applies at once);
//! 4. a tenant through the bare tenant writer (the `secret_namespace`
//!    generator awaits a ruling, IR-034) and its `trust_admin` through the
//!    bare operator writers (`demo::helpers::operator`), as `demo::m1a_2`
//!    and `demo::m1a_3` write theirs;
//! 5. an audience: a resource server and its assignment to the tenant,
//!    through the audited writes of the `security_admin`;
//! 6. a workload principal and a service principal with its identity on
//!    that audience, through the audited writes of the `trust_admin`;
//! 7. the trust source (`trust::submit_create_source`): first by the
//!    `security_admin`, refused `Unauthorized` with nothing written (a
//!    missing role: roles do not inherit), then by the `trust_admin`,
//!    applied;
//! 8. a binding of the workload on that source, through the bare binding
//!    writer (no audited binding write exists yet), and a grant of the
//!    workload to the service on the audience through the S3b grant write
//!    (`admin::create_service_grant`);
//! 9. the read-back: each object through its `get_*` reader
//!    (`registry::get_admin_identity`, `get_admin_credential`,
//!    `get_admin_role_binding`, `get_recovery_state`,
//!    `get_instance_security_policy`, `get_egress_allowlist_entry`,
//!    `get_tenant`, `get_resource_server`, `get_audience_tenant_assignment`,
//!    `get_principal`, `get_service_identity`, `get_trust_source`,
//!    `get_principal_binding`, `get_service_grant`) equals the row its
//!    write returned and holds the values the journey wrote;
//! 10. the audit chain, through the shared ledger helper
//!     (`crate::security::ledger::audit_head`, `registry::verify_audit_chain`):
//!     intact, with one event per audited write and none for the bare
//!     writers or the refusal.
//!
//! The chain read is library level only: no route serves or lists audit
//! events (the served audit read is what M1a-7 waits for), and the journey
//! reads each object back with its `get_*` reader, not from an audit event
//! list.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if the database is not empty at the start, if a write does
//! not apply, writes other values than requested or its event names another
//! action, object or revision, if a reader returns another row, if the
//! missing role is not refused with `Unauthorized` or the refusal writes
//! anything ([`unchanged_line`], `demo::helpers`, as every helper this
//! journey shares with others), or if the chain is broken or holds another
//! number of events. Every transaction of an audited write or the source
//! write is committed whatever the call returned, after a probe that it is
//! still usable (`demo::helpers::committed`).
//!
//! Every ID comes from one `SequentialIds` (seed 0): the audited writes
//! take theirs from the request's generator, the bare writers and the
//! source write from the journey's calls of the same generator; every time
//! comes from the fixed clock [`at`], so two runs give the same transcript
//! ([`two_runs_give_byte_identical_transcripts`]); the golden test
//! ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-1.jsonl` (`runner::finish`).
//!
//! Not shown: library level only, so not the bootstrap on the
//! deployment-local socket as raw JSON lines (`demo::m1a_5` drives that
//! socket for recovery), the served writes (the remaining S4 write routes,
//! the audited operator enrollment's route of S5, and the admin listener of
//! S7b, into which S6 is folded), the presented key's canonicalization
//! (S7), the remote mTLS client (S9) and the workstation binary's admin
//! commands (T13.3); an audited tenant write (IR-034), an audited binding
//! write (none exists) and the audited operator enrollment
//! (`admin::enroll_operator`, which `security::a48` drives; the
//! `trust_admin` here comes from the bare writers); a keyset (the trust
//! source alone is shown); and an audit event list (no audit read exists).

use std::fmt::Debug;

use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::admin::{
    self, AssignmentCreate, Audited, EgressEntryCreate, PrincipalCreate, ResourceServerCreate,
    ServiceCreate,
};
use skyoauth_service::ids::{IdKind, test_support::SequentialIds};
use skyoauth_service::operation::{Gated, Submission};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminRole, AssertionProfile, BootstrapRequest, EgressPurpose, GrantMode, JsonObject,
        NewTenant, Profile, RegistryError, Status, TrustSourceKind, bootstrap_instance,
    },
};
use skyoauth_service::trust::{SourceWriteError, submit_create_source};

use super::helpers::{
    TRUST_ANCHOR, at, binding_input, committed, grant_input, new_id, operator, request, strings,
    unchanged_line,
};
use super::m1a_9::{on_demand_source, test_recovery_public_key};
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{audit_head, ledger};
use crate::security::source_rows::stored;
use crate::security::wire_fixture::key;

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-1",
    title: "Provision an empty installation with no SQL",
};

/// The instance's ID, a UUIDv7 (IR-057); not shown.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000001";
/// The seeds of the operators' keys (`security::wire_fixture::key`): the
/// bootstrapped `security_admin` and the tenant's `trust_admin`.
const FIRST: u8 = 0x11;
const TRUST: u8 = 0x12;
/// The names the journey gives its objects.
const TENANT: &str = "example";
const SERVER_NAME: &str = "deploy";
const AUDIENCE: &str = "https://deploy.example";
const WORKLOAD: &str = "release-pipeline";
const SERVICE: &str = "deploy-api";
const BINDING: &str = "release-deploy";
const GRANT: &str = "release-to-deploy";
/// The tables the migrations alone fill (the migration ledger, the schema
/// row, the audit chain's head at sequence 0 and the audit sink's cursor),
/// byte-wise: every other table of a fresh database is empty.
const MIGRATION_ROWS: [&str; 4] = [
    "_sqlx_migrations",
    "audit_chain_head",
    "audit_sink_cursor",
    "schema_info",
];

/// An audited write's event as a transcript shows it, after asserting that
/// it records `action` on `object_id` at `revision`, outcome `outcome`.
#[track_caller]
fn event_line<T>(
    audited: &Audited<T>,
    action: &str,
    object_id: &str,
    revision: i64,
    outcome: &str,
) -> String {
    let event = &audited.event;
    assert!(
        event.action == action
            && event.object_id == object_id
            && event.new_revision == Some(revision)
            && event.outcome == outcome,
        "{action} of {object_id}: another event"
    );
    format!(
        "  event {}: {}, sequence {}, outcome {}",
        event.id,
        event.action,
        count(event.sequence),
        event.outcome
    )
}

/// The line of one object read back: `shown`, after asserting that its
/// reader's `read` equals the row its write returned.
#[track_caller]
fn read_back<T: PartialEq + Debug>(
    what: &str,
    read: Result<T, RegistryError>,
    written: &T,
    shown: String,
) -> String {
    let read = read.unwrap_or_else(|err| panic!("{what}: not read back: {err:?}"));
    assert!(
        read == *written,
        "{what}: read back {read:?}, but written {written:?}"
    );
    format!("{shown}: as written")
}

/// The lines of the operator `admin_id` (`role`, as the transcript names
/// it) read back, after asserting that its identity is enabled and its
/// credential `credential_id` belongs to it, holds `key` under
/// [`TRUST_ANCHOR`], is enabled and is not revoked.
async fn operator_lines(
    pool: &PgPool,
    role: &str,
    admin_id: &str,
    credential_id: &str,
    key: &str,
) -> [String; 2] {
    let identity = registry::get_admin_identity(pool, admin_id)
        .await
        .unwrap_or_else(|err| panic!("the {role}: not read back: {err:?}"));
    assert!(
        identity.id == admin_id && identity.status == Status::Enabled,
        "the {role}: {identity:?}"
    );
    let credential = registry::get_admin_credential(pool, credential_id)
        .await
        .unwrap_or_else(|err| panic!("the {role}'s credential: not read back: {err:?}"));
    assert!(
        (
            credential.id.as_str(),
            credential.admin_id.as_str(),
            credential.public_identity.as_str(),
            credential.trust_anchor_ref.as_str(),
            credential.status,
            credential.revoked_at,
        ) == (
            credential_id,
            admin_id,
            key,
            TRUST_ANCHOR,
            Status::Enabled,
            None
        ),
        "the {role}'s credential was not written as requested: {credential:?}"
    );
    [
        format!("{role} {admin_id}: {}", identity.status.as_str()),
        format!(
            "  credential {credential_id}: its key, {}, {}, not revoked: as written",
            credential.trust_anchor_ref,
            credential.status.as_str()
        ),
    ]
}

/// Runs the journey on `pool` (a fresh test database) and returns its
/// transcript. Panics on any outcome the journey does not expect.
async fn journey(pool: &PgPool) -> Transcript {
    let ids = SequentialIds::new();
    let mut t = Transcript::new(&JOURNEY);
    t.caption(
        "No SQL: each object through a library write, its ID generated, read back; the chain read at library level only",
    );
    t.note(
        "Captioned library calls on a fresh test database: no psql, no SQL by the viewer\n\
         Library level only: the admin router has trust source, keyset and operator write \
         handlers, but no route yet\nfor the tenant, principal, binding, grant, resource \
         server, assignment or egress writes made here,\nand no listener serves the router \
         until S7b; the bootstrap is the library call, not the local socket\n\
         Each object is read back with its get_* reader, and the audit chain is verified at \
         library level only:\nno audit read is served or listed yet (the served audit read \
         blocks M1a-7)",
    );

    // 1. The empty database.
    t.caption("An empty database: no instance, no operator, no tenant, an empty audit chain");
    t.command("registry::get_recovery_state(), registry::verify_audit_chain()");
    let empty = ledger(pool).await;
    let filled: Vec<&str> = empty
        .tables
        .iter()
        .filter(|(_, rows, _)| *rows > 0)
        .map(|(table, _, _)| table.as_str())
        .collect();
    assert!(
        filled == MIGRATION_ROWS,
        "rows before the journey: {filled:?}"
    );
    let state = registry::get_recovery_state(pool).await.unwrap();
    assert!(state.is_none(), "a recovery state before the bootstrap");
    assert!(empty.head == 0, "audit events before the journey");
    t.output(&[
        "recovery state: none (bootstrap open)".to_string(),
        format!(
            "{} tables; rows only in the {} the migrations fill: {}",
            empty.tables.len(),
            filled.len(),
            filled.join(", ")
        ),
        format!(
            "audit chain intact, last sequence {}: no event yet",
            count(empty.head)
        ),
    ]);

    // 2. The bootstrap.
    t.caption(
        "Bootstrap: the first security_admin and the TEST-ONLY recovery key, in one transaction",
    );
    let (first, first_credential, first_binding, bootstrap_event) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
        new_id(&ids, IdKind::AuditEvent),
    );
    t.note(
        "A test-only input: BootstrapRequest takes the key's identity string, not a DER SPKI\n\
         The audited enrollment with a real DER key builder is a tasks row, not built here",
    );
    t.command("registry::bootstrap_instance(first security_admin, the TEST-ONLY recovery key \"recovery\")");
    let first_key = key(FIRST);
    let recovery_public_key = test_recovery_public_key();
    let mut transaction = pool.begin().await.unwrap();
    let bootstrapped = bootstrap_instance(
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
    .unwrap_or_else(|err| panic!("the bootstrap: {err:?}"));
    transaction.commit().await.unwrap();
    assert!(
        (
            bootstrapped.instance_id.as_str(),
            bootstrapped.admin_id.as_str(),
            bootstrapped.credential_id.as_str(),
            bootstrapped.binding_id.as_str(),
            bootstrapped.audit_event.id.as_str(),
            bootstrapped.recovery_key_epoch,
        ) == (
            INSTANCE_ID,
            first.as_str(),
            first_credential.as_str(),
            first_binding.as_str(),
            bootstrap_event.as_str(),
            1,
        ),
        "the bootstrap wrote other IDs"
    );
    let first_binding_row = registry::get_admin_role_binding(pool, &first_binding)
        .await
        .unwrap();
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(!policy.widening_second_approver && !policy.single_actor_mode);
    let mut events = vec![bootstrapped.audit_event.sequence];
    t.output(&[
        format!("security_admin: {first}, credential {first_credential}"),
        format!(
            "  role binding {first_binding}: {}, instance scope, revision {}",
            first_binding_row.role.as_str(),
            count(first_binding_row.revision)
        ),
        format!(
            "recovery key: the public key of recovery.test-key.json (its seed is never shown), epoch {}",
            count(bootstrapped.recovery_key_epoch)
        ),
        format!(
            "  event {}: {}, sequence {}",
            bootstrapped.audit_event.id,
            bootstrapped.audit_event.action,
            count(bootstrapped.audit_event.sequence)
        ),
        format!(
            "widening_second_approver: off (revision {}): a widening write applies at once",
            count(policy.revision)
        ),
    ]);

    // 3. The egress allowlist entry.
    // The source is the shared builder's: its discovery document is the
    // egress entry's destination.
    let discovery = on_demand_source("", String::new())
        .discovery_url
        .expect("the source's discovery document");
    t.caption("The egress allowlist: the source's discovery document, by the security_admin");
    t.command(format!(
        "admin::create_egress_entry(oidc_discovery, {discovery})"
    ));
    let first_request = |now| request(&first_key, &ids, now);
    let egress_request = first_request(at(1));
    let new_entry = EgressEntryCreate {
        purpose: EgressPurpose::OidcDiscovery,
        exact_destination: discovery.clone(),
        status: Status::Enabled,
    };
    let outcome = committed(pool, async |tx| {
        admin::create_egress_entry(tx, &egress_request, &new_entry, true).await
    })
    .await;
    // The gate is off: the create applies at once.
    let entry = match outcome {
        Ok(Gated::Applied(entry)) => entry,
        other => panic!("the egress entry: {other:?}"),
    };
    assert!(
        (
            entry.row.purpose,
            &entry.row.exact_destination,
            entry.row.status
        ) == (
            new_entry.purpose,
            &new_entry.exact_destination,
            new_entry.status
        ),
        "the egress entry was not written as requested"
    );
    events.push(entry.event.sequence);
    t.output(&[
        format!(
            "egress entry: {}, {}, revision {}",
            entry.row.id,
            entry.row.status.as_str(),
            count(entry.row.revision)
        ),
        event_line(
            &entry,
            "egress_allowlist_entry.create",
            &entry.row.id,
            entry.row.revision,
            "success_widening",
        ),
    ]);

    // 4. The tenant and its trust_admin.
    t.caption("A tenant and its trust_admin: the bare writers, as M1a-2 and M1a-3 write theirs");
    t.note(
        "The bare tenant writer: the secret_namespace generator awaits a ruling (IR-034)\n\
         The bare operator writers: identity, credential and role binding, with no audit event",
    );
    t.command(format!(
        "registry::test_support::create_tenant(name: \"{TENANT}\")"
    ));
    let new_tenant = NewTenant {
        id: new_id(&ids, IdKind::Tenant),
        name: TENANT.into(),
        secret_namespace: format!("ns_{TENANT}"),
        status: Status::Enabled,
    };
    let tenant = registry::test_support::create_tenant(pool, &new_tenant)
        .await
        .unwrap_or_else(|err| panic!("the tenant: {err:?}"));
    assert!(
        (
            &tenant.id,
            &tenant.name,
            &tenant.secret_namespace,
            tenant.status
        ) == (
            &new_tenant.id,
            &new_tenant.name,
            &new_tenant.secret_namespace,
            new_tenant.status
        ),
        "the tenant was not written as requested"
    );
    t.output(&[format!(
        "tenant: {}, {}, {}, revision {}",
        tenant.id,
        tenant.name,
        tenant.status.as_str(),
        count(tenant.revision)
    )]);

    t.command("registry::test_support::create_admin_identity, _credential, _role_binding (trust_admin of the tenant)");
    let (trust_admin, trust_binding, trust_credential) =
        operator(pool, &ids, TRUST, AdminRole::TrustAdmin, Some(&tenant.id)).await;
    let trust_key = key(TRUST);
    let trust_binding_row = registry::get_admin_role_binding(pool, &trust_binding)
        .await
        .unwrap();
    t.output(&[
        format!("trust_admin: {trust_admin}, credential {trust_credential}"),
        format!(
            "  role binding {trust_binding} in the tenant, revision {}",
            count(trust_binding_row.revision)
        ),
    ]);

    // 5. The audience.
    t.caption(
        "An audience: a resource server and its assignment to the tenant, by the security_admin",
    );
    t.command(format!(
        "admin::create_resource_server(\"{SERVER_NAME}\", audience: {AUDIENCE}, profiles: wif, scopes: read)"
    ));
    let server_request = first_request(at(2));
    let new_server = ResourceServerCreate {
        audience: AUDIENCE.into(),
        name: SERVER_NAME.into(),
        allowed_profiles: vec![Profile::Wif],
        scopes: strings(&["read"]),
        constraint_versions: vec![],
        status: Status::Enabled,
    };
    let server = committed(pool, async |tx| {
        admin::create_resource_server(tx, &server_request, &new_server).await
    })
    .await
    .unwrap_or_else(|err| panic!("the resource server: {err:?}"));
    assert!(
        (
            &server.row.audience,
            &server.row.name,
            &server.row.allowed_profiles,
            &server.row.scopes,
            server.row.status
        ) == (
            &new_server.audience,
            &new_server.name,
            &new_server.allowed_profiles,
            &new_server.scopes,
            new_server.status
        ),
        "the resource server was not written as requested"
    );
    events.push(server.event.sequence);
    let audience = server.row.id.clone();
    t.output(&[
        format!(
            "resource server: {audience}, {}, revision {}",
            server.row.audience,
            count(server.row.revision)
        ),
        event_line(
            &server,
            "resource_server.create",
            &audience,
            server.row.revision,
            "success",
        ),
    ]);

    t.command(
        "admin::create_audience_tenant_assignment(the resource server, the tenant, wif, read)",
    );
    let assignment_request = first_request(at(3));
    let new_assignment = AssignmentCreate {
        resource_server_id: audience.clone(),
        tenant_id: tenant.id.clone(),
        allowed_profiles: vec![Profile::Wif],
        allowed_scopes: strings(&["read"]),
        constraint_versions: vec![],
        status: Status::Enabled,
    };
    let assignment = committed(pool, async |tx| {
        admin::create_audience_tenant_assignment(tx, &assignment_request, &new_assignment).await
    })
    .await
    .unwrap_or_else(|err| panic!("the assignment: {err:?}"));
    assert!(
        (
            &assignment.row.resource_server_id,
            &assignment.row.tenant_id,
            &assignment.row.allowed_profiles,
            &assignment.row.allowed_scopes,
            assignment.row.status
        ) == (
            &new_assignment.resource_server_id,
            &new_assignment.tenant_id,
            &new_assignment.allowed_profiles,
            &new_assignment.allowed_scopes,
            new_assignment.status
        ),
        "the assignment was not written as requested"
    );
    events.push(assignment.event.sequence);
    t.output(&[
        format!(
            "assignment: {}, revision {}",
            assignment.row.id,
            count(assignment.row.revision)
        ),
        event_line(
            &assignment,
            "audience_tenant_assignment.create",
            &assignment.row.id,
            assignment.row.revision,
            "success",
        ),
    ]);

    // 6. The workload and the service.
    t.caption("The tenant's trust_admin: a workload, and a service on the audience");
    t.command(format!(
        "admin::create_workload_principal(the tenant, \"{WORKLOAD}\")"
    ));
    let workload_request = request(&trust_key, &ids, at(4));
    let new_workload = PrincipalCreate {
        name: WORKLOAD.into(),
        status: Status::Enabled,
    };
    let workload = committed(pool, async |tx| {
        admin::create_workload_principal(tx, &workload_request, &tenant.id, &new_workload).await
    })
    .await
    .unwrap_or_else(|err| panic!("the workload: {err:?}"));
    assert!(
        (
            &workload.row.tenant_id,
            &workload.row.name,
            workload.row.kind.as_str(),
            workload.row.status
        ) == (
            &tenant.id,
            &new_workload.name,
            "workload",
            new_workload.status
        ),
        "the workload was not written as requested"
    );
    events.push(workload.event.sequence);
    t.output(&[
        format!(
            "workload principal: {}, {}, revision {}",
            workload.row.id,
            workload.row.name,
            count(workload.row.revision)
        ),
        event_line(
            &workload,
            "principal.create",
            &workload.row.id,
            workload.row.revision,
            "success",
        ),
    ]);

    t.command(format!(
        "admin::create_service_principal(the tenant, \"{SERVICE}\", audience: the resource server, scopes: read)"
    ));
    let service_request = request(&trust_key, &ids, at(5));
    let new_service = ServiceCreate {
        name: SERVICE.into(),
        max_scopes: strings(&["read"]),
        max_resource_constraints: JsonObject::new(),
        resource_server_ids: vec![audience.clone()],
        status: Status::Enabled,
    };
    let service = committed(pool, async |tx| {
        admin::create_service_principal(tx, &service_request, &tenant.id, &new_service).await
    })
    .await
    .unwrap_or_else(|err| panic!("the service: {err:?}"));
    let (principal, identity) = (&service.principal, &service.identity);
    assert!(
        principal.row.id == identity.row.id
            && principal.row.kind.as_str() == "service"
            && (
                &principal.row.tenant_id,
                &principal.row.name,
                principal.row.status
            ) == (&tenant.id, &new_service.name, new_service.status)
            && (
                &identity.row.tenant_id,
                &identity.row.name,
                &identity.row.max_scopes,
                &identity.row.max_resource_constraints,
                &identity.row.resource_server_ids,
                identity.row.status
            ) == (
                &tenant.id,
                &new_service.name,
                &new_service.max_scopes,
                &new_service.max_resource_constraints,
                &new_service.resource_server_ids,
                new_service.status
            ),
        "the service was not written as requested"
    );
    events.extend([principal.event.sequence, identity.event.sequence]);
    t.output(&[
        format!(
            "service principal and identity: {} (one ID), {}, revisions {} and {}",
            identity.row.id,
            identity.row.name,
            count(principal.row.revision),
            count(identity.row.revision)
        ),
        event_line(
            principal,
            "principal.create",
            &principal.row.id,
            principal.row.revision,
            "success",
        ),
        event_line(
            identity,
            "service_identity.create",
            &identity.row.id,
            identity.row.revision,
            "success",
        ),
    ]);

    // 7. The trust source: a missing role, then its trust_admin.
    t.caption("A trust source: the security_admin holds no trust_admin binding in the tenant, so is refused");
    t.note(
        "A missing role (A48: missing roles deny); roles do not inherit\n\
         demo::m1a_6 shows the full set of refusals",
    );
    let new_source = on_demand_source(&tenant.id, new_id(&ids, IdKind::TrustSource));
    // The commands below name these fields: they are asserted, not taken on
    // trust from the shared builder.
    assert!(
        new_source.name == "ci"
            && matches!(new_source.kind, TrustSourceKind::OidcDiscovery)
            && matches!(new_source.assertion_profile, AssertionProfile::OnDemandJwt)
            && new_source.discovery_url.as_deref() == Some(discovery.as_str()),
        "the command text names a \"ci\" oidc_discovery, on_demand_jwt source"
    );
    let before = ledger(pool).await;
    t.command(
        "trust::submit_create_source(the tenant, \"ci\", oidc_discovery, on_demand_jwt) by the security_admin",
    );
    let (operation, event) = (
        new_id(&ids, IdKind::AdministrativeOperation),
        new_id(&ids, IdKind::AuditEvent),
    );
    let submission = Submission {
        public_identity: &first_key,
        acknowledge_widening: true,
        operation_id: &operation,
        event_id: &event,
        now: at(6),
    };
    let outcome = committed(pool, async |tx| {
        submit_create_source(tx, &submission, &new_source).await
    })
    .await;
    let shown = match &outcome {
        Err(SourceWriteError::Unauthorized) => "refused: SourceWriteError::Unauthorized",
        Ok(_) => "applied",
        Err(_) => "refused: another source write error",
    };
    assert!(
        shown == "refused: SourceWriteError::Unauthorized",
        "the source by the security_admin: {outcome:?}"
    );
    t.output(&[
        shown.to_string(),
        unchanged_line(pool, "the source by the security_admin", &before).await,
    ]);

    t.caption(
        "The same source by the tenant's trust_admin: applied, with the ID the journey generated",
    );
    t.command(
        "trust::submit_create_source(the tenant, \"ci\", oidc_discovery, on_demand_jwt) by the trust_admin",
    );
    let (operation, event) = (
        new_id(&ids, IdKind::AdministrativeOperation),
        new_id(&ids, IdKind::AuditEvent),
    );
    let submission = Submission {
        public_identity: &trust_key,
        acknowledge_widening: true,
        operation_id: &operation,
        event_id: &event,
        now: at(7),
    };
    let head = audit_head(pool).await;
    let outcome = committed(pool, async |tx| {
        submit_create_source(tx, &submission, &new_source).await
    })
    .await;
    let source = match outcome {
        Ok(Gated::Applied(row)) => row,
        other => panic!("the source by the trust_admin: {other:?}"),
    };
    assert!(
        source == stored(&new_source, 1),
        "the source was not written as requested"
    );
    let source_head = audit_head(pool).await;
    assert!(
        source_head == head + 1,
        "the source write appended {} events",
        source_head - head
    );
    events.push(source_head);
    t.output(&[
        format!(
            "trust source: {}, {}, {}, {}, revision {}",
            source.id,
            source.name,
            source.kind.as_str(),
            source.assertion_profile.as_str(),
            count(source.revision)
        ),
        format!(
            "  one event appended (the write returns its row, not its event); chain intact, last sequence {}",
            count(source_head)
        ),
    ]);

    // 8. The binding and the grant.
    t.caption(
        "A grant: release-pipeline to deploy-api on the audience, through the S3b grant write",
    );
    t.note("The bare binding writer: no audited binding write exists yet");
    t.command(format!(
        "registry::test_support::create_principal_binding(\"{BINDING}\", {WORKLOAD} on ci)"
    ));
    let new_binding = binding_input(
        &tenant.id,
        new_id(&ids, IdKind::PrincipalBinding),
        BINDING,
        &source.id,
        &workload.row.id,
    );
    let binding = registry::test_support::create_principal_binding(pool, &new_binding)
        .await
        .unwrap_or_else(|err| panic!("the binding: {err:?}"));
    assert!(
        (
            &binding.id,
            &binding.tenant_id,
            &binding.name,
            &binding.trust_source_id,
            binding.profile,
            &binding.claim_match_policy,
            &binding.workload_principal_id,
            binding.status
        ) == (
            &new_binding.id,
            &new_binding.tenant_id,
            &new_binding.name,
            &new_binding.trust_source_id,
            new_binding.profile,
            &new_binding.claim_match_policy,
            &new_binding.workload_principal_id,
            new_binding.status
        ),
        "the binding was not written as requested"
    );
    t.output(&[format!(
        "binding: {}, {}, {}, revision {}",
        binding.id,
        binding.name,
        binding.profile.as_str(),
        count(binding.revision)
    )]);

    t.command(format!(
        "admin::create_service_grant(the tenant, \"{GRANT}\", delegation to {SERVICE}, the audience, scope read)"
    ));
    let grant_request = request(&trust_key, &ids, at(8));
    let new_grant = grant_input(
        GRANT,
        GrantMode::Delegation,
        &workload.row.id,
        Some(&identity.row.id),
        &[&binding.id],
        &audience,
    );
    let outcome = committed(pool, async |tx| {
        admin::create_service_grant(tx, &grant_request, &tenant.id, &new_grant, true).await
    })
    .await;
    // The gate is off: the create applies at once.
    let grant = match outcome {
        Ok(Gated::Applied(grant)) => grant,
        other => panic!("the grant: {other:?}"),
    };
    let row = &grant.row;
    assert!(
        (
            &row.tenant_id,
            &row.name,
            &row.actor_principal_id,
            &row.target_service_id,
            row.mode,
            &row.allowed_binding_ids,
            &row.resource_server_ids,
        ) == (
            &tenant.id,
            &new_grant.name,
            &new_grant.actor_principal_id,
            &new_grant.target_service_id,
            new_grant.mode,
            &new_grant.allowed_binding_ids,
            &new_grant.resource_server_ids,
        ) && (
            &row.scopes,
            &row.default_scopes,
            &row.resource_constraints,
            row.max_ttl,
            row.status,
            row.activation_state,
        ) == (
            &new_grant.scopes,
            &new_grant.default_scopes,
            &new_grant.resource_constraints,
            new_grant.max_ttl,
            new_grant.status,
            new_grant.activation_state,
        ),
        "the grant was not written as requested"
    );
    assert_eq!(
        row.scopes,
        strings(&["read"]),
        "the grant's scopes are not exactly [\"read\"]"
    );
    events.push(grant.event.sequence);
    t.output(&[
        format!(
            "grant: {}, {}, {}, revision {}",
            row.id,
            row.name,
            row.mode.as_str(),
            count(row.revision)
        ),
        event_line(
            &grant,
            "service_grant.create",
            &row.id,
            row.revision,
            "success_widening",
        ),
    ]);

    // 9. The read-back.
    t.caption(
        "Read back: each object through its get_* reader, equal to the row its write returned",
    );
    t.note("Library reads of the rows: no audit event list is read (no audit read exists yet)");
    t.command(
        "registry::get_admin_identity, _admin_credential, _admin_role_binding, get_recovery_state, \
         get_instance_security_policy",
    );
    let mut lines = operator_lines(
        pool,
        "security_admin",
        &first,
        &first_credential,
        &first_key,
    )
    .await
    .to_vec();
    lines.extend(
        operator_lines(
            pool,
            "trust_admin",
            &trust_admin,
            &trust_credential,
            &trust_key,
        )
        .await,
    );
    // (what, the role binding, its admin, its role, its tenant)
    let bindings: [(&str, &str, &str, AdminRole, Option<&str>); 2] = [
        (
            "the security_admin's binding",
            &first_binding,
            &first,
            AdminRole::SecurityAdmin,
            None,
        ),
        (
            "the trust_admin's binding",
            &trust_binding,
            &trust_admin,
            AdminRole::TrustAdmin,
            Some(&tenant.id),
        ),
    ];
    for (what, id, admin_id, role, scope) in bindings {
        let read = registry::get_admin_role_binding(pool, id).await.unwrap();
        assert!(
            (
                read.admin_id.as_str(),
                read.role,
                read.tenant_id.as_deref(),
                read.status,
                read.revision
            ) == (admin_id, role, scope, Status::Enabled, 1),
            "{what}: {read:?}"
        );
        let scope = if scope.is_some() {
            "the tenant"
        } else {
            "the instance"
        };
        lines.push(format!(
            "role binding {id}: {} of {scope}, {}, revision {}: as written",
            read.role.as_str(),
            read.status.as_str(),
            count(read.revision)
        ));
    }
    let recovery = registry::get_recovery_state(pool)
        .await
        .unwrap()
        .expect("a recovery state after the bootstrap");
    assert!(
        recovery.instance_id == INSTANCE_ID
            && recovery.bootstrap_closed
            && recovery.recovery_public_key == recovery_public_key
            && recovery.recovery_key_epoch == bootstrapped.recovery_key_epoch,
        "the recovery state was not written as requested"
    );
    lines.push(format!(
        "recovery state: bootstrap closed, the test key's public key, epoch {}, revision {}: as written",
        count(recovery.recovery_key_epoch),
        count(recovery.revision)
    ));
    lines.push(read_back(
        "the policy",
        registry::get_instance_security_policy(pool).await,
        &policy,
        format!(
            "instance security policy: widening_second_approver off, revision {}",
            count(policy.revision)
        ),
    ));
    t.output(&lines);

    t.command(
        "registry::get_egress_allowlist_entry, get_tenant, get_resource_server, get_audience_tenant_assignment",
    );
    t.output(&[
        read_back(
            "the egress entry",
            registry::get_egress_allowlist_entry(pool, &entry.row.id).await,
            &entry.row,
            format!(
                "egress entry {}: {}, {}, revision {}",
                entry.row.id,
                entry.row.purpose.as_str(),
                entry.row.status.as_str(),
                count(entry.row.revision)
            ),
        ),
        read_back(
            "the tenant",
            registry::get_tenant(pool, &tenant.id).await,
            &tenant,
            format!(
                "tenant {}: {}, {}, revision {}",
                tenant.id,
                tenant.name,
                tenant.status.as_str(),
                count(tenant.revision)
            ),
        ),
        read_back(
            "the resource server",
            registry::get_resource_server(pool, &audience).await,
            &server.row,
            format!(
                "resource server {audience}: {}, {}, revision {}",
                server.row.name,
                server.row.audience,
                count(server.row.revision)
            ),
        ),
        read_back(
            "the assignment",
            registry::get_audience_tenant_assignment(pool, &assignment.row.id).await,
            &assignment.row,
            format!(
                "assignment {}: the resource server to the tenant, revision {}",
                assignment.row.id,
                count(assignment.row.revision)
            ),
        ),
    ]);

    t.command(
        "registry::get_principal (twice), get_service_identity, get_trust_source, get_principal_binding, \
         get_service_grant",
    );
    assert!(
        (
            grant.row.actor_principal_id.as_str(),
            grant.row.target_service_id.as_deref()
        ) == (workload.row.id.as_str(), Some(identity.row.id.as_str())),
        "the grant names another actor or target"
    );
    let stored_grant = registry::get_service_grant(pool, &tenant.id, &grant.row.id).await;
    let stored_scopes = stored_grant
        .as_ref()
        .map(|read| read.scopes.clone())
        .unwrap_or_else(|err| panic!("the grant: not read back: {err:?}"));
    assert_eq!(
        stored_scopes,
        strings(&["read"]),
        "the stored grant's scopes are not exactly [\"read\"]"
    );
    let scopes = stored_scopes.join(", ");
    t.output(&[
        read_back(
            "the workload",
            registry::get_principal(pool, &tenant.id, &workload.row.id).await,
            &workload.row,
            format!(
                "workload principal {}: {}, revision {}",
                workload.row.id,
                workload.row.name,
                count(workload.row.revision)
            ),
        ),
        read_back(
            "the service principal",
            registry::get_principal(pool, &tenant.id, &principal.row.id).await,
            &principal.row,
            format!(
                "service principal {}: {}, revision {}",
                principal.row.id,
                principal.row.name,
                count(principal.row.revision)
            ),
        ),
        read_back(
            "the service identity",
            registry::get_service_identity(pool, &tenant.id, &identity.row.id).await,
            &identity.row,
            format!(
                "service identity {}: audience {}, revision {}",
                identity.row.id,
                identity.row.resource_server_ids.join(", "),
                count(identity.row.revision)
            ),
        ),
        read_back(
            "the source",
            registry::get_trust_source(pool, &tenant.id, &source.id).await,
            &source,
            format!(
                "trust source {}: {}, revision {}",
                source.id,
                source.name,
                count(source.revision)
            ),
        ),
        read_back(
            "the binding",
            registry::get_principal_binding(pool, &tenant.id, &binding.id).await,
            &binding,
            format!(
                "binding {}: {} on {}, revision {}",
                binding.id,
                binding.name,
                binding.trust_source_id,
                count(binding.revision)
            ),
        ),
        read_back(
            "the grant",
            stored_grant,
            &grant.row,
            format!(
                "grant {}: {}, {}, revision {}",
                grant.row.id,
                grant.row.name,
                grant.row.mode.as_str(),
                count(grant.row.revision)
            ),
        ),
        format!("  actor {WORKLOAD}, target {SERVICE}, scope {scopes}"),
        format!(
            "  binding {}, audience {}",
            grant.row.allowed_binding_ids.join(", "),
            grant.row.resource_server_ids.join(", ")
        ),
    ]);

    // 10. The audit chain.
    t.caption("The audit chain, verified at library level: intact, one event per audited write");
    t.note(
        "Library level only: no route serves or lists audit events yet (the served audit read \
         blocks M1a-7)",
    );
    t.command("registry::verify_audit_chain() (the shared ledger helper)");
    let last = audit_head(pool).await;
    let expected: Vec<i64> = (1..=last).collect();
    assert!(
        events == expected,
        "the chain holds {last} events, the writes appended {events:?}"
    );
    t.output(&[
        format!("audit chain intact, last sequence {}", count(last)),
        format!(
            "{} events: the bootstrap's, the egress entry's, the resource server's, the assignment's,",
            count(last)
        ),
        "  the workload's, the service's two, the source's and the grant's; none for the bare \
         writers or the refusal"
            .into(),
    ]);

    t.note(
        "Not shown (library level): the bootstrap on the deployment-local socket as raw JSON \
         lines, and an audit event list\nThe served form needs the remaining S4 write routes, \
         the admin listener (S7b), the remote mTLS client (S9)\nand the workstation binary's \
         admin commands (T13.3); the audited operator enrollment exists, unused here",
    );
    t.caption("Provisioned with no SQL: each object reads back as written, the chain intact (both read at library level)");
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
/// committed golden `tests/demo/golden/m1a/m1a-1.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
