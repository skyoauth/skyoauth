//! Demo journey M1a-9 (docs/proposals/demo-walkthroughs.md §1, M1a,
//! optional): `single_use` refused. The viewer sees a reusable TokenReview
//! source accepted, and a `single_use` enrollment refused. It maps to A54,
//! partially: the enrollment half of A54's M1a stage ("single_use
//! rejection"), as `security::a54` tests it (the same call shapes, the
//! same `0004` check, `trust_source_single_use_replay_check`). It is a
//! walk-through, not evidence: these tests are not scenario tests, no
//! name in them matches `a\d\d_` and no stage lists them; A54's own tests
//! stay the proof.
//!
//! Library level, with captioned library calls as `command` records (no
//! admin endpoint writes a trust source yet, T13.8), against a fresh test
//! database, in one tenant with `widening_second_approver` off:
//!
//! 1. the setup: the tenant, the instance bootstrapped with the committed
//!    test recovery key (its public key; the seed is never shown), the
//!    egress allowlist entries of the sources' destinations through the
//!    audited writer, and the tenant's `trust_admin`;
//! 2. a reusable `kubernetes_token_review` source (profile
//!    `projected_service_account`) through the gated create: applied at
//!    revision 1, read back as written, one audit event;
//! 3. the same source `single_use` through the gated create: refused by the
//!    replay check, nothing written, no audit event;
//! 4. the stored source updated to `single_use`: refused, revision 1 kept;
//! 5. the registry floor (`registry::test_support::create_trust_source`):
//!    refused by the same check;
//! 6. the control: `single_use` on an `on_demand_jwt` source on
//!    `oidc_discovery` is applied, so the refusal is of the shape, not of
//!    `single_use` itself.
//!
//! The import half of the row has no path yet (T10.5), and the renewal
//! with a reused then a rotated token is A54's M2 stage: a note says so.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if the service stops refusing `single_use` (or refuses it
//! with another error), if a refusal writes a source or an audit event, or
//! if the reusable source is not accepted.
//!
//! Every ID comes from one `SequentialIds` (seed 0) and every time from
//! the fixed clock [`at`], so two runs give the same transcript
//! ([`two_runs_give_byte_identical_transcripts`]); the golden test
//! ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-9.jsonl` (`runner::finish`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::admin::{self, AdminRequest, EgressEntryCreate};
use skyoauth_service::ids::{IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::operation::{Gated, Submission};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminRole, AssertionProfile, BootstrapRequest, ChainVerdict, EgressPurpose,
        InvariantKind, JsonObject, MAX_PAGE_SIZE, NewAdminCredential, NewAdminIdentity,
        NewAdminRoleBinding, NewTenant, NewTrustSource, Page, RegistryError, ReplayMode, Status,
        TrustSource, TrustSourceChanges, TrustSourceKind, bootstrap_instance, verify_audit_chain,
    },
};
use skyoauth_service::trust::{SourceWriteError, submit_create_source, submit_update_source};

use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-9",
    title: "single_use refused for a TokenReview source",
};

/// The constraint every refusal names (migration `0004`).
const SINGLE_USE_CHECK: &str = "trust_source_single_use_replay_check";
/// The cluster's canonical TokenReview endpoint.
const TOKEN_REVIEW_ENDPOINT: &str = "https://k8s.cluster-a.example:6443/";
/// The issuer of the cluster's service-account tokens.
const CLUSTER_ISSUER: &str = "https://kubernetes.default.svc.cluster.local";
/// The control's issuer, an external CI, and its discovery document.
const CI_ISSUER: &str = "https://ci.example";
const CI_DISCOVERY: &str = "https://ci.example/.well-known/openid-configuration";
/// The audience every source accepts.
const AUDIENCE: &str = "https://api.example";
/// The operators' canonical public identities: the bootstrapped
/// `security_admin` and the tenant's `trust_admin`.
const FIRST_KEY: &str = "spki-sha256:demo-first-operator";
const TRUST_KEY: &str = "spki-sha256:demo-trust-admin";
/// The instance's ID, a UUIDv7 (IR-057); not shown.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000009";

/// The fixed clock: `micros` after an origin in microseconds from the
/// Unix epoch. Never shown.
fn at(micros: u64) -> SystemTime {
    const T0: u64 = 1_790_000_000_000_000;
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn new_id(ids: &SequentialIds, kind: IdKind) -> String {
    ids.new_id(kind).expect("a sequential ID")
}

/// The public key of the committed TEST-ONLY recovery key `recovery`
/// (`tests/conformance/fixtures/_recovery/recovery.test-key.json`). Its
/// seed is read by no code here; `Secrets::for_database` refuses it in the
/// transcript with every other test-key value.
fn test_recovery_public_key() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/fixtures/_recovery/recovery.test-key.json"
    );
    let fixture: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let key = fixture["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["name"] == "recovery")
        .expect("the test key `recovery`");
    let hex = key["public_key"].as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn object(value: serde_json::Value) -> JsonObject {
    match value {
        serde_json::Value::Object(map) => map,
        _ => panic!("not an object"),
    }
}

/// The reusable `kubernetes_token_review` source `id` of `tenant`, on the
/// cluster `cluster`.
fn token_review_source(tenant: &str, id: String, name: &str, cluster: &str) -> NewTrustSource {
    NewTrustSource {
        id,
        tenant_id: tenant.into(),
        name: name.into(),
        kind: TrustSourceKind::KubernetesTokenReview,
        exact_issuer: CLUSTER_ISSUER.into(),
        discovery_url: None,
        jwks_keyset_id: None,
        cluster_id: Some(cluster.into()),
        token_review_endpoint: Some(TOKEN_REVIEW_ENDPOINT.into()),
        ca_bundle_ref: Some("cluster-a-ca".into()),
        ca_fingerprint: Some("sha256:cluster-a-ca".into()),
        reviewer_credential_ref: Some("cluster-a-reviewer".into()),
        review_timeout_ms: Some(5000),
        audiences: vec![AUDIENCE.into()],
        algorithms: None,
        proof_bounds: object(json!({"max_ttl_s": 3600})),
        assertion_profile: AssertionProfile::ProjectedServiceAccount,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::Reusable,
        status: Status::Enabled,
    }
}

/// The control: a `single_use` `on_demand_jwt` source on `oidc_discovery`.
fn on_demand_source(tenant: &str, id: String) -> NewTrustSource {
    NewTrustSource {
        id,
        tenant_id: tenant.into(),
        name: "ci".into(),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: CI_ISSUER.into(),
        discovery_url: Some(CI_DISCOVERY.into()),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: vec![AUDIENCE.into()],
        algorithms: Some(vec!["RS256".into()]),
        proof_bounds: object(json!({"max_ttl_s": 600})),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    }
}

/// `new` as stored at `revision`.
fn stored(new: &NewTrustSource, revision: i64) -> TrustSource {
    TrustSource {
        id: new.id.clone(),
        tenant_id: new.tenant_id.clone(),
        name: new.name.clone(),
        kind: new.kind,
        exact_issuer: new.exact_issuer.clone(),
        discovery_url: new.discovery_url.clone(),
        jwks_keyset_id: new.jwks_keyset_id.clone(),
        cluster_id: new.cluster_id.clone(),
        token_review_endpoint: new.token_review_endpoint.clone(),
        ca_bundle_ref: new.ca_bundle_ref.clone(),
        ca_fingerprint: new.ca_fingerprint.clone(),
        reviewer_credential_ref: new.reviewer_credential_ref.clone(),
        review_timeout_ms: new.review_timeout_ms,
        audiences: new.audiences.clone(),
        algorithms: new.algorithms.clone(),
        proof_bounds: new.proof_bounds.clone(),
        assertion_profile: new.assertion_profile,
        stale_revocation_acknowledged: new.stale_revocation_acknowledged,
        replay_mode: new.replay_mode,
        status: new.status,
        revision,
    }
}

/// The mutable columns of `source`, with `replay_mode`.
fn with_replay_mode(source: &TrustSource, replay_mode: ReplayMode) -> TrustSourceChanges {
    TrustSourceChanges {
        name: source.name.clone(),
        exact_issuer: source.exact_issuer.clone(),
        discovery_url: source.discovery_url.clone(),
        token_review_endpoint: source.token_review_endpoint.clone(),
        ca_bundle_ref: source.ca_bundle_ref.clone(),
        ca_fingerprint: source.ca_fingerprint.clone(),
        reviewer_credential_ref: source.reviewer_credential_ref.clone(),
        review_timeout_ms: source.review_timeout_ms,
        audiences: source.audiences.clone(),
        algorithms: source.algorithms.clone(),
        proof_bounds: source.proof_bounds.clone(),
        assertion_profile: source.assertion_profile,
        stale_revocation_acknowledged: source.stale_revocation_acknowledged,
        replay_mode,
        status: source.status,
    }
}

/// The lines a transcript shows for a stored source: only its own fields,
/// enumerations as stored (`as_str`).
fn source_lines(source: &TrustSource) -> Vec<String> {
    let mut lines = vec![
        format!("id: {}", source.id),
        format!("name: {}", source.name),
        format!("kind: {}", source.kind.as_str()),
    ];
    if let Some(endpoint) = &source.token_review_endpoint {
        lines.push(format!("token_review_endpoint: {endpoint}"));
    }
    if let Some(url) = &source.discovery_url {
        lines.push(format!("discovery_url: {url}"));
    }
    lines.extend([
        format!("assertion_profile: {}", source.assertion_profile.as_str()),
        format!("replay_mode: {}", source.replay_mode.as_str()),
        format!("status: {}", source.status.as_str()),
        format!("revision: {}", count(source.revision)),
    ]);
    lines
}

/// The refusal this journey expects everywhere, as [`registry_outcome`]
/// shows it.
fn refusal_line() -> String {
    format!("refused: invariant check {SINGLE_USE_CHECK}")
}

/// A registry write's outcome as a transcript shows it, from the outcome
/// itself (never a fixed text), so a changed outcome changes the
/// transcript even where no assertion looks: `accepted`, `refused:
/// invariant <kind> <constraint>`, or `refused: another registry error`.
fn registry_outcome<T>(outcome: &Result<T, RegistryError>) -> String {
    match outcome {
        Ok(_) => "accepted".into(),
        Err(err) => registry_refusal(err),
    }
}

/// A registry error as [`registry_outcome`] shows it.
fn registry_refusal(err: &RegistryError) -> String {
    match err {
        RegistryError::Invariant {
            kind,
            constraint: Some(constraint),
        } => {
            let kind = match kind {
                InvariantKind::Check => "check",
                InvariantKind::ForeignKey => "foreign_key",
                _ => "of another kind",
            };
            format!("refused: invariant {kind} {constraint}")
        }
        _ => "refused: another registry error".into(),
    }
}

/// A gated write's outcome as a transcript shows it (as
/// [`registry_outcome`]): `applied`, `pending`, the registry's refusal, or
/// `refused: another write error`.
fn gated_outcome(outcome: &Result<Gated<TrustSource>, SourceWriteError>) -> String {
    match outcome {
        Ok(Gated::Applied(_)) => "applied".into(),
        Ok(Gated::Pending(_)) => "pending".into(),
        Err(SourceWriteError::Registry(err)) => registry_refusal(err),
        Err(_) => "refused: another write error".into(),
    }
}

/// The shown outcome, after asserting it is the `single_use` refusal: the
/// journey fails if the service no longer refuses `single_use`, or refuses
/// it otherwise.
#[track_caller]
fn expect_refusal(what: &str, shown: String) -> String {
    assert!(
        shown == refusal_line(),
        "{what}: {shown}, where the single_use refusal ({}) was expected",
        refusal_line()
    );
    shown
}

/// The row of an applied gated write; panics otherwise.
#[track_caller]
fn expect_applied(
    what: &str,
    outcome: Result<Gated<TrustSource>, SourceWriteError>,
) -> TrustSource {
    match outcome {
        Ok(Gated::Applied(row)) => row,
        other => panic!("{what}: not applied: {other:?}"),
    }
}

/// The last sequence of the intact audit chain.
async fn audit_head(pool: &PgPool) -> i64 {
    let mut connection = pool.acquire().await.unwrap();
    match verify_audit_chain(&mut connection).await.unwrap() {
        ChainVerdict::Intact { last_sequence } => last_sequence,
        broken => panic!("the audit chain is broken: {broken:?}"),
    }
}

async fn sources(pool: &PgPool, tenant: &str) -> Vec<TrustSource> {
    registry::list_trust_sources(pool, tenant, Page::first(MAX_PAGE_SIZE))
        .await
        .unwrap()
}

/// The state a refusal must leave unchanged, as a transcript shows it.
async fn unchanged_line(pool: &PgPool, tenant: &str, before: &(Vec<TrustSource>, i64)) -> String {
    let after = (sources(pool, tenant).await, audit_head(pool).await);
    assert!(
        after == *before,
        "a refused write changed the tenant's sources or the audit chain"
    );
    format!(
        "written: nothing (the tenant's sources: {}; audit chain intact, last sequence {})",
        runner::decimal(u64::try_from(after.0.len()).unwrap()),
        count(after.1)
    )
}

/// A gated write's submission by the tenant's `trust_admin`, acknowledged
/// as widening, with a new operation and event ID.
fn submission<'a>(ids: &'a (String, String), now: SystemTime) -> Submission<'a> {
    Submission {
        public_identity: TRUST_KEY,
        acknowledge_widening: true,
        operation_id: &ids.0,
        event_id: &ids.1,
        now,
    }
}

fn operation_ids(ids: &SequentialIds) -> (String, String) {
    (
        new_id(ids, IdKind::AdministrativeOperation),
        new_id(ids, IdKind::AuditEvent),
    )
}

/// Runs the journey on `pool` (a fresh test database) and returns its
/// transcript. Panics on any outcome the journey does not expect.
async fn journey(pool: &PgPool) -> Transcript {
    let ids = SequentialIds::new();
    let mut t = Transcript::new(&JOURNEY);
    t.caption(
        "A TokenReview source is reusable by design: single_use is refused on every write path",
    );
    t.note("Captioned library calls: no admin endpoint writes a trust source yet (T13.8)");

    // 1. The setup.
    t.caption("Setup: a tenant, the bootstrapped instance, its egress allowlist and a trust_admin");
    let tenant = new_id(&ids, IdKind::Tenant);
    t.command("registry::test_support::create_tenant(name: \"example\")");
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: tenant.clone(),
            name: "example".into(),
            secret_namespace: "ns_example".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    t.output(&[format!("tenant: {tenant}"), "status: enabled".into()]);

    let (first, first_credential, first_binding, bootstrap_event) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
        new_id(&ids, IdKind::AuditEvent),
    );
    t.command("registry::bootstrap_instance(first security_admin, the TEST-ONLY recovery key \"recovery\")");
    let recovery_public_key = test_recovery_public_key();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: &first,
            credential_id: &first_credential,
            public_identity: FIRST_KEY,
            trust_anchor_ref: "deployment/operator-ca",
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

    for (purpose, destination) in [
        (EgressPurpose::TokenReview, TOKEN_REVIEW_ENDPOINT),
        (EgressPurpose::OidcDiscovery, CI_DISCOVERY),
    ] {
        t.command(format!(
            "admin::create_egress_entry(purpose: {}, destination: {destination})",
            purpose.as_str()
        ));
        let mut transaction = pool.begin().await.unwrap();
        let entry = admin::create_egress_entry(
            &mut transaction,
            &AdminRequest {
                public_identity: FIRST_KEY,
                ids: &ids,
                now: at(1),
            },
            &EgressEntryCreate {
                purpose,
                exact_destination: destination.into(),
                status: Status::Enabled,
            },
            true,
        )
        .await
        .unwrap_or_else(|err| panic!("the egress entry: {err:?}"));
        transaction.commit().await.unwrap();
        t.output(&[
            format!("egress entry: {}", entry.row.id),
            format!("status: {}", entry.row.status.as_str()),
            format!(
                "audit event: {}, sequence {}",
                entry.event.id,
                count(entry.event.sequence)
            ),
        ]);
    }

    let (trust_admin, trust_credential, trust_binding) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
    );
    t.command(
        "registry::test_support::create_admin_identity, _credential, _role_binding (trust_admin)",
    );
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: trust_admin.clone(),
            status: Status::Enabled,
            created_at: at(2),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: trust_credential.clone(),
            admin_id: trust_admin.clone(),
            public_identity: TRUST_KEY.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: trust_binding.clone(),
            admin_id: trust_admin.clone(),
            role: AdminRole::TrustAdmin,
            tenant_id: Some(tenant.clone()),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(!policy.widening_second_approver && !policy.single_actor_mode);
    t.output(&[
        format!("trust_admin: {trust_admin}, of tenant {tenant}"),
        "widening_second_approver: off (a gated write applies at once)".into(),
    ]);

    // 2. A reusable TokenReview source: applied.
    t.caption(
        "A reusable kubernetes_token_review source, written by the tenant's trust_admin: accepted",
    );
    let reusable = token_review_source(
        &tenant,
        new_id(&ids, IdKind::TrustSource),
        "cluster-a",
        "cluster_a",
    );
    t.command(
        "trust::submit_create_source(kubernetes_token_review, projected_service_account, replay_mode: reusable)",
    );
    let op = operation_ids(&ids);
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_source(&mut transaction, &submission(&op, at(10)), &reusable).await;
    transaction.commit().await.unwrap();
    let shown = gated_outcome(&outcome);
    let row = expect_applied("the reusable TokenReview source", outcome);
    assert!(
        row == stored(&reusable, 1),
        "the reusable source was not written as requested"
    );
    let mut lines = vec![shown];
    lines.extend(source_lines(&row));
    lines.push(format!(
        "audit chain intact, last sequence {}",
        count(audit_head(pool).await)
    ));
    t.output(&lines);

    t.caption("Read back: stored exactly as written");
    t.command(format!("registry::get_trust_source({tenant}, {})", row.id));
    let read = registry::get_trust_source(pool, &tenant, &row.id)
        .await
        .unwrap();
    assert!(read == row, "the source reads back differently");
    t.output(&[
        "identical to the write".to_owned(),
        format!(
            "replay_mode: {}, revision {}",
            read.replay_mode.as_str(),
            count(read.revision)
        ),
    ]);

    // 3. The same source single_use, through the gated create: refused.
    t.caption("The same kind of source with replay_mode single_use: refused, nothing written");
    let before = (sources(pool, &tenant).await, audit_head(pool).await);
    let single_use = NewTrustSource {
        replay_mode: ReplayMode::SingleUse,
        ..token_review_source(
            &tenant,
            new_id(&ids, IdKind::TrustSource),
            "cluster-b",
            "cluster_b",
        )
    };
    t.command(
        "trust::submit_create_source(kubernetes_token_review, projected_service_account, replay_mode: single_use)",
    );
    let op = operation_ids(&ids);
    let mut transaction = pool.begin().await.unwrap();
    let outcome =
        submit_create_source(&mut transaction, &submission(&op, at(20)), &single_use).await;
    transaction.commit().await.unwrap();
    let shown = expect_refusal("the single_use TokenReview create", gated_outcome(&outcome));
    assert!(
        matches!(
            registry::get_trust_source(pool, &tenant, &single_use.id).await,
            Err(RegistryError::NotFound)
        ),
        "the refused source exists"
    );
    t.output(&[shown, unchanged_line(pool, &tenant, &before).await]);

    // 4. The stored source updated to single_use: refused.
    t.caption("Updating the stored reusable source to single_use: refused, revision 1 kept");
    t.command(format!(
        "trust::submit_update_source({}, expected revision 1, replay_mode: single_use)",
        row.id
    ));
    let op = operation_ids(&ids);
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_update_source(
        &mut transaction,
        &submission(&op, at(30)),
        &tenant,
        &row.id,
        row.revision,
        &with_replay_mode(&row, ReplayMode::SingleUse),
    )
    .await;
    transaction.commit().await.unwrap();
    let shown = expect_refusal("the single_use update", gated_outcome(&outcome));
    let kept = registry::get_trust_source(pool, &tenant, &row.id)
        .await
        .unwrap();
    assert!(kept == row, "the refused update changed the source");
    t.output(&[
        shown,
        format!(
            "stored: replay_mode {}, revision {}",
            kept.replay_mode.as_str(),
            count(kept.revision)
        ),
        unchanged_line(pool, &tenant, &before).await,
    ]);

    // 5. The registry floor: refused by the same check.
    t.caption("The registry floor refuses it too: one database check, whatever the write path");
    t.command("registry::test_support::create_trust_source(kubernetes_token_review, replay_mode: single_use)");
    let shown = expect_refusal(
        "the single_use TokenReview source on the registry floor",
        registry_outcome(&registry::test_support::create_trust_source(pool, &single_use).await),
    );
    t.output(&[shown, unchanged_line(pool, &tenant, &before).await]);

    // 6. The control: single_use where it belongs.
    t.caption("Control: single_use stays allowed where it belongs, an on_demand_jwt source");
    let control = on_demand_source(&tenant, new_id(&ids, IdKind::TrustSource));
    t.command(
        "trust::submit_create_source(oidc_discovery, on_demand_jwt, replay_mode: single_use)",
    );
    let op = operation_ids(&ids);
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_source(&mut transaction, &submission(&op, at(40)), &control).await;
    transaction.commit().await.unwrap();
    let shown = gated_outcome(&outcome);
    let control_row = expect_applied("the on_demand_jwt control", outcome);
    assert!(
        control_row == stored(&control, 1),
        "the control was not written as requested"
    );
    let mut lines = vec![shown];
    lines.extend(source_lines(&control_row));
    t.output(&lines);

    t.note(
        "Not shown: an import (no import path exists yet, T10.5) and the renewal with a reused, \
         then a rotated token (A54, M2)",
    );
    let names: Vec<String> = sources(pool, &tenant)
        .await
        .iter()
        .map(|source| format!("{} {}", source.name, source.replay_mode.as_str()))
        .collect();
    assert!(
        names == ["cluster-a reusable", "ci single_use"],
        "the tenant's sources at the end"
    );
    t.caption("Reusable TokenReview accepted; single_use refused on create, update and the registry floor");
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
/// committed golden `tests/demo/golden/m1a/m1a-9.jsonl` (or is written as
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
    runner::assert_identical(&first, &second, &first_secrets);
    runner::assert_identical(&first, &second, &second_secrets);
}
