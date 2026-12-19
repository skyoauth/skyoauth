//! The `null` fallback of a workload object's free-form `jsonb` member on
//! a real database (S3c-2b; `docs/proposals/workload-admin-routes.md`,
//! "Objects are built member by member": a row that cannot be rendered
//! follows the trust sources' rule, that member `null`, never a 500).
//!
//! A row written outside the service (SQL, a restore) can hold a
//! `constraint_versions` of a resource server or an assignment, a service
//! identity's `max_resource_constraints` or a grant's
//! `resource_constraints` nested deeper than `serde_json` reads (its
//! recursion limit of 128 levels; `rendered` false, see the `Rendered`
//! contract in `persistence/registry/model.rs`), or a number beyond `f64`
//! range (clamped to a finite value by the rendered readers: `rendered`
//! true). The strict readers still fail on either (the runtime selection
//! fails closed);
//! the rendered readers
//! (`registry::get_*_rendered`) read the member as text and render it as
//! the trust sources render `proof_bounds`, so the read, the short
//! disables, the service identity's audience removal and a grant's binding
//! and audience removals all apply, with `rendered` false, and the stored
//! value is never written. The list additions stay strict and refuse such a
//! row. A normal value round-trips unchanged.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, Audited},
    ids::test_support::SequentialIds,
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, AdminRole, AssertionProfile, AudienceTenantAssignment,
            BindingProfile, BootstrapRequest, GrantMode, JsonObject, NewAdminCredential,
            NewAdminIdentity, NewAdminRoleBinding, NewAudienceTenantAssignment, NewPrincipal,
            NewPrincipalBinding, NewResourceServer, NewServiceGrant, NewServiceIdentity, NewTenant,
            NewTrustSource, PrincipalKind, Profile, RegistryError, Rendered, ReplayMode,
            ResourceServer, SelectionError, ServiceGrant, ServiceIdentity, Status, TrustSourceKind,
            bootstrap_instance,
        },
    },
};
use sqlx::{AssertSqlSafe, Postgres, Transaction};

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// The instance `security_admin`: the resource server and assignment
/// writes.
const KEY_SEC: &str = "key_sec";
/// The `trust_admin` of `ten_a`: the service identity and grant writes.
const KEY_TRUST: &str = "key_trust_a";

/// A JSON array nested 200 levels deep: PostgreSQL's `jsonb` takes it,
/// `serde_json` (limit 128) does not.
const DEEP: &str = "repeat('[', 200) || repeat(']', 200)";

/// The largest finite `f64`, as `serde_json` reads and writes it.
const MAX_FINITE: f64 = f64::MAX;

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// Each object with a free-form member: its table, its ID and the member.
const MEMBERS: [(&str, &str, &str); 4] = [
    ("resource_server", "rs_1", "constraint_versions"),
    ("audience_tenant_assignment", "ata_1", "constraint_versions"),
    ("service_identity", "svc_1", "max_resource_constraints"),
    ("service_grant", "grt_1", "resource_constraints"),
];

/// The SQL of a value of `member` too deep to decode: an array element or
/// an object member nested 200 levels, of the type the schema requires.
fn too_deep(member: &str) -> String {
    if member == "constraint_versions" {
        format!("('[' || {DEEP} || ']')::jsonb")
    } else {
        format!("('{{\"a\": ' || {DEEP} || '}}')::jsonb")
    }
}

/// Writes `value` (SQL) into `member` of the row `id` of `table` outside
/// the service, with no event; the revision moves by one, as the schema's
/// revision trigger requires of every update.
async fn store(pool: &PgPool, (table, id, member): (&str, &str, &str), value: &str) {
    let sql =
        format!("UPDATE {table} SET {member} = {value}, revision = revision + 1 WHERE id = $1");
    let updated = sqlx::query(AssertSqlSafe(sql))
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1, "{table} {id}");
}

/// The stored `member` of the row `id` of `table`, as PostgreSQL prints it.
async fn stored_text(pool: &PgPool, (table, id, member): (&str, &str, &str)) -> String {
    let sql = format!("SELECT {member}::text FROM {table} WHERE id = $1");
    sqlx::query_scalar(AssertSqlSafe(sql))
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The decode failure a strict reader answers for a member it cannot read.
fn assert_undecodable<T: std::fmt::Debug>(result: Result<T, RegistryError>, what: &str) {
    match result {
        Err(RegistryError::Other(sqlx::Error::ColumnDecode { .. })) => {}
        other => panic!("{what}: expected a column decode error, got {other:?}"),
    }
}

async fn operator(pool: &PgPool, admin: &str, key: &str, role: AdminRole, tenant: Option<&str>) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{admin}"),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{admin}"),
            admin_id: admin.into(),
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

const DISCOVERY: &str =
    "https://token.actions.githubusercontent.com/.well-known/openid-configuration";

fn github_claims() -> BTreeMap<String, String> {
    [
        ("repository_owner_id", "123456"),
        ("repository_id", "456789"),
        ("event_name", "push"),
        ("ref", "refs/heads/main"),
        ("environment", "production"),
        (
            "workflow_ref",
            "acme/platform/.github/workflows/deploy.yml@refs/heads/main",
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect()
}

/// A bootstrapped instance, the tenant `ten_a` with the workload `wld_1`,
/// the resource servers `rs_1` and `rs_2` assigned to it (`ata_1`,
/// `ata_2`), the source `src_a` with the bindings `bnd_1` and `bnd_2` of
/// `wld_1`, the service `svc_1` (audiences `rs_1`, `rs_2`), the grant
/// `grt_1` (bindings `bnd_1`, `bnd_2`, audiences `rs_1`, `rs_2`), and the
/// operators of [`KEY_SEC`] and [`KEY_TRUST`]. Each free-form member holds
/// a normal value with nesting, a fraction and an integer beyond `f64`
/// precision.
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: "spki-sha256:first",
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_a".into(),
            name: "Tenant A".into(),
            secret_namespace: "ns_ten_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (id, kind) in [
        ("wld_1", PrincipalKind::Workload),
        ("svc_1", PrincipalKind::Service),
    ] {
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: id.into(),
                tenant_id: "ten_a".into(),
                kind,
                name: format!("principal-{id}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (rs, assignment) in [("rs_1", "ata_1"), ("rs_2", "ata_2")] {
        registry::test_support::create_resource_server(
            &pool,
            &NewResourceServer {
                id: rs.into(),
                audience: format!("{rs}-api"),
                name: format!("Server {rs}"),
                allowed_profiles: vec![Profile::Wif],
                scopes: strings(&["read"]),
                constraint_versions: normal_versions(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        registry::test_support::create_audience_tenant_assignment(
            &pool,
            &NewAudienceTenantAssignment {
                id: assignment.into(),
                resource_server_id: rs.into(),
                tenant_id: "ten_a".into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read"]),
                constraint_versions: normal_versions(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
         VALUES ('egr_gh', 'oidc_discovery', $1, 'enabled')",
    )
    .bind(DISCOVERY)
    .execute(&pool)
    .await
    .unwrap();
    registry::test_support::create_trust_source(
        &pool,
        &NewTrustSource {
            id: "src_a".into(),
            tenant_id: "ten_a".into(),
            name: "github".into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: "https://token.actions.githubusercontent.com".into(),
            discovery_url: Some(DISCOVERY.into()),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: strings(&["https://identity.example.com"]),
            algorithms: Some(strings(&["RS256"])),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::SingleUse,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for binding in ["bnd_1", "bnd_2"] {
        registry::test_support::create_principal_binding(
            &pool,
            &NewPrincipalBinding {
                id: binding.into(),
                tenant_id: "ten_a".into(),
                name: format!("binding-{binding}"),
                trust_source_id: "src_a".into(),
                profile: BindingProfile::GithubProduction,
                claim_match_policy: github_claims(),
                workload_principal_id: "wld_1".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_service_identity(
        &pool,
        &NewServiceIdentity {
            id: "svc_1".into(),
            tenant_id: "ten_a".into(),
            name: "service-svc_1".into(),
            max_scopes: strings(&["read"]),
            max_resource_constraints: normal_constraints(),
            resource_server_ids: strings(&["rs_1", "rs_2"]),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_service_grant(
        &pool,
        &NewServiceGrant {
            id: "grt_1".into(),
            tenant_id: "ten_a".into(),
            name: "grant-grt_1".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["read"]),
            default_scopes: None,
            resource_constraints: normal_constraints(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: strings(&["bnd_1", "bnd_2"]),
            resource_server_ids: strings(&["rs_1", "rs_2"]),
        },
    )
    .await
    .unwrap();
    operator(&pool, "adm_sec", KEY_SEC, AdminRole::SecurityAdmin, None).await;
    let trust = AdminRole::TrustAdmin;
    operator(&pool, "adm_trust_a", KEY_TRUST, trust, Some("ten_a")).await;
    (db, pool)
}

/// A normal `constraint_versions`: nesting, a fraction, and an integer
/// beyond `f64` precision that `serde_json` reads exactly.
fn normal_versions() -> Vec<Value> {
    vec![
        json!(1),
        json!(1.5),
        json!(9_007_199_254_740_993_u64),
        json!({"v": [true, null, "x"]}),
    ]
}

/// A normal free-form object, as [`normal_versions`].
fn normal_constraints() -> JsonObject {
    object(json!({
        "version": 2,
        "ratio": 0.25,
        "exact": 9_007_199_254_740_993_u64,
        "nested": {"list": [1, {"deep": [[["ok"]]]}]},
    }))
}

/// The four strict rows, in [`MEMBERS`]'s order.
struct Strict {
    server: ResourceServer,
    assignment: AudienceTenantAssignment,
    identity: ServiceIdentity,
    grant: ServiceGrant,
}

async fn strict(pool: &PgPool) -> Strict {
    Strict {
        server: registry::get_resource_server(pool, "rs_1").await.unwrap(),
        assignment: registry::get_audience_tenant_assignment(pool, "ata_1")
            .await
            .unwrap(),
        identity: registry::get_service_identity(pool, "ten_a", "svc_1")
            .await
            .unwrap(),
        grant: registry::get_service_grant(pool, "ten_a", "grt_1")
            .await
            .unwrap(),
    }
}

/// The admin request of `key` with a fresh generator.
fn request<'a>(key: &'a str, ids: &'a SequentialIds) -> AdminRequest<'a> {
    AdminRequest {
        public_identity: key,
        ids,
        now: at(5),
    }
}

/// `write` in a transaction that is committed when it succeeds.
async fn committed<T>(
    pool: &PgPool,
    write: impl AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, AdminWriteError>,
) -> T {
    let mut transaction = pool.begin().await.unwrap();
    let result = write(&mut transaction).await;
    match result {
        Ok(done) => {
            transaction.commit().await.unwrap();
            done
        }
        Err(err) => panic!("the write failed: {err:?}"),
    }
}

/// Every free-form member too deep to decode: the strict readers fail (the
/// precondition, as before this slice), and the rendered readers answer
/// each row as the strict reader read it before, but the member, which is
/// not rendered (an empty placeholder, `rendered` false).
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_member_too_deep_to_decode_is_read_as_not_rendered() {
    let (db, pool) = seeded().await;
    let before = strict(&pool).await;
    for target in MEMBERS {
        store(&pool, target, &too_deep(target.2)).await;
    }

    assert_undecodable(registry::get_resource_server(&pool, "rs_1").await, "rs");
    assert_undecodable(
        registry::get_audience_tenant_assignment(&pool, "ata_1").await,
        "assignment",
    );
    assert_undecodable(
        registry::get_service_identity(&pool, "ten_a", "svc_1").await,
        "identity",
    );
    assert_undecodable(
        registry::get_service_grant(&pool, "ten_a", "grt_1").await,
        "grant",
    );

    let server = registry::get_resource_server_rendered(&pool, "rs_1")
        .await
        .unwrap();
    let expected = ResourceServer {
        constraint_versions: vec![],
        revision: 2,
        ..before.server
    };
    assert_eq!(
        server,
        Rendered {
            row: expected,
            rendered: false
        }
    );
    let assignment = registry::get_audience_tenant_assignment_rendered(&pool, "ata_1")
        .await
        .unwrap();
    let expected = AudienceTenantAssignment {
        constraint_versions: vec![],
        revision: 2,
        ..before.assignment
    };
    assert_eq!(
        assignment,
        Rendered {
            row: expected,
            rendered: false
        }
    );
    let identity = registry::get_service_identity_rendered(&pool, "ten_a", "svc_1")
        .await
        .unwrap();
    let expected = ServiceIdentity {
        max_resource_constraints: JsonObject::new(),
        revision: 2,
        ..before.identity
    };
    assert_eq!(
        identity,
        Rendered {
            row: expected,
            rendered: false
        }
    );
    let grant = registry::get_service_grant_rendered(&pool, "ten_a", "grt_1")
        .await
        .unwrap();
    let expected = ServiceGrant {
        resource_constraints: JsonObject::new(),
        revision: 2,
        ..before.grant
    };
    assert_eq!(
        grant,
        Rendered {
            row: expected,
            rendered: false
        }
    );

    // Another tenant's or a missing object is still `NotFound`.
    assert!(matches!(
        registry::get_service_grant_rendered(&pool, "ten_b", "grt_1").await,
        Err(RegistryError::NotFound)
    ));
    assert!(matches!(
        registry::get_resource_server_rendered(&pool, "rs_missing").await,
        Err(RegistryError::NotFound)
    ));
    db.drop([pool]).await;
}

/// The value at the depth limit: 127 levels are rendered, 128 are not, as
/// for the trust sources' `proof_bounds`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_depth_limit_is_serde_json_s() {
    let (db, pool) = seeded().await;
    let target = MEMBERS[0];
    // The outer array is one level, so 126 more make 127.
    for (inner, rendered) in [(126, true), (127, false)] {
        let value = format!("('[' || repeat('[', {inner}) || repeat(']', {inner}) || ']')::jsonb");
        store(&pool, target, &value).await;
        let read = registry::get_resource_server_rendered(&pool, "rs_1")
            .await
            .unwrap();
        assert_eq!(read.rendered, rendered, "{inner}");
        assert_eq!(read.row.constraint_versions.len(), usize::from(rendered));
    }
    db.drop([pool]).await;
}

/// The short disables apply over a member too deep to decode: each writes
/// only `status` and `revision`, appends its event, and answers the row as
/// written with the member not rendered; the stored member keeps its bytes.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_short_disables_apply_over_a_member_too_deep_to_decode() {
    let (db, pool) = seeded().await;
    let before = strict(&pool).await;
    let mut texts = Vec::new();
    for target in MEMBERS {
        store(&pool, target, &too_deep(target.2)).await;
        texts.push(stored_text(&pool, target).await);
    }
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    let trust = request(KEY_TRUST, &ids);

    let server = committed(&pool, async |tx| {
        admin::disable_resource_server(tx, &sec, "rs_1", 2).await
    })
    .await;
    assert_disabled(&server, "resource_server.disable", "rs_1");
    let expected = ResourceServer {
        constraint_versions: vec![],
        status: Status::Disabled,
        revision: 3,
        ..before.server
    };
    assert_eq!(server.row.row, expected);

    let assignment = committed(&pool, async |tx| {
        admin::disable_audience_tenant_assignment(tx, &sec, "ata_1", 2).await
    })
    .await;
    assert_disabled(&assignment, "audience_tenant_assignment.disable", "ata_1");
    let expected = AudienceTenantAssignment {
        constraint_versions: vec![],
        status: Status::Disabled,
        revision: 3,
        ..before.assignment
    };
    assert_eq!(assignment.row.row, expected);

    let identity = committed(&pool, async |tx| {
        admin::disable_service_identity(tx, &trust, "ten_a", "svc_1", 2).await
    })
    .await;
    assert_disabled(&identity, "service_identity.disable", "svc_1");
    let expected = ServiceIdentity {
        max_resource_constraints: JsonObject::new(),
        status: Status::Disabled,
        revision: 3,
        ..before.identity
    };
    assert_eq!(identity.row.row, expected);

    let grant = committed(&pool, async |tx| {
        admin::disable_service_grant(tx, &trust, "ten_a", "grt_1", 2).await
    })
    .await;
    assert_disabled(&grant, "service_grant.disable", "grt_1");
    let expected = ServiceGrant {
        resource_constraints: JsonObject::new(),
        status: Status::Disabled,
        revision: 3,
        ..before.grant
    };
    assert_eq!(grant.row.row, expected);

    for (target, text) in MEMBERS.into_iter().zip(texts) {
        assert_eq!(stored_text(&pool, target).await, text, "{target:?}");
    }
    db.drop([pool]).await;
}

/// The answer of a disable of `id` at revision 2 (the stored value's
/// write took the first): not rendered, with the event `action` from
/// revision 2 to 3.
#[track_caller]
fn assert_disabled<T>(done: &Audited<Rendered<T>>, action: &str, id: &str) {
    assert!(!done.row.rendered, "{action}");
    assert_eq!(done.event.action, action);
    assert_eq!(done.event.object_id, id);
    assert_eq!(done.event.previous_revision, Some(2));
    assert_eq!(done.event.new_revision, Some(3));
    assert_eq!(done.event.outcome, "success");
}

/// A list removal applies over a member too deep to decode: the service
/// identity's audience removal answers the identity re-read with the
/// member not rendered, and a grant's binding and audience removals (the
/// registry writers S3c-2's writes call; the audited writers in
/// `the_grant_list_removals_apply_and_the_additions_refuse_over_a_member_too_deep`)
/// are followed by a re-read that works the same way. The strict grant
/// read still fails: nothing else
/// reads a placeholder.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_removals_and_their_re_read_apply_over_a_member_too_deep() {
    let (db, pool) = seeded().await;
    for target in MEMBERS {
        store(&pool, target, &too_deep(target.2)).await;
    }
    let identity_member = MEMBERS[2];
    let identity_text = stored_text(&pool, identity_member).await;
    let ids = SequentialIds::new();
    let trust = request(KEY_TRUST, &ids);

    let identity = committed(&pool, async |tx| {
        admin::remove_service_identity_resource_server(tx, &trust, "ten_a", "svc_1", 2, "rs_2")
            .await
    })
    .await;
    assert!(!identity.row.rendered);
    assert_eq!(identity.row.row.resource_server_ids, strings(&["rs_1"]));
    assert_eq!(identity.row.row.revision, 3);
    assert_eq!(identity.event.action, "service_identity.update");
    assert_eq!(identity.event.new_revision, Some(3));
    assert_eq!(stored_text(&pool, identity_member).await, identity_text);

    // The identity addition inserts the membership and advances the
    // revision before its strict read fails: the refusal must roll both
    // back, and the outer commit must write nothing.
    let events = event_count(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let refused = admin::add_service_identity_resource_server(
        &mut transaction,
        &trust,
        "ten_a",
        "svc_1",
        3,
        "rs_2",
    )
    .await;
    transaction.commit().await.unwrap();
    match refused {
        Err(AdminWriteError::Registry(error)) => {
            assert_undecodable::<()>(Err(error), "identity addition");
        }
        other => panic!("expected the decode error, got {other:?}"),
    }
    assert_eq!(event_count(&pool).await, events);
    let identity = registry::get_service_identity_rendered(&pool, "ten_a", "svc_1")
        .await
        .unwrap();
    assert_eq!(identity.row.revision, 3);
    assert_eq!(identity.row.resource_server_ids, strings(&["rs_1"]));
    assert_eq!(stored_text(&pool, identity_member).await, identity_text);

    let mut transaction = pool.begin().await.unwrap();
    let revision = registry::test_support::remove_service_grant_binding(
        &mut *transaction,
        "ten_a",
        "grt_1",
        2,
        "bnd_2",
    )
    .await
    .unwrap();
    let revision = registry::test_support::remove_service_grant_resource_server(
        &mut *transaction,
        "ten_a",
        "grt_1",
        revision,
        "rs_2",
    )
    .await
    .unwrap();
    let grant = registry::get_service_grant_rendered(&mut *transaction, "ten_a", "grt_1")
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert!(!grant.rendered);
    assert_eq!(grant.row.revision, revision);
    assert_eq!(grant.row.revision, 4);
    assert_eq!(grant.row.allowed_binding_ids, strings(&["bnd_1"]));
    assert_eq!(grant.row.resource_server_ids, strings(&["rs_1"]));
    assert_eq!(grant.row.resource_constraints, JsonObject::new());

    assert_undecodable(
        registry::get_service_grant(&pool, "ten_a", "grt_1").await,
        "grant",
    );
    db.drop([pool]).await;
}

async fn event_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A grant's list removals (S3c-2's audited writers) apply over a
/// `resource_constraints` too deep to decode: each reads the stored grant
/// and answers the re-read with the member not rendered, appends
/// `service_grant.update`, and leaves the stored member's bytes. The
/// additions, widening writes and no incident path (lead ruling,
/// 2026-12-19), still read the grant strictly: each is refused with the
/// decode error before the gate (with or without the acknowledgement) and
/// writes nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_grant_list_removals_apply_and_the_additions_refuse_over_a_member_too_deep() {
    let (db, pool) = seeded().await;
    let target = MEMBERS[3];
    store(&pool, target, &too_deep(target.2)).await;
    let text = stored_text(&pool, target).await;
    let ids = SequentialIds::new();
    let trust = request(KEY_TRUST, &ids);

    let binding = committed(&pool, async |tx| {
        admin::remove_service_grant_binding(tx, &trust, ("ten_a", "grt_1", 2), "bnd_2").await
    })
    .await;
    let audience = committed(&pool, async |tx| {
        admin::remove_service_grant_resource_server(tx, &trust, ("ten_a", "grt_1", 3), "rs_2").await
    })
    .await;
    for (done, previous) in [(&binding, 2), (&audience, 3)] {
        assert!(!done.row.rendered, "{done:?}");
        assert_eq!(done.row.row.resource_constraints, JsonObject::new());
        assert_eq!(done.row.row.revision, previous + 1);
        assert_eq!(done.event.action, "service_grant.update");
        assert_eq!(done.event.object_id, "grt_1");
        assert_eq!(done.event.previous_revision, Some(previous));
        assert_eq!(done.event.new_revision, Some(previous + 1));
        assert_eq!(done.event.outcome, "success");
    }
    assert_eq!(binding.row.row.allowed_binding_ids, strings(&["bnd_1"]));
    assert_eq!(audience.row.row.allowed_binding_ids, strings(&["bnd_1"]));
    assert_eq!(audience.row.row.resource_server_ids, strings(&["rs_1"]));
    assert_eq!(stored_text(&pool, target).await, text);

    // Without the acknowledgement too: the strict stored read comes before
    // the gate, so the answer is the decode error, never
    // `WideningNotAcknowledged`.
    let events = event_count(&pool).await;
    let calls = [(true, true), (true, false), (false, true), (false, false)];
    for (add_binding, acknowledge) in calls {
        let mut transaction = pool.begin().await.unwrap();
        let tx = &mut transaction;
        let grant = ("ten_a", "grt_1", 4);
        let refused = if add_binding {
            admin::add_service_grant_binding(tx, &trust, grant, "bnd_2", acknowledge).await
        } else {
            admin::add_service_grant_resource_server(tx, &trust, grant, "rs_2", acknowledge).await
        };
        // The refusal rolled its savepoint back: the commit writes nothing.
        transaction.commit().await.unwrap();
        match refused {
            Err(AdminWriteError::Registry(error)) => {
                assert_undecodable::<()>(Err(error), "addition");
            }
            other => panic!("{add_binding} {acknowledge}: not the decode error: {other:?}"),
        }
    }
    assert_eq!(event_count(&pool).await, events);
    let grant = registry::get_service_grant_rendered(&pool, "ten_a", "grt_1")
        .await
        .unwrap();
    assert_eq!(grant.row.revision, 4);
    assert_eq!(grant.row.allowed_binding_ids, strings(&["bnd_1"]));
    assert_eq!(grant.row.resource_server_ids, strings(&["rs_1"]));
    assert_eq!(stored_text(&pool, target).await, text);
    db.drop([pool]).await;
}

/// A normal member round-trips unchanged: each rendered read equals the
/// strict read, `rendered` true, and so do the answers of the disables and
/// the audience removal (an integer beyond `f64` precision exact, a
/// fraction, nesting).
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_normal_member_round_trips_unchanged() {
    let (db, pool) = seeded().await;
    let before = strict(&pool).await;
    assert_eq!(before.server.constraint_versions, normal_versions());
    assert_eq!(before.grant.resource_constraints, normal_constraints());

    assert_eq!(
        registry::get_resource_server_rendered(&pool, "rs_1")
            .await
            .unwrap(),
        Rendered {
            row: before.server.clone(),
            rendered: true
        }
    );
    assert_eq!(
        registry::get_audience_tenant_assignment_rendered(&pool, "ata_1")
            .await
            .unwrap(),
        Rendered {
            row: before.assignment.clone(),
            rendered: true
        }
    );
    assert_eq!(
        registry::get_service_identity_rendered(&pool, "ten_a", "svc_1")
            .await
            .unwrap(),
        Rendered {
            row: before.identity.clone(),
            rendered: true
        }
    );
    assert_eq!(
        registry::get_service_grant_rendered(&pool, "ten_a", "grt_1")
            .await
            .unwrap(),
        Rendered {
            row: before.grant.clone(),
            rendered: true
        }
    );

    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    let trust = request(KEY_TRUST, &ids);
    let server = committed(&pool, async |tx| {
        admin::disable_resource_server(tx, &sec, "rs_1", 1).await
    })
    .await;
    assert!(server.row.rendered);
    assert_eq!(server.row.row.constraint_versions, normal_versions());
    let assignment = committed(&pool, async |tx| {
        admin::disable_audience_tenant_assignment(tx, &sec, "ata_1", 1).await
    })
    .await;
    assert!(assignment.row.rendered);
    assert_eq!(assignment.row.row.constraint_versions, normal_versions());
    let identity = committed(&pool, async |tx| {
        admin::remove_service_identity_resource_server(tx, &trust, "ten_a", "svc_1", 1, "rs_2")
            .await
    })
    .await;
    assert!(identity.row.rendered);
    assert_eq!(
        identity.row.row.max_resource_constraints,
        normal_constraints()
    );
    let identity = committed(&pool, async |tx| {
        admin::disable_service_identity(tx, &trust, "ten_a", "svc_1", 2).await
    })
    .await;
    assert!(identity.row.rendered);
    assert_eq!(
        identity.row.row.max_resource_constraints,
        normal_constraints()
    );
    let grant = committed(&pool, async |tx| {
        admin::disable_service_grant(tx, &trust, "ten_a", "grt_1", 1).await
    })
    .await;
    assert!(grant.row.rendered);
    assert_eq!(
        grant.row.row,
        ServiceGrant {
            status: Status::Disabled,
            revision: 2,
            ..before.grant
        }
    );
    db.drop([pool]).await;
}

/// A number beyond `f64` range, which `serde_json` refuses, renders as the
/// largest finite `f64` of its sign, the trust sources' rule; the strict
/// read still fails, and the stored number is kept.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_number_beyond_range_is_clamped_as_for_the_trust_sources() {
    let (db, pool) = seeded().await;
    let target = MEMBERS[3];
    let beyond = "'{\"big\": 1e400, \"small\": -1e400, \"n\": 1}'::jsonb";
    store(&pool, target, beyond).await;
    let text = stored_text(&pool, target).await;
    assert_undecodable(
        registry::get_service_grant(&pool, "ten_a", "grt_1").await,
        "grant",
    );
    let grant = registry::get_service_grant_rendered(&pool, "ten_a", "grt_1")
        .await
        .unwrap();
    assert!(grant.rendered);
    assert_eq!(
        grant.row.resource_constraints,
        object(json!({"big": MAX_FINITE, "small": -MAX_FINITE, "n": 1}))
    );
    let ids = SequentialIds::new();
    let trust = request(KEY_TRUST, &ids);
    let disabled = committed(&pool, async |tx| {
        admin::disable_service_grant(tx, &trust, "ten_a", "grt_1", 2).await
    })
    .await;
    assert!(disabled.row.rendered);
    assert_eq!(disabled.row.row.status, Status::Disabled);
    assert_eq!(stored_text(&pool, target).await, text);
    db.drop([pool]).await;
}

/// The runtime selection reads `resource_constraints` strictly, never
/// rendered: a normal grant is selected with its member as stored, and a
/// grant whose member is too deep to decode, or holds a number beyond
/// `f64` range (which the rendered readers clamp), fails closed with the
/// store's decode error, so the token path never takes a placeholder or a
/// clamped value for the stored one.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_selection_reads_the_member_strictly_and_fails_closed() {
    let (db, pool) = seeded().await;
    let selection = registry::select_grant(&pool, "ten_a", "grt_1", "src_a", GrantMode::Direct)
        .await
        .unwrap();
    assert_eq!(selection.grant.resource_constraints, normal_constraints());

    let target = MEMBERS[3];
    let beyond = "'{\"big\": 1e400}'::jsonb".to_string();
    for value in [too_deep(target.2), beyond] {
        store(&pool, target, &value).await;
        let selected =
            registry::select_grant(&pool, "ten_a", "grt_1", "src_a", GrantMode::Direct).await;
        match selected {
            Err(SelectionError::Store(error)) => assert_undecodable::<()>(Err(error), &value),
            Err(other) => panic!("{value}: expected the decode error, got {other:?}"),
            Ok(selection) => panic!("{value}: selected {:?}", selection.grant),
        }
    }
    db.drop([pool]).await;
}

/// A binding's `claim_match_policy` has no free-form member: the schema
/// refuses any value that is not a string (`0004`), so it cannot be nested
/// and its strict decode cannot fail on depth; the binding paths are
/// unchanged.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_policy_cannot_hold_nesting() {
    let (db, pool) = seeded().await;
    let sql = format!(
        "UPDATE principal_binding SET claim_match_policy = \
         claim_match_policy || jsonb_build_object('sub', ({DEEP})::jsonb), \
         revision = revision + 1 WHERE id = 'bnd_1'"
    );
    let refused = sqlx::query(AssertSqlSafe(sql))
        .execute(&pool)
        .await
        .unwrap_err();
    let code = refused.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("23514"), "{refused:?}");
    db.drop([pool]).await;
}
