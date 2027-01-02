//! The exchange's finalize transaction on the database side
//! (`persistence::registry::read_authority` and `resolve_policy_revision`;
//! M2 WP6), run as an exchange login that holds exactly the exchange grants
//! (`exchange_privileges.sql`), as a token-issuing replica runs it:
//!
//! - the authority is every row the request and the grant name, and every
//!   row of the grant's allowed bindings, of the source's tenant, read into
//!   the core's types; a stored value the core cannot hold refuses the read;
//! - it holds the instance key and its tenant's key shared until the
//!   transaction ends, and locks no row: a writer of any table it reads
//!   waits for the commit, and a later exchange waits behind a waiting
//!   writer;
//! - a write of those tables without its key is refused;
//! - concurrent resolvers of one policy snapshot converge on one row, which
//!   an invalidation waits for until the signing transaction ends;
//! - a snapshot read back finishes the decision it was resolved for.
//!
//! Each writer here is the statements of its registry writer, run as the
//! database's owner behind the key that writer takes (migrations README,
//! "The order of the gated tenant writes").
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE`
//! (see `common/mod.rs`); each creates and drops its own database.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;
#[cfg(unix)]
#[path = "registry_authority/finalize.rs"]
mod finalizing;
#[cfg(unix)]
mod signing_fixture;
#[cfg(unix)]
#[path = "registry_authority/token_route.rs"]
mod token_routing;

use std::time::Duration;

use common::TestDb;
use skyoauth_core::{
    approval::{ObjectKey, Status},
    binding::Claim,
    exchange::{
        Authority, BindingProfile, Decision, Dependencies, ExchangeRequest, GrantRefusal,
        PrincipalType, Proof, Refusal, ReplayFacts, SourceType, VerifiedEvidence, VerifiedToken,
        decide_exchange,
    },
    finish::{PolicyProfile, PolicySnapshot, finish_reusable},
    issuance::{Allowlist, Dimension, ExchangeMode, SigningAlgorithm},
    opaque::{Microseconds, Opaque, Revision, ScopeToken, Seconds},
    scope::ScopeRequest,
};
use skyoauth_service::persistence::{
    self, PgPool,
    registry::{
        AuthorityError, AuthorityKeys, PolicyRevisionError, UploadedKey, read_authority,
        resolve_policy_revision,
    },
};
use sqlx::{PgConnection, Postgres, Transaction, postgres::PgPoolOptions};

/// Tenants `ten_a` and `ten_b`. In `ten_a`: the workload `wld_a`, the
/// service `svc_1` (its identity allows `rs_1`), the sources `src_ci`
/// (OIDC discovery) and `src_up` (uploaded keys of the keyset `ks_a`, its
/// version `ksv_1`), and the bindings of `wld_a`:
///
/// - `bnd_1` on `src_ci`; `bnd_2_off` on `src_ci`, disabled; `bnd_3_up` on
///   `src_up`; `bnd_4_k8s` on `src_ci`, a `kubernetes_production` binding;
///   `bnd_5_free` on `src_ci`, which no grant lists.
///
/// Grants of `wld_a`: `grt_direct`, direct, listing `bnd_1` to `bnd_4_k8s`
/// and the audiences `rs_1` and `rs_2`; `grt_deleg`, a delegation to
/// `svc_1` listing `bnd_1` and `rs_1`. Resource servers: `rs_1` (`api-1`),
/// whose version 1 schema has `project` (required) and `env`, assigned to
/// both tenants admitting version 1; `rs_2` (`api-2`), with no schema,
/// assigned to `ten_a` admitting none (an empty list, the form the admin
/// writers no longer write).
///
/// In `ten_b`: the workload `wld_b`, the source `src_b`, the binding
/// `bnd_b` and the direct grant `grt_b`.
const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled'), ('ten_b', 'b', 'ns_b', 'enabled');
    INSERT INTO principal VALUES
        ('wld_a', 'ten_a', 'workload', 'deployer', 'enabled'),
        ('svc_1', 'ten_a', 'service', 'deploy-api', 'enabled'),
        ('wld_b', 'ten_b', 'workload', 'other', 'enabled');
    INSERT INTO resource_server VALUES
        ('rs_1', 'api-1', 'API 1', '["wif"]', '["read", "write"]',
         '[{"version": 1, "dimensions": {"project": {"required": true}, "env": {"required": false}}}]',
         'enabled'),
        ('rs_2', 'api-2', 'API 2', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO audience_tenant_assignment VALUES
        ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read"]', '[1]', 'enabled'),
        ('ata_2', 'rs_2', 'ten_a', '["wif"]', '["read"]', '[]', 'enabled'),
        ('ata_b', 'rs_1', 'ten_b', '["wif"]', '["read"]', '[1]', 'enabled');
    INSERT INTO service_identity VALUES
        ('svc_1', 'ten_a', 'deploy-api', '["read"]', '{"project": ["p1", "p2"]}', 'enabled');
    INSERT INTO service_identity_resource_server VALUES ('svc_1', 'ten_a', 'rs_1');
    INSERT INTO egress_allowlist_entry VALUES
        ('egr_1', 'oidc_discovery', 'https://ci.example.com/.well-known/openid-configuration', 'enabled');
    INSERT INTO trust_keyset VALUES ('ks_a', 'ten_a', 'keys-a', 'enabled');
    INSERT INTO trust_keyset_version
        (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, status,
         provenance)
        VALUES ('ksv_1', 'ten_a', 'ks_a',
            '{"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}',
            'fp-1', timestamptz '2026-01-01 00:00:00+00', NULL, 'enabled', '{}');
    INSERT INTO trust_source VALUES
        ('src_ci', 'ten_a', 'ci', 'oidc_discovery', 'https://ci.example.com',
         'https://ci.example.com/.well-known/openid-configuration',
         NULL, NULL, NULL, NULL, NULL, NULL, NULL,
         '["https://identity.example.com"]', '["RS256"]', '{}', 'reusable_jwt', NULL, 'reusable', 'enabled'),
        ('src_up', 'ten_a', 'uploaded', 'uploaded_jwks', 'https://jobs.example.com',
         NULL, 'ks_a', NULL, NULL, NULL, NULL, NULL, NULL,
         '["https://identity.example.com"]', '["RS256"]', '{}', 'on_demand_jwt', NULL, 'single_use',
         'enabled'),
        ('src_b', 'ten_b', 'ci', 'oidc_discovery', 'https://ci.example.com',
         'https://ci.example.com/.well-known/openid-configuration',
         NULL, NULL, NULL, NULL, NULL, NULL, NULL,
         '["https://identity.example.com"]', '["RS256"]', '{}', 'reusable_jwt', NULL, 'reusable', 'enabled');
    INSERT INTO principal_binding VALUES
        ('bnd_1', 'ten_a', 'one', 'src_ci', 'generic_production', '{"sub": "repo:acme/one"}', 'wld_a', 'enabled'),
        ('bnd_2_off', 'ten_a', 'two', 'src_ci', 'generic_production', '{"sub": "repo:acme/two"}', 'wld_a',
         'disabled'),
        ('bnd_3_up', 'ten_a', 'three', 'src_up', 'generic_production', '{"sub": "job"}', 'wld_a', 'enabled'),
        ('bnd_4_k8s', 'ten_a', 'four', 'src_ci', 'kubernetes_production',
         '{"kubernetes.io/serviceaccount/namespace": "ns",
           "kubernetes.io/serviceaccount/service-account.name": "deployer",
           "kubernetes.io/serviceaccount/service-account.uid": "uid-1"}', 'wld_a', 'enabled'),
        ('bnd_5_free', 'ten_a', 'five', 'src_ci', 'generic_production', '{"sub": "repo:acme/five"}', 'wld_a',
         'enabled'),
        ('bnd_b', 'ten_b', 'b', 'src_b', 'generic_production', '{"sub": "repo:b"}', 'wld_b', 'enabled');
    INSERT INTO service_grant VALUES
        ('grt_direct', 'ten_a', 'direct', 'wld_a', NULL, 'direct', '["read"]', NULL,
         '{"project": ["p1"]}', 300, NULL, 'enabled', 'not_required'),
        ('grt_deleg', 'ten_a', 'deleg', 'wld_a', 'svc_1', 'delegation', '["read"]', '["read"]',
         '{"project": ["p1"], "env": ["prod"]}', 120, timestamptz '2030-01-01 00:00:00+00', 'enabled',
         'not_required'),
        ('grt_b', 'ten_b', 'b', 'wld_b', NULL, 'direct', '["read"]', NULL, '{}', 300, NULL, 'enabled',
         'not_required');
    INSERT INTO service_grant_binding VALUES
        ('grt_direct', 'bnd_1', 'ten_a', 'wld_a'), ('grt_direct', 'bnd_2_off', 'ten_a', 'wld_a'),
        ('grt_direct', 'bnd_3_up', 'ten_a', 'wld_a'), ('grt_direct', 'bnd_4_k8s', 'ten_a', 'wld_a'),
        ('grt_deleg', 'bnd_1', 'ten_a', 'wld_a'),
        ('grt_b', 'bnd_b', 'ten_b', 'wld_b');
    INSERT INTO service_grant_resource_server VALUES
        ('grt_direct', 'ten_a', 'rs_1'), ('grt_direct', 'ten_a', 'rs_2'),
        ('grt_deleg', 'ten_a', 'rs_1'), ('grt_b', 'ten_b', 'rs_1');
"#;

/// The test's database: `owner` is the role of `SKYOAUTH_IT_DATABASE_URL`,
/// which migrated and seeded it, and `exchange` a pool of a login granted
/// exactly the exchange privileges, as `migrate` grants them.
struct Db {
    db: TestDb,
    owner: PgPool,
    exchange: PgPool,
}

impl Db {
    async fn seeded() -> Self {
        let mut db = TestDb::create().await;
        let owner = db.pool().await;
        persistence::migrate(&owner).await.unwrap();
        sqlx::raw_sql(SEED).execute(&owner).await.unwrap();
        let runtime_role = db.runtime_role().await;
        let (login, connect) = db.create_login_role().await;
        persistence::apply_exchange_privileges(&owner, &login, &runtime_role)
            .await
            .unwrap();
        let exchange = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(connect)
            .await
            .unwrap();
        Self {
            db,
            owner,
            exchange,
        }
    }

    async fn drop(self) {
        self.db.drop([self.exchange, self.owner]).await;
    }
}

fn keys<'a>(source_id: &'a str, grant_id: &'a str, audience: &'a str) -> AuthorityKeys<'a> {
    AuthorityKeys {
        source_id,
        grant_id,
        audience,
        uploaded_key: None,
    }
}

/// The keys of `grt_deleg` through `src_up` and its key `ksv_1`: every
/// table of the authority has a row.
fn every_row() -> AuthorityKeys<'static> {
    AuthorityKeys {
        uploaded_key: Some(UploadedKey {
            keyset_id: "ks_a",
            version_id: "ksv_1",
        }),
        ..keys("src_up", "grt_deleg", "api-1")
    }
}

fn text<Kind>(value: &Opaque<Kind>) -> String {
    String::from_utf8(value.bytes.clone()).unwrap()
}

fn opaque<Kind>(value: &str) -> Opaque<Kind> {
    Opaque::new(value.as_bytes().to_vec())
}

fn texts<Kind>(values: &[Opaque<Kind>]) -> Vec<String> {
    values.iter().map(text).collect()
}

fn dimensions(dimensions: &[Dimension]) -> Vec<(String, Vec<String>)> {
    dimensions
        .iter()
        .map(|dimension| (text(&dimension.name), texts(&dimension.values)))
        .collect()
}

fn enabled(status: &Status) -> bool {
    matches!(status, Status::Enabled)
}

async fn backend_pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .unwrap()
}

/// Waits until the backend `blocked` waits for a lock held by `holder`, by
/// `pg_blocking_pids`, with a deadline so a test fails instead of hanging.
async fn wait_until_blocked(pool: &PgPool, blocked: i32, holder: i32) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(holder)
                .bind(blocked)
                .fetch_one(pool)
                .await
                .unwrap();
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the backend never waited for the other one");
}

fn key<A, B>(id: &Opaque<A>, revision: &Revision) -> ObjectKey<B> {
    ObjectKey {
        id: Opaque::new(id.bytes.clone()),
        revision: Revision(revision.0),
    }
}

/// The dependencies a decision on `authority` with its first binding
/// would give.
fn dependencies(authority: &Authority) -> Dependencies {
    let tenant = authority.tenant.as_ref().unwrap();
    let source = authority.source.as_ref().unwrap();
    let grant = authority.grant.as_ref().unwrap();
    let actor = authority.actor.as_ref().unwrap();
    let binding = &authority.bindings[0].binding;
    let server = authority.resource_server.as_ref().unwrap();
    let assignment = authority.assignment.as_ref().unwrap();
    Dependencies {
        tenant: key(&tenant.id, &tenant.revision),
        source: key(&source.id, &source.revision),
        grant: key(&grant.id, &grant.revision),
        actor: key(&actor.id, &actor.revision),
        binding: key(&binding.id, &binding.revision),
        service: authority
            .service
            .as_ref()
            .map(|row| key(&row.id, &row.revision)),
        service_principal: authority
            .service_principal
            .as_ref()
            .map(|row| key(&row.id, &row.revision)),
        resource_server: key(&server.id, &server.revision),
        assignment: key(&assignment.id, &assignment.revision),
    }
}

fn scopes(scopes: &[&str]) -> Vec<ScopeToken> {
    scopes
        .iter()
        .map(|scope| Opaque::new(scope.as_bytes().to_vec()))
        .collect()
}

fn project(values: &[&str]) -> Allowlist {
    Allowlist {
        version: 1,
        dimensions: vec![Dimension {
            name: Opaque::new(b"project".to_vec()),
            values: values
                .iter()
                .map(|value| Opaque::new(value.as_bytes().to_vec()))
                .collect(),
        }],
    }
}

/// Reads the authority of [`every_row`] and resolves its snapshot (scopes
/// `read`, `project` `p1`) as `new_id`, in `transaction`.
async fn finalize(
    transaction: &mut Transaction<'static, Postgres>,
    new_id: &str,
) -> Result<PolicySnapshot, PolicyRevisionError> {
    let authority = read_authority(transaction, &every_row()).await.unwrap();
    resolve_policy_revision(
        transaction,
        new_id,
        &authority,
        &dependencies(&authority),
        &scopes(&["read"]),
        &project(&["p1"]),
    )
    .await
}

/// `grt_direct` through `src_ci` for `api-1`: the source's tenant, every
/// row the grant names and every row of its allowed bindings, a disabled
/// one and one of another source included, each with its profile, in ID
/// order; a delegation adds the service and its
/// principal, an uploaded key its keyset and version. A grant, a key or a
/// source of another tenant, an unknown source and an unknown audience
/// read as absent rows.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_authority_is_every_row_the_request_names_in_one_tenant() {
    let db = Db::seeded().await;
    let mut tx = db.exchange.begin().await.unwrap();

    let direct = read_authority(&mut tx, &keys("src_ci", "grt_direct", "api-1"))
        .await
        .unwrap();
    let tenant = direct.tenant.as_ref().unwrap();
    assert_eq!(text(&tenant.id), "ten_a");
    assert!(enabled(&tenant.status) && tenant.revision.0 == 1);
    let source = direct.source.as_ref().unwrap();
    assert_eq!(
        (
            text(&source.id),
            text(&source.tenant),
            text(&source.exact_issuer)
        ),
        (
            "src_ci".into(),
            "ten_a".into(),
            "https://ci.example.com".into()
        )
    );
    assert!(matches!(source.kind, SourceType::OidcDiscovery));
    let grant = direct.grant.as_ref().unwrap();
    assert_eq!(
        texts(&grant.allowed_binding_ids),
        ["bnd_1", "bnd_2_off", "bnd_3_up", "bnd_4_k8s"]
    );
    assert_eq!(texts(&grant.resource_server_ids), ["rs_1", "rs_2"]);
    assert_eq!(texts(&grant.scopes), ["read"]);
    assert!(grant.default_scopes.is_none() && grant.target_service.is_none());
    assert_eq!(
        dimensions(&grant.resource_constraints),
        [("project".to_owned(), vec!["p1".to_owned()])]
    );
    assert_eq!(grant.max_ttl, 300);
    assert!(grant.valid_until.is_none());
    let actor = direct.actor.as_ref().unwrap();
    assert_eq!(text(&actor.id), "wld_a");
    assert!(matches!(actor.kind, PrincipalType::Workload));
    assert!(direct.service.is_none() && direct.service_principal.is_none());
    let bindings: Vec<(String, String, bool)> = direct
        .bindings
        .iter()
        .map(|row| {
            (
                text(&row.binding.id),
                text(&row.source),
                enabled(&row.status),
            )
        })
        .collect();
    assert_eq!(
        bindings,
        [
            ("bnd_1".into(), "src_ci".into(), true),
            ("bnd_2_off".into(), "src_ci".into(), false),
            ("bnd_3_up".into(), "src_up".into(), true),
            ("bnd_4_k8s".into(), "src_ci".into(), true),
        ]
    );
    assert!(matches!(
        [&direct.bindings[0].profile, &direct.bindings[3].profile],
        [
            BindingProfile::GenericProduction,
            BindingProfile::KubernetesProduction
        ]
    ));
    let policy: Vec<(String, String)> = direct.bindings[0]
        .binding
        .policy
        .iter()
        .map(|claim| (text(&claim.name), text(&claim.value)))
        .collect();
    assert_eq!(policy, [("sub".to_owned(), "repo:acme/one".to_owned())]);
    let server = direct.resource_server.as_ref().unwrap();
    assert_eq!(
        (text(&server.id), text(&server.audience)),
        ("rs_1".into(), "api-1".into())
    );
    assert!(server.allows_wif);
    assert_eq!(texts(&server.scopes), ["read", "write"]);
    let schema: Vec<(String, bool)> = server
        .schema
        .as_ref()
        .unwrap()
        .iter()
        .map(|dimension| (text(&dimension.name), dimension.required))
        .collect();
    assert_eq!(
        schema,
        [("env".to_owned(), false), ("project".to_owned(), true)]
    );
    let assignment = direct.assignment.as_ref().unwrap();
    assert_eq!(text(&assignment.id), "ata_1");
    assert!(assignment.admits_version_1 && assignment.allows_wif);
    assert!(direct.keyset.is_none() && direct.key_version.is_none());

    // A delegation, through the uploaded source and its key.
    let delegation = read_authority(&mut tx, &every_row()).await.unwrap();
    let grant = delegation.grant.as_ref().unwrap();
    assert_eq!(text(grant.target_service.as_ref().unwrap()), "svc_1");
    assert_eq!(texts(grant.default_scopes.as_ref().unwrap()), ["read"]);
    assert_eq!(grant.max_ttl, 120);
    // 2030-01-01T00:00:00Z.
    assert_eq!(grant.valid_until.as_ref().unwrap().0, 1_893_456_000_000_000);
    let service = delegation.service.as_ref().unwrap();
    assert_eq!(texts(&service.resource_server_ids), ["rs_1"]);
    assert_eq!(
        dimensions(&service.max_resource_constraints),
        [("project".to_owned(), vec!["p1".to_owned(), "p2".to_owned()])]
    );
    let service_principal = delegation.service_principal.as_ref().unwrap();
    assert!(matches!(service_principal.kind, PrincipalType::Service));
    assert!(matches!(
        delegation.source.as_ref().unwrap().kind,
        SourceType::UploadedJwks
    ));
    assert_eq!(text(&delegation.keyset.as_ref().unwrap().id), "ks_a");
    let version = delegation.key_version.as_ref().unwrap();
    assert_eq!(
        (text(&version.keyset), text(&version.fingerprint)),
        ("ks_a".into(), "fp-1".into())
    );
    // 2026-01-01T00:00:00Z.
    assert_eq!(version.effective_at.0, 1_767_225_600_000_000);
    assert!(version.expires_at.is_none());

    // A server without a schema, assigned admitting no version.
    let unversioned = read_authority(&mut tx, &keys("src_ci", "grt_direct", "api-2"))
        .await
        .unwrap();
    assert!(unversioned.resource_server.unwrap().schema.is_none());
    assert!(!unversioned.assignment.unwrap().admits_version_1);

    // Another tenant's grant and key read as absent; the source's tenant
    // stays the read's.
    let foreign = AuthorityKeys {
        uploaded_key: Some(UploadedKey {
            keyset_id: "ks_a",
            version_id: "ksv_1",
        }),
        ..keys("src_b", "grt_direct", "api-1")
    };
    let foreign = read_authority(&mut tx, &foreign).await.unwrap();
    assert_eq!(text(&foreign.tenant.unwrap().id), "ten_b");
    assert!(foreign.grant.is_none() && foreign.actor.is_none() && foreign.bindings.is_empty());
    assert!(foreign.keyset.is_none() && foreign.key_version.is_none());
    assert_eq!(text(&foreign.assignment.unwrap().id), "ata_b");
    let foreign = read_authority(&mut tx, &keys("src_ci", "grt_b", "api-1"))
        .await
        .unwrap();
    assert!(foreign.grant.is_none() && foreign.bindings.is_empty());

    // An unknown source names no tenant: nothing is read.
    let unknown = read_authority(&mut tx, &keys("src_none", "grt_direct", "api-1"))
        .await
        .unwrap();
    assert!(unknown.tenant.is_none() && unknown.source.is_none() && unknown.grant.is_none());
    assert!(unknown.resource_server.is_none() && unknown.assignment.is_none());
    // An unknown audience names no server and no assignment.
    let unknown = read_authority(&mut tx, &keys("src_ci", "grt_direct", "api-none"))
        .await
        .unwrap();
    assert!(unknown.resource_server.is_none() && unknown.assignment.is_none());
    assert!(unknown.grant.is_some());

    tx.rollback().await.unwrap();
    db.drop().await;
}

/// A key version's times keep their sign, as the registry reads them: a
/// time before the Unix epoch is a value, not an unreadable one.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_key_version_time_before_the_unix_epoch_is_read_with_its_sign() {
    let db = Db::seeded().await;
    sqlx::query(
        "INSERT INTO trust_keyset_version \
         (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, status, \
          provenance) \
         SELECT 'ksv_old', tenant_id, keyset_id, public_jwks, 'fp-old', \
                timestamptz '1969-12-31 23:59:59.999998+00', \
                timestamptz '1969-12-31 23:59:59.999999+00', status, provenance \
         FROM trust_keyset_version WHERE id = 'ksv_1'",
    )
    .execute(&db.owner)
    .await
    .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let old = AuthorityKeys {
        uploaded_key: Some(UploadedKey {
            keyset_id: "ks_a",
            version_id: "ksv_old",
        }),
        ..every_row()
    };
    let version = read_authority(&mut tx, &old)
        .await
        .unwrap()
        .key_version
        .unwrap();
    assert_eq!(version.effective_at.0, -2);
    assert_eq!(version.expires_at.map(|at| at.0), Some(-1));
    tx.rollback().await.unwrap();
    db.drop().await;
}

/// A stored value the core cannot hold refuses the read, naming its table
/// and column and no value; it is no reason to retry.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_value_the_core_cannot_hold_refuses_the_read() {
    let db = Db::seeded().await;
    for (change, table, column) in [
        (
            "UPDATE service_grant SET resource_constraints = '{\"project\": \"p1\"}', \
             revision = revision + 1 WHERE id = 'grt_direct'",
            "service_grant",
            "resource_constraints",
        ),
        (
            "UPDATE resource_server SET constraint_versions = \
             '[{\"version\": 2, \"dimensions\": {}}]', revision = revision + 1 WHERE id = 'rs_1'",
            "resource_server",
            "constraint_versions",
        ),
        (
            "UPDATE audience_tenant_assignment SET constraint_versions = '[2]', \
             revision = revision + 1 WHERE id = 'ata_1'",
            "audience_tenant_assignment",
            "constraint_versions",
        ),
    ] {
        let mut owner = db.owner.begin().await.unwrap();
        sqlx::query(change).execute(&mut *owner).await.unwrap();
        owner.commit().await.unwrap();
        let mut tx = db.exchange.begin().await.unwrap();
        let err = read_authority(&mut tx, &keys("src_ci", "grt_direct", "api-1"))
            .await
            .err()
            .unwrap();
        assert!(
            matches!(err, AuthorityError::Unreadable { table: t, column: c } if t == table && c == column),
            "{err}"
        );
        assert!(!err.is_retry());
        assert!(!err.to_string().contains("p1"), "{err}");
        tx.rollback().await.unwrap();
        // Mended, for the next case.
        let mend = match table {
            "service_grant" => {
                "UPDATE service_grant SET resource_constraints = '{}', revision = revision + 1 \
                 WHERE id = 'grt_direct'"
            }
            "resource_server" => {
                "UPDATE resource_server SET constraint_versions = '[]', revision = revision + 1 \
                 WHERE id = 'rs_1'"
            }
            _ => {
                "UPDATE audience_tenant_assignment SET constraint_versions = '[1]', \
                 revision = revision + 1 WHERE id = 'ata_1'"
            }
        };
        sqlx::query(mend).execute(&db.owner).await.unwrap();
    }
    db.drop().await;
}

/// The writers of the rows of the authority and of the snapshot, each as
/// the statements of its place in the gated order: its authority key
/// (`ten_a`'s, or the instance's), the tenant row `FOR SHARE` where the
/// writer takes it, then its row.
const WRITERS: [(&str, &str); 10] = [
    (
        "grant",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE; \
         UPDATE service_grant SET max_ttl = max_ttl - 1, revision = revision + 1 \
         WHERE id = 'grt_deleg'",
    ),
    (
        "binding",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE; \
         UPDATE principal_binding SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'bnd_1'",
    ),
    (
        "source",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE; \
         SELECT 1 FROM trust_source WHERE id = 'src_up' FOR NO KEY UPDATE; \
         UPDATE trust_source SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'src_up'",
    ),
    (
        "keyset version disable",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         SELECT 1 FROM trust_keyset WHERE id = 'ks_a' FOR NO KEY UPDATE; \
         UPDATE trust_keyset_version SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'ksv_1'",
    ),
    (
        "tenant status",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'",
    ),
    (
        "assignment",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         UPDATE audience_tenant_assignment SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'ata_1'",
    ),
    (
        "resource server",
        "SELECT pg_advisory_xact_lock(1397446985, 0); \
         UPDATE resource_server SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'rs_1'",
    ),
    (
        "service identity",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE; \
         UPDATE service_identity SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'svc_1'",
    ),
    (
        "principal",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         UPDATE principal SET status = 'disabled', revision = revision + 1 WHERE id = 'wld_a'",
    ),
    (
        "snapshot invalidation",
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         UPDATE policy_revision SET invalidated_at = statement_timestamp() \
         WHERE invalidated_at IS NULL",
    ),
];

/// Every writer of a row of the authority or of the snapshot waits for the
/// finalize transaction until it ends, holding none of its rows changed;
/// once it commits the writer applies. The next finalize reads what the
/// writer committed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_writer_waits_for_the_finalize_transaction_until_it_ends() {
    let db = Db::seeded().await;
    for (round, (writer, statements)) in WRITERS.iter().enumerate() {
        // The round's snapshot, committed first: a writer does not see, and
        // so does not wait for, a row the held transaction itself inserts.
        let mut first = db.exchange.begin().await.unwrap();
        finalize(&mut first, &format!("pr_first_{round}"))
            .await
            .unwrap();
        first.commit().await.unwrap();
        let mut tx = db.exchange.begin().await.unwrap();
        let exchange_pid = backend_pid(&mut tx).await;
        let snapshot = finalize(&mut tx, &format!("pr_wait_{round}"))
            .await
            .unwrap();
        assert!(!snapshot.invalidated, "{writer}");
        let mut writer_conn = db.owner.acquire().await.unwrap();
        let writer_pid = backend_pid(&mut writer_conn).await;
        let (written, ()) = tokio::join!(
            sqlx::raw_sql(*statements).execute(&mut *writer_conn),
            async {
                wait_until_blocked(&db.owner, writer_pid, exchange_pid).await;
                tx.commit().await.unwrap();
            }
        );
        written.unwrap_or_else(|err| panic!("{writer}: {err}"));
        drop(writer_conn);
    }
    // Every write is read by the next finalize transaction.
    let mut tx = db.exchange.begin().await.unwrap();
    let authority = read_authority(&mut tx, &every_row()).await.unwrap();
    assert!(!enabled(&authority.tenant.as_ref().unwrap().status));
    assert!(!enabled(&authority.source.as_ref().unwrap().status));
    assert!(!enabled(&authority.bindings[0].status));
    assert!(!enabled(&authority.key_version.as_ref().unwrap().status));
    assert!(!enabled(&authority.assignment.as_ref().unwrap().status));
    assert!(!enabled(
        &authority.resource_server.as_ref().unwrap().status
    ));
    assert!(!enabled(&authority.service.as_ref().unwrap().status));
    assert!(!enabled(&authority.actor.as_ref().unwrap().status));
    let grant = authority.grant.as_ref().unwrap();
    assert_eq!((grant.max_ttl, grant.revision.0), (119, 2));
    tx.rollback().await.unwrap();
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM policy_revision WHERE invalidated_at IS NULL")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert_eq!(live, 0);
    db.drop().await;
}

/// A write committed before the read is read; one the read waited for is
/// read as it committed (`READ COMMITTED`), a grant's changed list of
/// allowed bindings included.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_read_sees_every_write_committed_before_its_locks() {
    let db = Db::seeded().await;
    let direct = keys("src_ci", "grt_direct", "api-1");

    // Committed first.
    sqlx::query(
        "UPDATE principal_binding SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'bnd_1'",
    )
    .execute(&db.owner)
    .await
    .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let authority = read_authority(&mut tx, &keys("src_ci", "grt_direct", "api-1"))
        .await
        .unwrap();
    let first = &authority.bindings[0];
    assert_eq!(text(&first.binding.id), "bnd_1");
    assert!(!enabled(&first.status) && first.binding.revision.0 == 2);
    tx.rollback().await.unwrap();

    // Waited for: the read blocks at the writer's key, then reads the grant
    // as the writer committed it, also a writer that held the key for its
    // session and released it before committing.
    let mut writer = db.owner.begin().await.unwrap();
    let writer_pid = backend_pid(&mut writer).await;
    sqlx::raw_sql(
        "SELECT pg_advisory_lock(1397446996, hashtext('ten_a')); \
         SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE; \
         UPDATE service_grant SET max_ttl = 60, revision = revision + 1 WHERE id = 'grt_direct'; \
         SELECT pg_advisory_unlock(1397446996, hashtext('ten_a'))",
    )
    .execute(&mut *writer)
    .await
    .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let exchange_pid = backend_pid(&mut tx).await;
    let (read, ()) = tokio::join!(read_authority(&mut tx, &direct), async {
        wait_until_blocked(&db.owner, exchange_pid, writer_pid).await;
        writer.commit().await.unwrap();
    });
    let grant = read.unwrap().grant.unwrap();
    assert_eq!((grant.max_ttl, grant.revision.0), (60, 2));
    tx.rollback().await.unwrap();

    // A binding added to the grant's list while the read waited.
    let mut writer = db.owner.begin().await.unwrap();
    let writer_pid = backend_pid(&mut writer).await;
    sqlx::raw_sql(
        "SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE; \
         SELECT 1 FROM principal_binding WHERE id = 'bnd_5_free' FOR SHARE; \
         UPDATE service_grant SET revision = revision + 1 WHERE id = 'grt_direct'; \
         INSERT INTO service_grant_binding VALUES ('grt_direct', 'bnd_5_free', 'ten_a', 'wld_a')",
    )
    .execute(&mut *writer)
    .await
    .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let exchange_pid = backend_pid(&mut tx).await;
    let (read, ()) = tokio::join!(read_authority(&mut tx, &direct), async {
        wait_until_blocked(&db.owner, exchange_pid, writer_pid).await;
        writer.commit().await.unwrap();
    });
    let authority = read.unwrap();
    assert_eq!(authority.bindings.len(), 5);
    assert_eq!(
        texts(&authority.grant.unwrap().allowed_binding_ids),
        ["bnd_1", "bnd_2_off", "bnd_3_up", "bnd_4_k8s", "bnd_5_free"]
    );
    tx.rollback().await.unwrap();
    db.drop().await;
}

/// The writers of the gated order, each started first and holding its key
/// and its rows (the keyset version disable both of its rows, the keyset
/// before the version), and each started after the read holds its keys: in
/// every case one waits for the other and both
/// finish, with no deadlock (`40P01`) detected.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_read_and_the_writers_wait_instead_of_deadlocking() {
    let db = Db::seeded().await;
    let writers = [WRITERS[0], WRITERS[1], WRITERS[2], WRITERS[3], WRITERS[4]];
    for (round, (writer, statements)) in writers.iter().enumerate() {
        // The writer first: the read waits for it, then reads its write.
        let mut write = db.owner.begin().await.unwrap();
        let writer_pid = backend_pid(&mut write).await;
        sqlx::raw_sql(*statements)
            .execute(&mut *write)
            .await
            .unwrap_or_else(|err| panic!("{writer}: {err}"));
        let mut tx = db.exchange.begin().await.unwrap();
        let exchange_pid = backend_pid(&mut tx).await;
        let id = format!("pr_late_{round}");
        let (finalized, ()) = tokio::join!(finalize(&mut tx, &id), async {
            wait_until_blocked(&db.owner, exchange_pid, writer_pid).await;
            write.commit().await.unwrap();
        });
        finalized.unwrap_or_else(|err| panic!("{writer}: {err}"));
        tx.commit().await.unwrap();

        // The read first: the writer waits for it.
        let mut tx = db.exchange.begin().await.unwrap();
        let exchange_pid = backend_pid(&mut tx).await;
        finalize(&mut tx, &format!("pr_early_{round}"))
            .await
            .unwrap_or_else(|err| panic!("{writer}: {err}"));
        let mut writer_conn = db.owner.acquire().await.unwrap();
        let writer_pid = backend_pid(&mut writer_conn).await;
        let (written, ()) = tokio::join!(
            sqlx::raw_sql(*statements).execute(&mut *writer_conn),
            async {
                wait_until_blocked(&db.owner, writer_pid, exchange_pid).await;
                tx.commit().await.unwrap();
            }
        );
        written.unwrap_or_else(|err| panic!("{writer}: {err}"));
    }

    // All of them at once, several rounds, in both start orders: every
    // transaction finishes, none is chosen as a deadlock victim.
    for round in 0..6 {
        let mut tasks = Vec::new();
        for (writer, statements) in writers {
            let owner = db.owner.clone();
            tasks.push(tokio::spawn(async move {
                if round % 2 == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                sqlx::raw_sql(statements)
                    .execute(&owner)
                    .await
                    .map(|_| ())
                    .map_err(|err| format!("{writer}: {err}"))
            }));
        }
        for reader in 0..2 {
            let exchange = db.exchange.clone();
            tasks.push(tokio::spawn(async move {
                if round % 2 == 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let mut tx = exchange.begin().await.unwrap();
                let id = format!("pr_all_{round}_{reader}");
                finalize(&mut tx, &id)
                    .await
                    .map_err(|err| format!("finalize: {err}"))?;
                tokio::time::sleep(Duration::from_millis(20)).await;
                tx.commit().await.unwrap();
                Ok(())
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    }
    db.drop().await;
}

/// Concurrent resolvers of one snapshot converge on one row: the second
/// waits for the first's insert and takes its row once it commits, or
/// inserts its own once it rolls back; many at once all take one row. The
/// snapshot is read back as written, and an invalidation waits for the
/// transaction that holds it; once invalidated, the next resolver writes a
/// new row.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn concurrent_resolvers_of_one_snapshot_converge() {
    let db = Db::seeded().await;

    // The first commits: the second takes its row.
    let mut first = db.exchange.begin().await.unwrap();
    let first_pid = backend_pid(&mut first).await;
    let snapshot = finalize(&mut first, "pr_1").await.unwrap();
    assert_eq!(text(&snapshot.id), "pr_1");
    assert_eq!(
        (
            text(&snapshot.tenant),
            text(&snapshot.resource_server),
            text(snapshot.binding.as_ref().unwrap()),
            text(snapshot.grant.as_ref().unwrap()),
        ),
        (
            "ten_a".into(),
            "rs_1".into(),
            "bnd_1".into(),
            "grt_deleg".into()
        )
    );
    assert!(matches!(snapshot.profile, PolicyProfile::Wif));
    assert!(snapshot.human_policy.is_none() && !snapshot.invalidated);
    assert_eq!(texts(&snapshot.scopes), ["read"]);
    assert_eq!(snapshot.constraints.version, 1);
    assert_eq!(
        dimensions(&snapshot.constraints.dimensions),
        [("project".to_owned(), vec!["p1".to_owned()])]
    );
    let read_back = &snapshot.dependencies;
    assert_eq!(text(&read_back.source.id), "src_up");
    assert_eq!(text(&read_back.service.as_ref().unwrap().id), "svc_1");
    assert_eq!(text(&read_back.assignment.id), "ata_1");

    let mut second = db.exchange.begin().await.unwrap();
    let second_pid = backend_pid(&mut second).await;
    let (taken, ()) = tokio::join!(finalize(&mut second, "pr_2"), async {
        wait_until_blocked(&db.owner, second_pid, first_pid).await;
        first.commit().await.unwrap();
    });
    assert_eq!(text(&taken.unwrap().id), "pr_1");
    second.commit().await.unwrap();

    // The first rolls back: the second inserts its own.
    let mut first = db.exchange.begin().await.unwrap();
    let first_pid = backend_pid(&mut first).await;
    let authority = read_authority(&mut first, &every_row()).await.unwrap();
    resolve_policy_revision(
        &mut first,
        "pr_3",
        &authority,
        &dependencies(&authority),
        &scopes(&["read"]),
        &project(&["p2"]),
    )
    .await
    .unwrap();
    let mut second = db.exchange.begin().await.unwrap();
    let second_pid = backend_pid(&mut second).await;
    let authority = read_authority(&mut second, &every_row()).await.unwrap();
    let (named, read, constraints) = (
        dependencies(&authority),
        scopes(&["read"]),
        project(&["p2"]),
    );
    let (taken, ()) = tokio::join!(
        resolve_policy_revision(&mut second, "pr_4", &authority, &named, &read, &constraints),
        async {
            wait_until_blocked(&db.owner, second_pid, first_pid).await;
            first.rollback().await.unwrap();
        }
    );
    assert_eq!(text(&taken.unwrap().id), "pr_4");
    second.commit().await.unwrap();

    // Many at once.
    let mut tasks = Vec::new();
    for resolver in 0..6 {
        let exchange = db.exchange.clone();
        tasks.push(tokio::spawn(async move {
            let mut tx = exchange.begin().await.unwrap();
            let authority = read_authority(&mut tx, &every_row()).await.unwrap();
            let snapshot = resolve_policy_revision(
                &mut tx,
                &format!("pr_many_{resolver}"),
                &authority,
                &dependencies(&authority),
                &scopes(&["read"]),
                &project(&["p1", "p2"]),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            text(&snapshot.id)
        }));
    }
    let mut ids = Vec::new();
    for task in tasks {
        ids.push(task.await.unwrap());
    }
    ids.dedup();
    assert_eq!(ids.len(), 1, "{ids:?}");

    // An invalidation waits for the transaction that holds the snapshot.
    let mut holder = db.exchange.begin().await.unwrap();
    let holder_pid = backend_pid(&mut holder).await;
    let held = finalize(&mut holder, "pr_5").await.unwrap();
    assert_eq!(text(&held.id), "pr_1");
    let mut invalidator = db.owner.acquire().await.unwrap();
    let invalidator_pid = backend_pid(&mut invalidator).await;
    let (invalidated, ()) = tokio::join!(
        sqlx::query(
            "UPDATE policy_revision SET invalidated_at = statement_timestamp() WHERE id = 'pr_1'"
        )
        .execute(&mut *invalidator),
        async {
            wait_until_blocked(&db.owner, invalidator_pid, holder_pid).await;
            holder.commit().await.unwrap();
        }
    );
    assert_eq!(invalidated.unwrap().rows_affected(), 1);
    drop(invalidator);
    // Invalidated first: the next resolver writes a new live row.
    let mut tx = db.exchange.begin().await.unwrap();
    let fresh = finalize(&mut tx, "pr_6").await.unwrap();
    assert_eq!(text(&fresh.id), "pr_6");
    assert!(!fresh.invalidated);
    tx.commit().await.unwrap();

    // One live row per snapshot.
    let duplicated: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT FROM policy_revision WHERE invalidated_at IS NULL \
         GROUP BY tenant_id, snapshot_digest HAVING count(*) > 1) AS duplicates",
    )
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert_eq!(duplicated, 0);
    db.drop().await;
}

/// Every table the finalize transaction reads or writes carries both
/// triggers of `0021`, enabled always. The tables are the ones the backend
/// holds a lock on, so a read added later is checked too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_table_of_the_finalize_transaction_is_guarded() {
    let db = Db::seeded().await;
    let mut tx = db.exchange.begin().await.unwrap();
    finalize(&mut tx, "pr_1").await.unwrap();
    let pid = backend_pid(&mut tx).await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT c.relname::text FROM pg_locks l \
         JOIN pg_class c ON c.oid = l.relation \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE l.pid = $1 AND l.locktype = 'relation' AND c.relkind = 'r' \
             AND n.nspname = 'public' ORDER BY 1",
    )
    .bind(pid)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    // The thirteen the read takes rows of, and `policy_revision`.
    assert!(tables.len() >= 14, "{tables:?}");
    // `crate::finalize` reads the loaded key's row as well.
    for table in tables
        .iter()
        .map(String::as_str)
        .chain(["issuer_key_version"])
    {
        let triggers: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_trigger WHERE tgrelid = $1::regclass \
             AND tgenabled = 'A' AND tgname IN ($1 || '_authority_key', $1 || '_authority_lock')",
        )
        .bind(table)
        .fetch_one(&db.owner)
        .await
        .unwrap();
        assert_eq!(triggers, 2, "{table} is not guarded");
    }
    tx.rollback().await.unwrap();
    db.drop().await;
}

/// A role writes a row only holding its key: its tenant's or the
/// instance's, and for a resource server the instance's. The tables' owner
/// that holds none takes the instance key on its own; holding a shared key,
/// or another tenant's, it is refused like any role.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_write_without_its_key_is_refused() {
    let mut db = Db::seeded().await;
    let runtime = db.db.runtime_pool().await;
    const TENANT: &str =
        "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'";
    const SERVER: &str = "UPDATE resource_server SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'rs_1'";
    const OWN: &str = "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a'))";
    const OTHER: &str = "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_b'))";
    const SHARED: &str = "SELECT pg_advisory_xact_lock_shared(1397446996, hashtext('ten_a'))";
    const INSTANCE: &str = "SELECT pg_advisory_xact_lock(1397446985, 0)";
    const SHARED_INSTANCE: &str = "SELECT pg_advisory_xact_lock_shared(1397446985, 0)";
    const NEW_TENANT: &str = "INSERT INTO tenant VALUES ('ten_c', 'c', 'ns_c', 'enabled')";
    const ITS_OWN: &str = "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_c'))";
    const NEW_KEY: &str = "INSERT INTO issuer_key_version (kid, algorithm, public_key, \
         signing_key_reference, published_at, activate_after, signing_state, status, revision) \
         VALUES ('ikey_new', 'ES256', '\\x02', 'new.pem', now() - interval '2 days', \
             now() - interval '1 day', 'standby', 'enabled', 1)";
    const KEY: &str = "UPDATE issuer_key_version SET status = 'disabled', \
         revision = revision + 1 WHERE kid = 'ikey_old'";
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        NEW_KEY
            .replace("ikey_new", "ikey_old")
            .replace("\\x02", "\\x01"),
    ))
    .execute(&db.owner)
    .await
    .unwrap();
    for (held, write, allowed) in [
        (None, NEW_KEY, false),
        (Some(OWN), NEW_KEY, false),
        (Some(SHARED_INSTANCE), NEW_KEY, false),
        (Some(INSTANCE), NEW_KEY, true),
        (None, KEY, false),
        (Some(OWN), KEY, false),
        (Some(SHARED_INSTANCE), KEY, false),
        (Some(INSTANCE), KEY, true),
        (None, NEW_TENANT, false),
        (Some(ITS_OWN), NEW_TENANT, false),
        (Some(INSTANCE), NEW_TENANT, true),
        (None, TENANT, false),
        (Some(OTHER), TENANT, false),
        (Some(SHARED), TENANT, false),
        (Some(OWN), TENANT, true),
        (Some(INSTANCE), TENANT, true),
        (None, SERVER, false),
        (Some(OWN), SERVER, false),
        (Some(INSTANCE), SERVER, true),
    ] {
        for (pool, owner) in [(&runtime, false), (&db.owner, true)] {
            let allowed = allowed || (owner && held.is_none());
            let mut tx = pool.begin().await.unwrap();
            if let Some(held) = held {
                sqlx::query(held).execute(&mut *tx).await.unwrap();
            }
            let written = sqlx::query(write).execute(&mut *tx).await;
            match written {
                Ok(done) => assert!(
                    allowed && done.rows_affected() == 1,
                    "{owner} {held:?} {write}"
                ),
                Err(err) => {
                    let code = err.as_database_error().and_then(|err| err.code());
                    assert!(
                        !allowed && code.as_deref() == Some("SK001"),
                        "{owner} {held:?} {write}: {err}"
                    );
                }
            }
            tx.rollback().await.unwrap();
        }
    }
    runtime.close().await;
    db.drop().await;
}

/// A queued writer is served before a later exchange, so overlapping
/// exchanges cannot hold it off; and an exchange gives up on a key it
/// cannot get, as a retry.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_later_exchange_waits_behind_a_queued_writer() {
    let db = Db::seeded().await;
    let (_, disable) = WRITERS[4];
    let mut first = db.exchange.begin().await.unwrap();
    let first_pid = backend_pid(&mut first).await;
    finalize(&mut first, "pr_1").await.unwrap();
    let mut writer = db.owner.acquire().await.unwrap();
    let writer_pid = backend_pid(&mut writer).await;
    let mut second = db.exchange.begin().await.unwrap();
    let second_pid = backend_pid(&mut second).await;
    let keys = every_row();
    let (written, read) = tokio::join!(sqlx::raw_sql(disable).execute(&mut *writer), async {
        wait_until_blocked(&db.owner, writer_pid, first_pid).await;
        let (read, ()) = tokio::join!(read_authority(&mut second, &keys), async {
            wait_until_blocked(&db.owner, second_pid, writer_pid).await;
            first.commit().await.unwrap();
        });
        read
    });
    written.unwrap();
    assert!(!enabled(&read.unwrap().tenant.unwrap().status));
    second.rollback().await.unwrap();

    // A writer that does not finish: the exchange's lock timeout ends it.
    let mut holding = db.owner.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a'))")
        .execute(&mut *holding)
        .await
        .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let err = read_authority(&mut tx, &keys).await.err().unwrap();
    assert!(err.is_retry(), "{err}");
    tx.rollback().await.unwrap();
    holding.rollback().await.unwrap();
    drop(writer);
    db.drop().await;
}

/// Above `READ COMMITTED` the statements after the keys would read a
/// snapshot taken before they were granted, so the read refuses.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_read_refuses_a_snapshot_isolation_level() {
    let db = Db::seeded().await;
    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        let mut tx = db.exchange.begin().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET TRANSACTION ISOLATION LEVEL {level}"
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
        let err = read_authority(&mut tx, &every_row()).await.err().unwrap();
        assert!(
            matches!(err, AuthorityError::UnsupportedIsolation) && !err.is_retry(),
            "{level}: {err}"
        );
        tx.rollback().await.unwrap();
    }
    db.drop().await;
}

/// The read bounds the rest of its transaction: 2 s for a lock, and 3 s for
/// a statement or a pause, which the key writes' floor counts on.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_read_bounds_the_rest_of_the_transaction() {
    let db = Db::seeded().await;
    let mut tx = db.exchange.begin().await.unwrap();
    read_authority(&mut tx, &every_row()).await.unwrap();
    let bounds: (String, String, String) = sqlx::query_as(
        "SELECT current_setting('lock_timeout'), current_setting('statement_timeout'), \
         current_setting('idle_in_transaction_session_timeout')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(bounds, ("2s".into(), "3s".into(), "3s".into()));
    tx.rollback().await.unwrap();
    db.drop().await;
}

/// The decision the core takes for `grt_deleg` through `src_ci`, on the
/// authority the exchange role reads.
fn decide(authority: &Authority, now_micros: i64) -> Decision {
    let now = Microseconds(now_micros);
    let source = authority.source.as_ref().unwrap();
    let request = ExchangeRequest {
        mode: ExchangeMode::Delegation,
        source: opaque("src_ci"),
        grant: opaque("grt_deleg"),
        audience: opaque("api-1"),
        scope: ScopeRequest::Omitted,
    };
    let evidence = VerifiedEvidence {
        source: opaque("src_ci"),
        tenant: opaque("ten_a"),
        source_revision: Revision(source.revision.0),
        claims: vec![Claim {
            name: opaque("sub"),
            value: opaque("repo:acme/one"),
        }],
        proof: Proof::Token(VerifiedToken {
            exp: Seconds(now.0 / 1_000_000 + 600),
            jti: Some(opaque("proof_1")),
            key_version: None,
        }),
    };
    decide_exchange(
        &request,
        &evidence,
        authority,
        now,
        opaque("jti_1"),
        &ReplayFacts { skew: 60 },
    )
}

/// A real decision, its snapshot written and read back by the exchange
/// role, finishes: the two adapters agree with the core on every value. A
/// grant that ended before the Unix epoch is read and judged expired.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_read_back_snapshot_finishes_its_decision() {
    let db = Db::seeded().await;
    let now = 1_800_000_000_000_000;
    let named = keys("src_ci", "grt_deleg", "api-1");

    let mut tx = db.exchange.begin().await.unwrap();
    let authority = read_authority(&mut tx, &named).await.unwrap();
    let Decision::Reusable(candidate) = decide(&authority, now) else {
        panic!("the exchange is reusable");
    };
    let proposed = candidate.proposed();
    let snapshot = resolve_policy_revision(
        &mut tx,
        "pr_1",
        &authority,
        candidate.dependencies(),
        &proposed.scope,
        &proposed.constraints,
    )
    .await
    .unwrap();
    let finished = finish_reusable(
        candidate,
        &authority,
        &snapshot,
        Microseconds(now),
        &opaque("https://identity.example.com"),
        &SigningAlgorithm::Es256,
    );
    assert!(finished.is_ok());
    tx.commit().await.unwrap();

    sqlx::query(
        "UPDATE service_grant SET valid_until = '1969-12-31 23:59:59.999999+00', \
         revision = revision + 1 WHERE id = 'grt_deleg'",
    )
    .execute(&db.owner)
    .await
    .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let authority = read_authority(&mut tx, &named).await.unwrap();
    let grant = authority.grant.as_ref().unwrap();
    assert_eq!(grant.valid_until.as_ref().unwrap().0, -1);
    assert!(matches!(
        decide(&authority, now),
        Decision::Refused(Refusal::Grant(GrantRefusal::Expired))
    ));
    tx.rollback().await.unwrap();
    db.drop().await;
}

/// The read takes only the keyset of its own source, and reads nothing for
/// an identifier no column can hold.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_read_takes_no_other_keyset_and_no_unstorable_identifier() {
    let db = Db::seeded().await;
    sqlx::raw_sql(
        "INSERT INTO trust_keyset VALUES ('ks_other', 'ten_a', 'keys-other', 'enabled'); \
         INSERT INTO trust_keyset_version \
             (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, \
              status, provenance) \
         SELECT 'ksv_other', tenant_id, 'ks_other', public_jwks, 'fp-other', effective_at, \
             expires_at, status, provenance FROM trust_keyset_version WHERE id = 'ksv_1'",
    )
    .execute(&db.owner)
    .await
    .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let other = AuthorityKeys {
        uploaded_key: Some(UploadedKey {
            keyset_id: "ks_other",
            version_id: "ksv_other",
        }),
        ..every_row()
    };
    let authority = read_authority(&mut tx, &other).await.unwrap();
    assert!(authority.source.is_some());
    assert!(authority.keyset.is_none() && authority.key_version.is_none());
    let authority = read_authority(&mut tx, &keys("src_ci\0", "grt_direct", "api-1"))
        .await
        .unwrap();
    assert!(authority.tenant.is_none() && authority.source.is_none());
    tx.rollback().await.unwrap();
    db.drop().await;
}

/// A decision on rows the authority does not hold at their revisions is
/// `Moved`, and a stored row that differs from the decision's under its
/// digest is unreadable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stale_decision_and_an_altered_row_are_refused() {
    let db = Db::seeded().await;
    let mut tx = db.exchange.begin().await.unwrap();
    let authority = read_authority(&mut tx, &every_row()).await.unwrap();
    let mut stale = dependencies(&authority);
    stale.grant.revision = Revision(stale.grant.revision.0 + 1);
    let err = resolve_policy_revision(
        &mut tx,
        "pr_stale",
        &authority,
        &stale,
        &scopes(&["read"]),
        &project(&["p1"]),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, PolicyRevisionError::Moved) && err.is_retry());
    finalize(&mut tx, "pr_1").await.unwrap();
    tx.commit().await.unwrap();

    sqlx::raw_sql(
        "ALTER TABLE policy_revision DISABLE TRIGGER USER; \
         UPDATE policy_revision SET effective_scopes = '[\"write\"]' WHERE id = 'pr_1'",
    )
    .execute(&db.owner)
    .await
    .unwrap();
    let mut tx = db.exchange.begin().await.unwrap();
    let err = finalize(&mut tx, "pr_2").await.err().unwrap();
    assert!(
        matches!(err, PolicyRevisionError::Unreadable("snapshot_digest")),
        "{err}"
    );
    tx.rollback().await.unwrap();
    db.drop().await;
}

/// The files of `service/src` with a statement that writes a table of the
/// authority. A new one takes the key of what it writes
/// (`lock_authority_write`) before its first row lock, and a test drives it
/// as the runtime role, which `0021` refuses without the key (`0025` for
/// `issuer_key_version`, whose writes take it in `admin/issuer_key.rs`).
#[test]
fn the_files_that_write_the_authority_are_reviewed() {
    const REVIEWED: [&str; 8] = [
        "admin/workload.rs",
        "persistence/registry/audience.rs",
        "persistence/registry/grant.rs",
        "persistence/registry/issuer_key.rs",
        "persistence/registry/policy_revision.rs",
        "persistence/registry/tenant.rs",
        "persistence/registry/trust.rs",
        "trust/source.rs",
    ];
    const TABLES: [&str; 15] = [
        "issuer_key_version",
        "tenant",
        "resource_server",
        "audience_tenant_assignment",
        "principal",
        "principal_binding",
        "service_grant",
        "service_grant_binding",
        "service_grant_resource_server",
        "service_identity",
        "service_identity_resource_server",
        "trust_keyset",
        "trust_keyset_version",
        "trust_source",
        "policy_revision",
    ];
    fn writes(source: &str) -> bool {
        // Test modules seed rows as the owner.
        let source = source.split("\n#[cfg(test)]\nmod ").next().unwrap();
        let words: Vec<&str> = source
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|word| !word.is_empty())
            .collect();
        words.windows(3).any(|three| {
            let table = match three {
                ["INSERT", "INTO", table] | ["DELETE", "FROM", table] => table,
                ["UPDATE", table, "SET"] => table,
                _ => return false,
            };
            TABLES.contains(table)
        })
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut directories = vec![root.clone()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && writes(&std::fs::read_to_string(&path).unwrap())
            {
                let name = path.strip_prefix(&root).unwrap();
                found.push(name.to_str().unwrap().to_owned());
            }
        }
    }
    found.sort();
    assert_eq!(found, REVIEWED);
}

/// The issuer key's writers are called only by the admin operations, which
/// take the instance's authority key first, as `0025`'s trigger requires.
#[test]
fn only_the_admin_operations_call_the_issuer_key_writers() {
    const WRITERS: [&str; 3] = [
        "create_issuer_key",
        "lock_unretired_issuer_keys",
        "update_issuer_key",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut directories = vec![root.clone()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && std::fs::read_to_string(&path)
                    .unwrap()
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .any(|word| WRITERS.contains(&word))
            {
                let name = path.strip_prefix(&root).unwrap();
                found.push(name.to_str().unwrap().to_owned());
            }
        }
    }
    found.sort();
    assert_eq!(
        found,
        [
            "admin/issuer_key.rs",
            // Where they are defined, and the module that re-exports them.
            "persistence/registry/issuer_key.rs",
            "persistence/registry/mod.rs",
        ]
    );
}

/// The values a snapshot row cannot hold refuse before any statement, and
/// the transaction stays usable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_snapshot_the_row_cannot_hold_refuses_before_writing() {
    let db = Db::seeded().await;
    let mut tx = db.exchange.begin().await.unwrap();
    let authority = read_authority(&mut tx, &every_row()).await.unwrap();
    let reserved = Allowlist {
        version: 1,
        dimensions: vec![Dimension {
            name: Opaque::new(b"authorization".to_vec()),
            values: Vec::new(),
        }],
    };
    let err = resolve_policy_revision(
        &mut tx,
        "pr_x",
        &authority,
        &dependencies(&authority),
        &scopes(&["read"]),
        &reserved,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, PolicyRevisionError::Unwritable(_)) && !err.is_retry());
    let err = resolve_policy_revision(
        &mut tx,
        "",
        &authority,
        &dependencies(&authority),
        &scopes(&["read"]),
        &project(&["p1"]),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, PolicyRevisionError::Unwritable("id")));
    // Nothing was written, and the transaction goes on.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM policy_revision")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(count, 0);
    tx.rollback().await.unwrap();
    db.drop().await;
}
