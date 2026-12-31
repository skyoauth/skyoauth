//! The `0017_policy_revision` table against a real PostgreSQL server, in
//! raw SQL: its `CHECK`s and profile shape, the live-snapshot key, the
//! same-tenant foreign keys, the immutability and set-once guards, the
//! delete and truncate guards, the runtime role's privileges, and the
//! delete of a grant or binding that a snapshot names, refused by its
//! foreign key and mapped by the registry.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL`, a URL for a role that may
//! create databases (and roles, for the runtime-role test); each test
//! creates and drops its own database. They are `#[ignore]`d, so runs
//! without a database report them as ignored.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use common::TestDb;
use skyoauth_service::persistence::{
    self, PgPool,
    registry::{self, InvariantKind, RegistryError},
};
use sqlx::AssertSqlSafe;

/// Two tenants, each with a workload principal, a trust source, a client
/// and its policy `hap_a` or `hap_b` for `rs_1`; `rs_2` is assigned to
/// `ten_b` only. `ten_a` has the bindings `bnd_a` (enabled, the grants'),
/// `bnd_lone` (disabled, in no grant) and `bnd_free` (disabled, in no grant
/// and no snapshot), and the grants `grt_a` (enabled), `grt_off` (disabled)
/// and `grt_free` (disabled), all three on `bnd_a`; `ten_b` has `bnd_b` and
/// `grt_b`. The snapshot `pr_off` of `ten_a` names `bnd_lone` and
/// `grt_off`, under the digest `a1`.
const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled'), ('ten_b', 'b', 'ns_b', 'enabled');
    INSERT INTO principal VALUES
        ('wld_a', 'ten_a', 'workload', 'wa', 'enabled'),
        ('wld_b', 'ten_b', 'workload', 'wb', 'enabled');
    INSERT INTO resource_server VALUES
        ('rs_1', 'api-1', 'API 1', '["wif"]', '["read"]', '[]', 'enabled'),
        ('rs_2', 'api-2', 'API 2', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO audience_tenant_assignment VALUES
        ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read"]', '[]', 'enabled'),
        ('ata_2', 'rs_1', 'ten_b', '["wif"]', '["read"]', '[]', 'enabled'),
        ('ata_3', 'rs_2', 'ten_b', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES
        ('ks_a', 'ten_a', 'ks_a', 'enabled'), ('ks_b', 'ten_b', 'ks_b', 'enabled');
    INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id,
        audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) VALUES
        ('src_a', 'ten_a', 'src_a', 'uploaded_jwks', 'https://issuer.example', 'ks_a',
         '["a"]', '["ES256"]', '{}', 'reusable_jwt', 'reusable', 'enabled'),
        ('src_b', 'ten_b', 'src_b', 'uploaded_jwks', 'https://issuer.example', 'ks_b',
         '["a"]', '["ES256"]', '{}', 'reusable_jwt', 'reusable', 'enabled');
    INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile,
        claim_match_policy, workload_principal_id, status) VALUES
        ('bnd_a', 'ten_a', 'a', 'src_a', 'generic_production', '{"sub": "a"}', 'wld_a', 'enabled'),
        ('bnd_lone', 'ten_a', 'lone', 'src_a', 'generic_production', '{"sub": "l"}', 'wld_a',
         'disabled'),
        ('bnd_free', 'ten_a', 'free', 'src_a', 'generic_production', '{"sub": "f"}', 'wld_a',
         'disabled'),
        ('bnd_b', 'ten_b', 'b', 'src_b', 'generic_production', '{"sub": "b"}', 'wld_b', 'enabled');
    INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, target_service_id, mode,
        scopes, default_scopes, resource_constraints, max_ttl, valid_until, status,
        activation_state) VALUES
        ('grt_a', 'ten_a', 'live', 'wld_a', NULL, 'direct', '["read"]', NULL, '{}', 300, NULL,
         'enabled', 'not_required'),
        ('grt_off', 'ten_a', 'issued', 'wld_a', NULL, 'direct', '["read"]', NULL, '{}', 300, NULL,
         'disabled', 'not_required'),
        ('grt_free', 'ten_a', 'unused', 'wld_a', NULL, 'direct', '["read"]', NULL, '{}', 300,
         NULL, 'disabled', 'not_required'),
        ('grt_b', 'ten_b', 'live', 'wld_b', NULL, 'direct', '["read"]', NULL, '{}', 300, NULL,
         'enabled', 'not_required');
    INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) VALUES
        ('grt_a', 'bnd_a', 'ten_a', 'wld_a'), ('grt_off', 'bnd_a', 'ten_a', 'wld_a'),
        ('grt_free', 'bnd_a', 'ten_a', 'wld_a'), ('grt_b', 'bnd_b', 'ten_b', 'wld_b');
    INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) VALUES
        ('grt_off', 'ten_a', 'rs_1');
    INSERT INTO oauth_client
        (id, tenant_id, client_id, name, display_name, redirect_rules, allowed_scopes, status) VALUES
        ('cli_a', 'ten_a', 'c-a', 'cli', 'CLI A', '[]', '["read"]', 'enabled'),
        ('cli_b', 'ten_b', 'c-b', 'cli', 'CLI B', '[]', '["read"]', 'enabled');
    INSERT INTO human_access_policy (id, tenant_id, resource_server_id, oauth_client_id,
        allowed_scopes, max_ttl, required_authentication, status) VALUES
        ('hap_a', 'ten_a', 'rs_1', 'cli_a', '["read"]', 60, '{}', 'enabled'),
        ('hap_b', 'ten_b', 'rs_1', 'cli_b', '["read"]', 60, '{}', 'enabled');
    INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id,
        dependency_revisions, selected_binding_id, grant_id, effective_scopes,
        effective_constraints, snapshot_digest) VALUES
        ('pr_off', 'ten_a', 'wif', 'rs_1', '[{"kind": "service_grant", "id": "grt_off", "revision": 1}]',
         'bnd_lone', 'grt_off', '["read"]', '{}', decode(repeat('a1', 32), 'hex'));
"#;

async fn setup() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    run(&pool, SEED).await;
    (db, pool)
}

async fn run(pool: &PgPool, sql: &str) {
    if let Err(err) = sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(pool)
        .await
    {
        panic!("{sql}: {err}");
    }
}

/// The SQLSTATE and constraint name of the refusal of `sql`.
async fn refusal(pool: &PgPool, sql: &str) -> (String, Option<String>) {
    let err = sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(pool)
        .await
        .expect_err(sql);
    let db = err.as_database_error().expect(sql);
    (
        db.code().expect(sql).into_owned(),
        db.constraint().map(str::to_owned),
    )
}

/// Checks that `sql` is refused with `code` naming `constraint`.
async fn refused(pool: &PgPool, sql: &str, code: &str, constraint: &str) {
    assert_eq!(
        refusal(pool, sql).await,
        (code.to_owned(), Some(constraint.to_owned())),
        "{sql}"
    );
}

/// Checks that a guard trigger (`SK001`) refuses `sql`.
async fn guarded(pool: &PgPool, sql: &str) {
    assert_eq!(refusal(pool, sql).await.0, "SK001", "{sql}");
}

/// `n` bytes of the hex byte `byte`, as SQL.
fn bytes(byte: &str, n: usize) -> String {
    format!("decode(repeat('{byte}', {n}), 'hex')")
}

/// A WIF snapshot `pr_x` of `ten_a` for `rs_1` through `bnd_a` and `grt_a`,
/// its digest `01`, with some columns replaced: each `(column, value)` of
/// `changes` holds `value` (SQL) instead.
fn snapshot(changes: &[(&str, &str)]) -> String {
    let mut columns = vec![
        ("id", "'pr_x'".to_owned()),
        ("tenant_id", "'ten_a'".into()),
        ("profile", "'wif'".into()),
        ("resource_server_id", "'rs_1'".into()),
        (
            "dependency_revisions",
            r#"'[{"kind": "service_grant", "id": "grt_a", "revision": 1}]'"#.into(),
        ),
        ("selected_binding_id", "'bnd_a'".into()),
        ("grant_id", "'grt_a'".into()),
        ("human_access_policy_id", "NULL".into()),
        ("effective_scopes", r#"'["read"]'"#.into()),
        ("effective_constraints", "'{}'".into()),
        ("snapshot_digest", bytes("01", 32)),
        ("created_at", "statement_timestamp()".into()),
        ("invalidated_at", "NULL".into()),
    ];
    for (column, value) in changes {
        let slot = columns
            .iter_mut()
            .find(|(name, _)| name == column)
            .expect(column);
        slot.1 = (*value).into();
    }
    let names: Vec<&str> = columns.iter().map(|(name, _)| *name).collect();
    let values: Vec<&str> = columns.iter().map(|(_, value)| value.as_str()).collect();
    format!(
        "INSERT INTO policy_revision ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    )
}

/// The columns of a `human_cli` snapshot through `hap_a`.
const HUMAN: [(&str, &str); 4] = [
    ("profile", "'human_cli'"),
    ("selected_binding_id", "NULL"),
    ("grant_id", "NULL"),
    ("human_access_policy_id", "'hap_a'"),
];

/// `HUMAN` with `changes` after it.
fn human<'a>(changes: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    HUMAN.iter().chain(changes).copied().collect()
}

/// Whether `result` is the registry's mapping of a `23503` of `constraint`.
fn is_foreign_key(result: &Result<(), RegistryError>, constraint: &str) -> bool {
    matches!(
        result,
        Err(RegistryError::Invariant {
            kind: InvariantKind::ForeignKey,
            constraint: Some(name),
        }) if *name == constraint
    )
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_snapshot_is_one_bounded_row_of_its_profiles_shape() {
    let (db, pool) = setup().await;
    let long = format!("'{}'", "x".repeat(256));
    let short_digest = bytes("01", 31);
    let long_digest = bytes("01", 33);
    let checks: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (vec![("id", "''")], "policy_revision_id_check"),
        (vec![("id", &long)], "policy_revision_id_octet_length_check"),
        (
            vec![("profile", "'human'")],
            "policy_revision_profile_check",
        ),
        (
            vec![("dependency_revisions", "'[]'")],
            "policy_revision_dependency_revisions_check",
        ),
        (
            vec![("dependency_revisions", "'{}'")],
            "policy_revision_dependency_revisions_check",
        ),
        (
            vec![("dependency_revisions", "'\"grt_a\"'")],
            "policy_revision_dependency_revisions_check",
        ),
        (
            vec![("effective_scopes", r#"'["read write"]'"#)],
            "skyoauth_scope_list_check",
        ),
        (
            vec![("effective_scopes", "'{}'")],
            "skyoauth_scope_list_check",
        ),
        (
            vec![("effective_constraints", "'[]'")],
            "policy_revision_effective_constraints_check",
        ),
        (
            vec![("snapshot_digest", &short_digest)],
            "policy_revision_snapshot_digest_octet_length_check",
        ),
        (
            vec![("snapshot_digest", &long_digest)],
            "policy_revision_snapshot_digest_octet_length_check",
        ),
        (
            vec![("snapshot_digest", "''::bytea")],
            "policy_revision_snapshot_digest_octet_length_check",
        ),
        (
            vec![("created_at", "'infinity'")],
            "policy_revision_created_at_range_check",
        ),
        (
            vec![("invalidated_at", "'infinity'")],
            "policy_revision_invalidated_at_range_check",
        ),
        (
            vec![(
                "invalidated_at",
                "statement_timestamp() - interval '1 second'",
            )],
            "policy_revision_invalidated_at_check",
        ),
        // The shape of each profile: a WIF snapshot with both its binding
        // and grant and no human policy, a human one with its policy alone.
        (
            vec![("selected_binding_id", "NULL")],
            "policy_revision_profile_shape_check",
        ),
        (
            vec![("grant_id", "NULL")],
            "policy_revision_profile_shape_check",
        ),
        (
            vec![("human_access_policy_id", "'hap_a'")],
            "policy_revision_profile_shape_check",
        ),
        (
            human(&[("human_access_policy_id", "NULL")]),
            "policy_revision_profile_shape_check",
        ),
        (
            human(&[("selected_binding_id", "'bnd_a'")]),
            "policy_revision_profile_shape_check",
        ),
        (
            human(&[("grant_id", "'grt_a'")]),
            "policy_revision_profile_shape_check",
        ),
        (
            human(&[("profile", "'human_session'"), ("grant_id", "'grt_a'")]),
            "policy_revision_profile_shape_check",
        ),
        (
            human(&[
                ("profile", "'human_session'"),
                ("human_access_policy_id", "NULL"),
            ]),
            "policy_revision_profile_shape_check",
        ),
    ];
    for (changes, constraint) in checks {
        refused(&pool, &snapshot(&changes), "23514", constraint).await;
    }
    // The bounds of the references, each 255 bytes at most.
    for (column, constraint) in [
        ("tenant_id", "policy_revision_tenant_id_octet_length_check"),
        (
            "resource_server_id",
            "policy_revision_server_id_octet_length_check",
        ),
        (
            "selected_binding_id",
            "policy_revision_selected_binding_id_octet_length_check",
        ),
        ("grant_id", "policy_revision_grant_id_octet_length_check"),
    ] {
        refused(&pool, &snapshot(&[(column, &long)]), "23514", constraint).await;
    }
    refused(
        &pool,
        &snapshot(&human(&[("human_access_policy_id", &long)])),
        "23514",
        "policy_revision_human_access_policy_id_octet_length_check",
    )
    .await;
    // Missing values.
    for column in [
        "tenant_id",
        "profile",
        "resource_server_id",
        "dependency_revisions",
        "effective_scopes",
        "effective_constraints",
        "snapshot_digest",
        "created_at",
    ] {
        let (code, _) = refusal(&pool, &snapshot(&[(column, "NULL")])).await;
        assert_eq!(code, "23502", "{column}");
    }

    // Each profile's shape is accepted; 255-byte IDs fit; the defaults.
    run(&pool, &snapshot(&[])).await;
    run(
        &pool,
        &snapshot(&human(&[
            ("id", "'pr_h1'"),
            ("snapshot_digest", &bytes("02", 32)),
        ])),
    )
    .await;
    run(
        &pool,
        &snapshot(&human(&[
            ("id", "'pr_h2'"),
            ("profile", "'human_session'"),
            ("snapshot_digest", &bytes("03", 32)),
        ])),
    )
    .await;
    let id_255 = format!("'{}'", "p".repeat(255));
    run(
        &pool,
        &snapshot(&[("id", &id_255), ("snapshot_digest", &bytes("04", 32))]),
    )
    .await;
    run(
        &pool,
        "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
         dependency_revisions, human_access_policy_id, effective_scopes, \
         effective_constraints, snapshot_digest) VALUES ('pr_d', 'ten_a', 'human_cli', 'rs_1', \
         '[1]', 'hap_a', '[]', '{\"projects\": [\"p1\"]}', decode(repeat('05', 32), 'hex'))",
    )
    .await;
    let (stamped, invalidated): (bool, bool) = sqlx::query_as(
        "SELECT created_at BETWEEN now() - interval '1 minute' AND now(), \
         invalidated_at IS NULL FROM policy_revision WHERE id = 'pr_d'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(stamped && invalidated);
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn one_live_snapshot_per_tenant_and_digest() {
    let (db, pool) = setup().await;
    run(&pool, &snapshot(&[])).await;
    refused(
        &pool,
        &snapshot(&[("snapshot_digest", &bytes("02", 32))]),
        "23505",
        "policy_revision_pkey",
    )
    .await;
    refused(
        &pool,
        &snapshot(&[("id", "'pr_y'")]),
        "23505",
        "policy_revision_live_snapshot_key",
    )
    .await;
    // The same digest in another tenant is another snapshot.
    run(
        &pool,
        &snapshot(&[
            ("id", "'pr_b'"),
            ("tenant_id", "'ten_b'"),
            ("selected_binding_id", "'bnd_b'"),
            ("grant_id", "'grt_b'"),
        ]),
    )
    .await;
    // Once invalidated, a new row takes the digest; then that one is live.
    run(
        &pool,
        "UPDATE policy_revision SET invalidated_at = statement_timestamp() WHERE id = 'pr_x'",
    )
    .await;
    run(&pool, &snapshot(&[("id", "'pr_y'")])).await;
    refused(
        &pool,
        &snapshot(&[("id", "'pr_z'")]),
        "23505",
        "policy_revision_live_snapshot_key",
    )
    .await;
    // A second invalidated row of the digest is no conflict.
    run(
        &pool,
        &snapshot(&[
            ("id", "'pr_z'"),
            ("invalidated_at", "statement_timestamp()"),
        ]),
    )
    .await;
    // The ID is unique across tenants too.
    refused(
        &pool,
        &snapshot(&[
            ("id", "'pr_x'"),
            ("tenant_id", "'ten_b'"),
            ("selected_binding_id", "'bnd_b'"),
            ("grant_id", "'grt_b'"),
            ("snapshot_digest", &bytes("09", 32)),
        ]),
        "23505",
        "policy_revision_pkey",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_reference_is_of_the_snapshots_tenant() {
    let (db, pool) = setup().await;
    let other = bytes("02", 32);
    for (changes, constraint) in [
        // rs_2 is assigned to ten_b only.
        (
            vec![("resource_server_id", "'rs_2'")],
            "policy_revision_assignment_fkey",
        ),
        (
            vec![("resource_server_id", "'rs_none'")],
            "policy_revision_assignment_fkey",
        ),
        (
            vec![("selected_binding_id", "'bnd_b'")],
            "policy_revision_selected_binding_id_fkey",
        ),
        (
            vec![("selected_binding_id", "'bnd_none'")],
            "policy_revision_selected_binding_id_fkey",
        ),
        (
            vec![("grant_id", "'grt_b'")],
            "policy_revision_grant_id_fkey",
        ),
        (
            vec![("grant_id", "'grt_none'")],
            "policy_revision_grant_id_fkey",
        ),
        (
            human(&[("human_access_policy_id", "'hap_b'")]),
            "policy_revision_human_access_policy_id_fkey",
        ),
        (
            human(&[("human_access_policy_id", "'hap_none'")]),
            "policy_revision_human_access_policy_id_fkey",
        ),
    ] {
        refused(&pool, &snapshot(&changes), "23503", constraint).await;
    }
    // ten_b's own references are accepted for ten_b, and ten_a's refused.
    run(
        &pool,
        &snapshot(&[
            ("tenant_id", "'ten_b'"),
            ("resource_server_id", "'rs_2'"),
            ("selected_binding_id", "'bnd_b'"),
            ("grant_id", "'grt_b'"),
        ]),
    )
    .await;
    refused(
        &pool,
        &snapshot(&[
            ("id", "'pr_y'"),
            ("tenant_id", "'ten_b'"),
            ("grant_id", "'grt_b'"),
            ("snapshot_digest", &other),
        ]),
        "23503",
        "policy_revision_selected_binding_id_fkey",
    )
    .await;
    refused(
        &pool,
        &snapshot(&human(&[
            ("id", "'pr_y'"),
            ("tenant_id", "'ten_b'"),
            ("snapshot_digest", &other),
        ])),
        "23503",
        "policy_revision_human_access_policy_id_fkey",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_snapshot_is_fixed_but_its_invalidation_set_once() {
    let (db, pool) = setup().await;
    run(&pool, &snapshot(&human(&[]))).await;
    for assignment in [
        "id = 'pr_y'",
        "tenant_id = 'ten_b'",
        "profile = 'human_session'",
        "resource_server_id = 'rs_2'",
        "dependency_revisions = '[2]'",
        "selected_binding_id = 'bnd_a'",
        "grant_id = 'grt_a'",
        "human_access_policy_id = NULL",
        "effective_scopes = '[]'",
        "effective_constraints = '{\"projects\": [\"p1\"]}'",
        "snapshot_digest = decode(repeat('02', 32), 'hex')",
        "created_at = created_at - interval '1 second'",
    ] {
        guarded(
            &pool,
            &format!("UPDATE policy_revision SET {assignment} WHERE id = 'pr_x'"),
        )
        .await;
    }
    // An update that changes nothing passes.
    run(
        &pool,
        "UPDATE policy_revision SET effective_scopes = effective_scopes WHERE id = 'pr_x'",
    )
    .await;
    run(
        &pool,
        "UPDATE policy_revision SET invalidated_at = statement_timestamp() WHERE id = 'pr_x'",
    )
    .await;
    for assignment in [
        "invalidated_at = NULL",
        "invalidated_at = invalidated_at + interval '1 second'",
    ] {
        guarded(
            &pool,
            &format!("UPDATE policy_revision SET {assignment} WHERE id = 'pr_x'"),
        )
        .await;
    }
    run(
        &pool,
        "UPDATE policy_revision SET invalidated_at = invalidated_at WHERE id = 'pr_x'",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_snapshot_is_ever_deleted_or_truncated() {
    let (db, pool) = setup().await;
    guarded(&pool, "DELETE FROM policy_revision WHERE id = 'pr_off'").await;
    guarded(&pool, "DELETE FROM policy_revision").await;
    guarded(&pool, "TRUNCATE policy_revision").await;
    guarded(&pool, "TRUNCATE policy_revision CASCADE").await;
    // A DELETE that matches no row passes the row guard.
    run(&pool, "DELETE FROM policy_revision WHERE id = 'pr_none'").await;
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM policy_revision")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kept, 1);
    // Every guard fires in replica mode too.
    let triggers: Vec<(String, String)> = sqlx::query_as(
        "SELECT tgname::text, tgenabled::text FROM pg_trigger \
         WHERE tgrelid = 'policy_revision'::regclass AND NOT tgisinternal \
             AND tgname !~ '_authority_(key|lock)$' ORDER BY tgname",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let always = |name: &str| (name.to_owned(), "A".to_owned());
    assert_eq!(
        triggers,
        [
            always("policy_revision_immutable"),
            always("policy_revision_invalidated_once"),
            always("policy_revision_no_delete"),
            always("policy_revision_no_truncate"),
        ]
    );
    db.drop([pool]).await;
}

/// A disabled grant or binding that a snapshot names cannot be deleted:
/// the snapshot's foreign key refuses the delete (`23503`), whole, and the
/// registry maps it to `Invariant` `ForeignKey` with that key's name. A
/// human access policy is never deleted anyway (its own `0014` guard).
/// The unreferenced ones still delete.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_or_binding_a_snapshot_names_is_disable_only() {
    let (db, pool) = setup().await;
    run(&pool, &snapshot(&human(&[]))).await;
    refused(
        &pool,
        "DELETE FROM service_grant_binding WHERE grant_id = 'grt_off'; \
         DELETE FROM service_grant_resource_server WHERE grant_id = 'grt_off'; \
         DELETE FROM service_grant WHERE id = 'grt_off'",
        "23503",
        "policy_revision_grant_id_fkey",
    )
    .await;
    refused(
        &pool,
        "DELETE FROM principal_binding WHERE id = 'bnd_lone'",
        "23503",
        "policy_revision_selected_binding_id_fkey",
    )
    .await;
    guarded(&pool, "DELETE FROM human_access_policy WHERE id = 'hap_a'").await;

    // The registry's deletes: the grant's with its list rows, in one
    // statement, refused whole.
    let result = registry::test_support::delete_service_grant(&pool, "ten_a", "grt_off", 1).await;
    assert!(
        is_foreign_key(&result, "policy_revision_grant_id_fkey"),
        "{result:?}"
    );
    let result =
        registry::test_support::delete_principal_binding(&pool, "ten_a", "bnd_lone", 1).await;
    assert!(
        is_foreign_key(&result, "policy_revision_selected_binding_id_fkey"),
        "{result:?}"
    );
    let kept: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM service_grant WHERE id = 'grt_off'), \
         (SELECT count(*) FROM service_grant_binding WHERE grant_id = 'grt_off'), \
         (SELECT count(*) FROM service_grant_resource_server WHERE grant_id = 'grt_off'), \
         (SELECT count(*) FROM principal_binding WHERE id = 'bnd_lone')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, (1, 1, 1, 1));

    // Its status still moves, and the unreferenced ones still delete.
    run(
        &pool,
        "UPDATE principal_binding SET status = 'enabled', revision = revision + 1 \
         WHERE id = 'bnd_lone'; \
         UPDATE principal_binding SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'bnd_lone'",
    )
    .await;
    registry::test_support::delete_service_grant(&pool, "ten_a", "grt_free", 1)
        .await
        .unwrap();
    registry::test_support::delete_principal_binding(&pool, "ten_a", "bnd_free", 1)
        .await
        .unwrap();
    db.drop([pool]).await;
}

/// The runtime role of `docs/proposals/runtime-role-split.md` (section 4)
/// reads and inserts snapshots and does nothing else to them.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_selects_and_inserts_snapshots_only() {
    let (mut db, pool) = setup().await;
    let runtime = db.runtime_pool().await;
    run(&runtime, &snapshot(&[])).await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM policy_revision")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert_eq!(count, 2);
    for sql in [
        "UPDATE policy_revision SET invalidated_at = statement_timestamp() WHERE id = 'pr_x'",
        "UPDATE policy_revision SET effective_scopes = effective_scopes",
        "DELETE FROM policy_revision WHERE id = 'pr_x'",
        "TRUNCATE policy_revision",
    ] {
        assert_eq!(refusal(&runtime, sql).await.0, "42501", "{sql}");
    }
    // A referenced grant's delete fails on the foreign key, not a privilege:
    // the check runs as the table's owner. The deletes hold the tenant's
    // authority key, as `0021` asks of the runtime role.
    refused(
        &runtime,
        "SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a')); \
         DELETE FROM service_grant_binding WHERE grant_id = 'grt_off'; \
         DELETE FROM service_grant_resource_server WHERE grant_id = 'grt_off'; \
         DELETE FROM service_grant WHERE id = 'grt_off'",
        "23503",
        "policy_revision_grant_id_fkey",
    )
    .await;
    db.drop([pool, runtime]).await;
}
