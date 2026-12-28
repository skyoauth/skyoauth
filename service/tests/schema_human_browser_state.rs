//! The `0015_human_browser_state` tables against a real PostgreSQL server,
//! in raw SQL: their `CHECK`s and lifetime ceilings, the same-tenant and
//! same-kind foreign keys, the immutability and set-once guards, the touch
//! guard of a session and the delete guards. The repositories are
//! `human_repository.rs`'s.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL`, a URL for a role that may
//! create databases; each test creates and drops its own database. They are
//! `#[ignore]`d, so runs without a database report them as ignored.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use common::TestDb;
use skyoauth_service::persistence::{self, PgPool};
use sqlx::AssertSqlSafe;

/// Two tenants, each with a human principal, an origin and a provider;
/// `ten_a` also has a login state pointing at `hp_a`, an authentication
/// `ha_a`, an app binding (hash `01`) with a transaction (`10`), a native
/// binding (`02`) and a session `ses_a` (`03`), all under key version `k1`.
const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled'), ('ten_b', 'b', 'ns_b', 'enabled');
    INSERT INTO principal VALUES
        ('hum_a', 'ten_a', 'human', 'alice', 'enabled'),
        ('hum_a2', 'ten_a', 'human', 'carol', 'enabled'),
        ('hum_b', 'ten_b', 'human', 'bob', 'enabled');
    INSERT INTO application_origin (id, tenant_id, canonical_origin, security_status, security_reason) VALUES
        ('org_a', 'ten_a', 'https://app.a.example', 'disabled', 'not_enrolled'),
        ('org_b', 'ten_b', 'https://app.b.example', 'disabled', 'not_enrolled');
    INSERT INTO human_provider
        (id, tenant_id, name, issuer, upstream_client_id, client_auth_method, credential_ref,
         metadata, app_callback_config, native_callback_uri, status) VALUES
        ('hp_a', 'ten_a', 'idp', 'https://idp.example', 'up-a', 'client_secret_basic',
         'ns_a/idp', '{}', '{}', '/oauth/callback', 'enabled'),
        ('hp_a2', 'ten_a', 'idp2', 'https://idp2.example', 'up-a2', 'client_secret_basic',
         'ns_a/idp2', '{}', '{}', '/oauth/callback', 'enabled'),
        ('hp_b', 'ten_b', 'idp', 'https://idp.example', 'up-b', 'client_secret_basic',
         'ns_b/idp', '{}', '{}', '/oauth/callback', 'enabled');
    INSERT INTO tenant_login_state (tenant_id, active_provider_id) VALUES ('ten_a', 'hp_a');
    INSERT INTO human_authentication
        (id, tenant_id, principal_id, provider_id, provider_auth_epoch, tenant_auth_generation,
         auth_time, verified_auth_context, expires_at) VALUES
        ('ha_a', 'ten_a', 'hum_a', 'hp_a', 1, 1, '2026-01-01T00:00:00Z', '{}',
         '2026-01-01T01:00:00Z');
    INSERT INTO browser_flow_binding
        (id_hash, hash_key_version, tenant_id, flow_kind, canonical_origin,
         application_origin_id, created_at, expires_at) VALUES
        (decode(repeat('01', 32), 'hex'), 'k1', 'ten_a', 'app', 'https://app.a.example',
         'org_a', '2026-01-01T00:00:00Z', '2026-01-01T00:10:00Z'),
        (decode(repeat('02', 32), 'hex'), 'k1', 'ten_a', 'native', 'https://issuer.example',
         NULL, '2026-01-01T00:00:00Z', '2026-01-01T00:10:00Z');
    INSERT INTO oidc_transaction
        (state_hash, hash_key_version, tenant_id, flow_kind, browser_flow_hash, provider_id,
         provider_auth_epoch, tenant_auth_generation, expected_issuer, expected_callback_uri,
         application_origin_id, nonce_hash, protected_pkce_context, pkce_context_key_ref,
         validated_return_path, native_request_id, created_at, expires_at) VALUES
        (decode(repeat('10', 32), 'hex'), 'k1', 'ten_a', 'app', decode(repeat('01', 32), 'hex'),
         'hp_a', 1, 1, 'https://idp.example', 'https://app.a.example/oauth/callback', 'org_a',
         decode(repeat('11', 32), 'hex'), decode(repeat('07', 48), 'hex'), 'pkce-1', '/home',
         NULL, '2026-01-01T00:00:00Z', '2026-01-01T00:10:00Z');
    INSERT INTO session
        (internal_ref, id_hash, hash_key_version, tenant_id, application_origin_id,
         principal_id, human_authentication_id, provider_id, upstream_sub, upstream_sid,
         created_at, last_seen_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at,
         csrf_verifier) VALUES
        ('ses_a', decode(repeat('03', 32), 'hex'), 'k1', 'ten_a', 'org_a', 'hum_a', 'ha_a',
         'hp_a', 'sub-a', 'sid-a', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 3600,
         '2026-01-01T01:00:00Z', '2026-01-02T00:00:00Z', decode(repeat('09', 32), 'hex'));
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

/// An `INSERT` of a binding of `ten_a` created at 2026-01-01T00:00:00Z: the
/// hash, the key version, the kind, the canonical origin, the origin and
/// the expiry, each as SQL.
fn binding(hash: &str, version: &str, kind: &str, origin: &str, id: &str, expires: &str) -> String {
    format!(
        "INSERT INTO browser_flow_binding (id_hash, hash_key_version, tenant_id, flow_kind, \
         canonical_origin, application_origin_id, created_at, expires_at) VALUES \
         ({hash}, {version}, 'ten_a', {kind}, {origin}, {id}, '2026-01-01T00:00:00Z', {expires})"
    )
}

/// An `INSERT` of an app transaction of `ten_a` on the binding `01` with
/// one column replaced: `column` holds `value` (SQL) instead.
fn transaction(column: &str, value: &str) -> String {
    let mut columns = [
        ("state_hash", bytes("12", 32)),
        ("hash_key_version", "'k1'".into()),
        ("tenant_id", "'ten_a'".into()),
        ("flow_kind", "'app'".into()),
        ("browser_flow_hash", bytes("01", 32)),
        ("provider_id", "'hp_a'".into()),
        ("provider_auth_epoch", "1".into()),
        ("tenant_auth_generation", "1".into()),
        ("expected_issuer", "'https://idp.example'".into()),
        (
            "expected_callback_uri",
            "'https://app.a.example/oauth/callback'".into(),
        ),
        ("application_origin_id", "'org_a'".into()),
        ("nonce_hash", bytes("13", 32)),
        ("protected_pkce_context", bytes("07", 48)),
        ("pkce_context_key_ref", "'pkce-1'".into()),
        ("validated_return_path", "'/home'".into()),
        ("native_request_id", "NULL".into()),
        ("created_at", "'2026-01-01T00:00:00Z'".into()),
        ("expires_at", "'2026-01-01T00:10:00Z'".into()),
    ];
    let slot = columns
        .iter_mut()
        .find(|(name, _)| *name == column)
        .expect(column);
    slot.1 = value.into();
    let names: Vec<&str> = columns.iter().map(|(name, _)| *name).collect();
    let values: Vec<&str> = columns.iter().map(|(_, value)| value.as_str()).collect();
    format!(
        "INSERT INTO oidc_transaction ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    )
}

/// An `INSERT` of a session of `ten_a` through `ha_a` with some columns
/// replaced: each `(column, value)` of `changes` holds `value` (SQL).
fn session(changes: &[(&str, &str)]) -> String {
    let mut columns = [
        ("internal_ref", "'ses_x'".to_owned()),
        ("id_hash", bytes("04", 32)),
        ("hash_key_version", "'k1'".into()),
        ("tenant_id", "'ten_a'".into()),
        ("application_origin_id", "'org_a'".into()),
        ("principal_id", "'hum_a'".into()),
        ("human_authentication_id", "'ha_a'".into()),
        ("provider_id", "'hp_a'".into()),
        ("upstream_sub", "'sub-a'".into()),
        ("upstream_sid", "NULL".into()),
        ("created_at", "'2026-01-01T00:00:00Z'".into()),
        ("last_seen_at", "'2026-01-01T00:00:00Z'".into()),
        ("idle_timeout_seconds", "3600".into()),
        ("idle_expires_at", "'2026-01-01T01:00:00Z'".into()),
        ("absolute_expires_at", "'2026-01-02T00:00:00Z'".into()),
        ("csrf_verifier", bytes("09", 32)),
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
        "INSERT INTO session ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    )
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_is_a_bounded_hash_of_one_kind_and_lifetime() {
    let (db, pool) = setup().await;
    let h = bytes("05", 32);
    let app = ("'app'", "'https://app.a.example'", "'org_a'");
    let ten = "'2026-01-01T00:10:00Z'";
    for (hash, version, constraint) in [
        (
            bytes("05", 31),
            "'k1'",
            "browser_flow_binding_id_hash_octet_length_check",
        ),
        (
            bytes("05", 65),
            "'k1'",
            "browser_flow_binding_id_hash_octet_length_check",
        ),
        (
            h.clone(),
            "''",
            "browser_flow_binding_hash_key_version_check",
        ),
        (
            h.clone(),
            "repeat('k', 256)",
            "browser_flow_binding_hash_key_version_octet_length_check",
        ),
    ] {
        refused(
            &pool,
            &binding(&hash, version, app.0, app.1, app.2, ten),
            "23514",
            constraint,
        )
        .await;
    }
    for (kind, canonical, origin, constraint) in [
        (
            "'web'",
            app.1,
            "NULL",
            "browser_flow_binding_flow_kind_check",
        ),
        (
            "'app'",
            "'http://app.a.example'",
            app.2,
            "browser_flow_binding_canonical_origin_https_check",
        ),
        (
            "'app'",
            app.1,
            "NULL",
            "browser_flow_binding_origin_kind_check",
        ),
        (
            "'native'",
            "'https://issuer.example'",
            "'org_a'",
            "browser_flow_binding_origin_kind_check",
        ),
    ] {
        refused(
            &pool,
            &binding(&h, "'k1'", kind, canonical, origin, ten),
            "23514",
            constraint,
        )
        .await;
    }
    // A lifetime of at most 15 minutes, and positive.
    for expires in [
        "'2026-01-01T00:15:00.000001Z'",
        "'2026-01-01T00:00:00Z'",
        "'2025-12-31T23:59:59Z'",
    ] {
        refused(
            &pool,
            &binding(&h, "'k1'", app.0, app.1, app.2, expires),
            "23514",
            "browser_flow_binding_lifetime_check",
        )
        .await;
    }
    // An origin of another tenant.
    refused(
        &pool,
        &binding(&h, "'k1'", app.0, app.1, "'org_b'", ten),
        "23503",
        "browser_flow_binding_origin_id_fkey",
    )
    .await;
    // One hash per key version: the same bytes under another version are
    // another row.
    refused(
        &pool,
        &binding(&bytes("01", 32), "'k1'", app.0, app.1, app.2, ten),
        "23505",
        "browser_flow_binding_pkey",
    )
    .await;
    run(
        &pool,
        &binding(&bytes("01", 32), "'k2'", app.0, app.1, app.2, ten),
    )
    .await;
    run(
        &pool,
        &binding(&h, "'k1'", app.0, app.1, app.2, "'2026-01-01T00:15:00Z'"),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_transaction_belongs_to_a_binding_of_its_tenant_and_kind() {
    let (db, pool) = setup().await;
    // The native binding, a binding under another key version, a provider
    // and an origin of another tenant.
    for (column, value, constraint) in [
        (
            "browser_flow_hash",
            bytes("02", 32),
            "oidc_transaction_browser_flow_fkey",
        ),
        (
            "browser_flow_hash",
            bytes("05", 32),
            "oidc_transaction_browser_flow_fkey",
        ),
        (
            "hash_key_version",
            "'k2'".into(),
            "oidc_transaction_browser_flow_fkey",
        ),
        (
            "provider_id",
            "'hp_b'".into(),
            "oidc_transaction_provider_id_fkey",
        ),
        (
            "application_origin_id",
            "'org_b'".into(),
            "oidc_transaction_origin_id_fkey",
        ),
    ] {
        refused(&pool, &transaction(column, &value), "23503", constraint).await;
    }
    for (column, value, constraint) in [
        (
            "state_hash",
            bytes("12", 31),
            "oidc_transaction_state_hash_octet_length_check",
        ),
        (
            "nonce_hash",
            bytes("13", 65),
            "oidc_transaction_nonce_hash_octet_length_check",
        ),
        (
            "provider_auth_epoch",
            "0".into(),
            "oidc_transaction_provider_auth_epoch_check",
        ),
        (
            "tenant_auth_generation",
            "0".into(),
            "oidc_transaction_tenant_auth_generation_check",
        ),
        (
            "expected_issuer",
            "'https://idp.example x'".into(),
            "oidc_transaction_expected_issuer_no_space_check",
        ),
        (
            "expected_callback_uri",
            "''".into(),
            "oidc_transaction_expected_callback_uri_check",
        ),
        (
            "application_origin_id",
            "NULL".into(),
            "oidc_transaction_origin_kind_check",
        ),
        (
            "native_request_id",
            "'nar_1'".into(),
            "oidc_transaction_native_request_kind_check",
        ),
        (
            "protected_pkce_context",
            "''::bytea".into(),
            "oidc_transaction_protected_pkce_context_octet_length_check",
        ),
        (
            "protected_pkce_context",
            bytes("07", 1025),
            "oidc_transaction_protected_pkce_context_octet_length_check",
        ),
        (
            "pkce_context_key_ref",
            "'key ref'".into(),
            "oidc_transaction_pkce_context_key_ref_no_space_check",
        ),
        (
            "validated_return_path",
            "'/home page'".into(),
            "oidc_transaction_validated_return_path_no_space_check",
        ),
        (
            "validated_return_path",
            "''".into(),
            "oidc_transaction_validated_return_path_check",
        ),
        (
            "expires_at",
            "'2026-01-01T00:15:00.000001Z'".into(),
            "oidc_transaction_lifetime_check",
        ),
        (
            "expires_at",
            "'2026-01-01T00:00:00Z'".into(),
            "oidc_transaction_lifetime_check",
        ),
    ] {
        refused(&pool, &transaction(column, &value), "23514", constraint).await;
    }
    refused(
        &pool,
        &transaction("state_hash", &bytes("10", 32)),
        "23505",
        "oidc_transaction_pkey",
    )
    .await;
    // Exactly the 15-minute ceiling is accepted.
    run(&pool, &transaction("expires_at", "'2026-01-01T00:15:00Z'")).await;
    // A native transaction on the native binding. Its request, which `0016`
    // makes a foreign key, is left out: whether one is required is open,
    // and schema_human_native_state.rs inserts one with a request.
    run(
        &pool,
        "INSERT INTO oidc_transaction (state_hash, hash_key_version, tenant_id, flow_kind, \
         browser_flow_hash, provider_id, provider_auth_epoch, tenant_auth_generation, \
         expected_issuer, expected_callback_uri, application_origin_id, nonce_hash, \
         protected_pkce_context, pkce_context_key_ref, native_request_id, created_at, \
         expires_at) VALUES \
         (decode(repeat('14', 32), 'hex'), 'k1', 'ten_a', 'native', \
         decode(repeat('02', 32), 'hex'), 'hp_a', 1, 1, 'https://idp.example', \
         'https://issuer.example/oauth/callback', NULL, decode(repeat('15', 32), 'hex'), \
         decode(repeat('07', 48), 'hex'), 'pkce-1', NULL, '2026-01-01T00:00:00Z', \
         '2026-01-01T00:10:00Z')",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_flow_state_is_fixed_but_for_one_consumption() {
    let (db, pool) = setup().await;
    let flow = format!("id_hash = {}", bytes("01", 32));
    let state = format!("state_hash = {}", bytes("10", 32));
    for set in [
        "id_hash = decode(repeat('06', 32), 'hex')",
        "hash_key_version = 'k2'",
        "tenant_id = 'ten_b'",
        "flow_kind = 'native'",
        "canonical_origin = 'https://other.example'",
        "application_origin_id = NULL",
        "created_at = created_at - interval '1 minute'",
        "expires_at = expires_at + interval '1 minute'",
    ] {
        guarded(
            &pool,
            &format!("UPDATE browser_flow_binding SET {set} WHERE {flow}"),
        )
        .await;
    }
    for set in [
        "state_hash = decode(repeat('06', 32), 'hex')",
        "browser_flow_hash = decode(repeat('02', 32), 'hex')",
        "provider_id = 'hp_a2'",
        "provider_auth_epoch = 2",
        "tenant_auth_generation = 2",
        "expected_issuer = 'https://other.example'",
        "expected_callback_uri = 'https://other.example/cb'",
        "nonce_hash = decode(repeat('06', 32), 'hex')",
        "protected_pkce_context = decode('00', 'hex')",
        "pkce_context_key_ref = 'pkce-2'",
        "validated_return_path = '/other'",
        "native_request_id = 'nar_1'",
        "created_at = created_at - interval '1 minute'",
        "expires_at = expires_at + interval '1 minute'",
    ] {
        guarded(
            &pool,
            &format!("UPDATE oidc_transaction SET {set} WHERE {state}"),
        )
        .await;
    }
    for (table, key) in [
        ("browser_flow_binding", &flow),
        ("oidc_transaction", &state),
    ] {
        run(
            &pool,
            &format!("UPDATE {table} SET consumed_at = '2026-01-01T00:05:00Z' WHERE {key}"),
        )
        .await;
        for set in ["consumed_at = NULL", "consumed_at = '2026-01-01T00:06:00Z'"] {
            guarded(&pool, &format!("UPDATE {table} SET {set} WHERE {key}")).await;
        }
        // Setting it again to the same time changes nothing and is accepted.
        run(
            &pool,
            &format!("UPDATE {table} SET consumed_at = '2026-01-01T00:05:00Z' WHERE {key}"),
        )
        .await;
    }
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_session_is_bounded_and_belongs_to_its_authentication() {
    let (db, pool) = setup().await;
    // The authentication's principal and provider, in its tenant.
    for changes in [
        [("principal_id", "'hum_a2'")],
        [("provider_id", "'hp_a2'")],
        [("human_authentication_id", "'ha_x'")],
    ] {
        refused(
            &pool,
            &session(&changes),
            "23503",
            "session_human_authentication_id_fkey",
        )
        .await;
    }
    refused(
        &pool,
        &session(&[("application_origin_id", "'org_b'")]),
        "23503",
        "session_origin_id_fkey",
    )
    .await;
    let check: [(&[(&str, &str)], &str); 11] = [
        (
            &[("absolute_expires_at", "'2026-01-08T00:00:00.000001Z'")],
            "session_absolute_lifetime_check",
        ),
        (
            &[
                ("absolute_expires_at", "'2026-01-01T00:00:00Z'"),
                ("idle_expires_at", "'2026-01-01T00:00:00Z'"),
            ],
            "session_absolute_lifetime_check",
        ),
        (
            &[
                ("last_seen_at", "'2025-12-31T23:59:59Z'"),
                ("idle_expires_at", "'2026-01-01T00:59:59Z'"),
            ],
            "session_last_seen_check",
        ),
        (
            &[("idle_expires_at", "'2026-01-01T01:00:00.000001Z'")],
            "session_idle_deadline_check",
        ),
        (
            &[
                ("absolute_expires_at", "'2026-01-01T00:30:00Z'"),
                ("idle_expires_at", "'2026-01-01T00:30:00.000001Z'"),
            ],
            "session_idle_deadline_check",
        ),
        (
            &[
                ("idle_timeout_seconds", "0"),
                ("idle_expires_at", "'2026-01-01T00:00:00Z'"),
            ],
            "session_idle_timeout_seconds_check",
        ),
        (
            &[
                ("idle_timeout_seconds", "86401"),
                ("idle_expires_at", "'2026-01-01T00:00:00Z'"),
            ],
            "session_idle_timeout_seconds_check",
        ),
        (
            &[("csrf_verifier", "decode(repeat('09', 31), 'hex')")],
            "session_csrf_verifier_octet_length_check",
        ),
        (
            &[("id_hash", "decode(repeat('04', 65), 'hex')")],
            "session_id_hash_octet_length_check",
        ),
        (&[("upstream_sub", "''")], "session_upstream_sub_check"),
        (&[("upstream_sid", "''")], "session_upstream_sid_check"),
    ];
    for (changes, constraint) in check {
        refused(&pool, &session(changes), "23514", constraint).await;
    }
    refused(
        &pool,
        &session(&[("id_hash", "decode(repeat('03', 32), 'hex')")]),
        "23505",
        "session_id_hash_key",
    )
    .await;
    refused(
        &pool,
        &session(&[("internal_ref", "'ses_a'")]),
        "23505",
        "session_pkey",
    )
    .await;
    // At the 7-day ceiling, with the idle deadline earlier.
    run(
        &pool,
        &session(&[("absolute_expires_at", "'2026-01-08T00:00:00Z'")]),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_session_is_fixed_but_for_its_touch_and_one_revocation() {
    let (db, pool) = setup().await;
    for set in [
        "internal_ref = 'ses_z'",
        "id_hash = decode(repeat('06', 32), 'hex')",
        "hash_key_version = 'k2'",
        "tenant_id = 'ten_b'",
        "application_origin_id = 'org_b'",
        "principal_id = 'hum_a2'",
        "human_authentication_id = 'ha_x'",
        "provider_id = 'hp_a2'",
        "upstream_sub = 'sub-z'",
        "upstream_sid = NULL",
        "created_at = created_at - interval '1 minute'",
        "idle_timeout_seconds = 60",
        "absolute_expires_at = absolute_expires_at + interval '1 minute'",
        "csrf_verifier = decode(repeat('06', 32), 'hex')",
    ] {
        guarded(
            &pool,
            &format!("UPDATE session SET {set} WHERE internal_ref = 'ses_a'"),
        )
        .await;
    }
    run(
        &pool,
        "UPDATE session SET revoked_at = '2026-01-01T00:30:00Z' WHERE internal_ref = 'ses_a'",
    )
    .await;
    for set in ["revoked_at = NULL", "revoked_at = '2026-01-01T00:40:00Z'"] {
        guarded(
            &pool,
            &format!("UPDATE session SET {set} WHERE internal_ref = 'ses_a'"),
        )
        .await;
    }
    run(
        &pool,
        "UPDATE session SET revoked_at = '2026-01-01T00:30:00Z' WHERE internal_ref = 'ses_a'",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_live_session_is_touched_and_never_past_its_deadlines() {
    let (db, pool) = setup().await;
    // A live session (`live`), one past its idle deadline (`idle`), one past
    // its absolute deadline (`old`) and a revoked one (`gone`), by the
    // database's clock.
    let insert = |internal_ref: &str, hash: &str, offset: &str, revoked: &str| {
        format!(
            "INSERT INTO session (internal_ref, id_hash, hash_key_version, tenant_id, \
             application_origin_id, principal_id, human_authentication_id, provider_id, \
             upstream_sub, created_at, last_seen_at, idle_timeout_seconds, idle_expires_at, \
             absolute_expires_at, revoked_at, csrf_verifier) VALUES ('{internal_ref}', \
             decode(repeat('{hash}', 32), 'hex'), 'k1', 'ten_a', 'org_a', 'hum_a', 'ha_a', \
             'hp_a', 'sub-a', now() - interval '{offset}', now() - interval '{offset}', 3600, \
             least(now() - interval '{offset}' + interval '1 hour', \
             now() - interval '{offset}' + interval '1 day'), \
             now() - interval '{offset}' + interval '1 day', {revoked}, \
             decode(repeat('09', 32), 'hex'))"
        )
    };
    run(&pool, &insert("live", "21", "10 minutes", "NULL")).await;
    run(&pool, &insert("idle", "22", "2 hours", "NULL")).await;
    run(&pool, &insert("gone", "24", "10 minutes", "now()")).await;
    run(
        &pool,
        "INSERT INTO session (internal_ref, id_hash, hash_key_version, tenant_id, \
         application_origin_id, principal_id, human_authentication_id, provider_id, \
         upstream_sub, created_at, last_seen_at, idle_timeout_seconds, idle_expires_at, \
         absolute_expires_at, csrf_verifier) VALUES ('old', decode(repeat('23', 32), 'hex'), \
         'k1', 'ten_a', 'org_a', 'hum_a', 'ha_a', 'hp_a', 'sub-a', now() - interval '2 days', \
         now() - interval '1 day 10 minutes', 86400, now() - interval '1 day', \
         now() - interval '1 day', decode(repeat('09', 32), 'hex'))",
    )
    .await;

    let touch = "SET last_seen_at = statement_timestamp(), \
                 idle_expires_at = least(statement_timestamp() + interval '1 hour', \
                 absolute_expires_at)";
    for internal_ref in ["idle", "old", "gone"] {
        guarded(
            &pool,
            &format!("UPDATE session {touch} WHERE internal_ref = '{internal_ref}'"),
        )
        .await;
        // Not even the idle deadline alone, or a shorter one.
        guarded(
            &pool,
            &format!(
                "UPDATE session SET idle_expires_at = idle_expires_at - interval '1 second' \
                 WHERE internal_ref = '{internal_ref}'"
            ),
        )
        .await;
    }
    // A revocation of an expired session is still accepted.
    run(
        &pool,
        "UPDATE session SET revoked_at = statement_timestamp() WHERE internal_ref = 'old'",
    )
    .await;

    // The live one: last_seen_at moves forward to at most now, and the
    // idle deadline at most the timeout after it.
    for set in [
        "last_seen_at = last_seen_at - interval '1 second'",
        "last_seen_at = statement_timestamp() + interval '1 second', \
         idle_expires_at = least(statement_timestamp() + interval '1 hour', absolute_expires_at)",
    ] {
        guarded(
            &pool,
            &format!("UPDATE session SET {set} WHERE internal_ref = 'live'"),
        )
        .await;
    }
    refused(
        &pool,
        "UPDATE session SET last_seen_at = statement_timestamp(), \
         idle_expires_at = statement_timestamp() + interval '1 hour 1 second' \
         WHERE internal_ref = 'live'",
        "23514",
        "session_idle_deadline_check",
    )
    .await;
    run(
        &pool,
        &format!("UPDATE session {touch} WHERE internal_ref = 'live'"),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_browser_state_is_dated_in_the_future() {
    let (db, pool) = setup().await;
    let soon = "now() + interval '1 minute'";
    let later = "now() + interval '2 minutes'";
    guarded(
        &pool,
        &format!(
            "INSERT INTO browser_flow_binding (id_hash, hash_key_version, tenant_id, flow_kind, \
             canonical_origin, application_origin_id, created_at, expires_at) VALUES \
             (decode(repeat('05', 32), 'hex'), 'k1', 'ten_a', 'app', 'https://app.a.example', \
             'org_a', {soon}, {later})"
        ),
    )
    .await;
    guarded(&pool, &transaction("created_at", soon)).await;
    guarded(&pool, &session(&[("created_at", soon)])).await;
    guarded(&pool, &session(&[("last_seen_at", soon)])).await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_browser_state_is_ever_deleted() {
    let (db, pool) = setup().await;
    for table in ["browser_flow_binding", "oidc_transaction", "session"] {
        guarded(&pool, &format!("DELETE FROM {table}")).await;
    }
    // A table no foreign key references reaches its TRUNCATE guard;
    // PostgreSQL refuses to truncate `browser_flow_binding`, which
    // `oidc_transaction` references, before any trigger.
    for table in ["oidc_transaction", "session"] {
        guarded(&pool, &format!("TRUNCATE {table}")).await;
    }
    db.drop([pool]).await;
}
