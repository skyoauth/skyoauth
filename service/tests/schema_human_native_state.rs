//! The `0016_human_native_state` tables against a real PostgreSQL server,
//! in raw SQL: their `CHECK`s and lifetime ceilings, the same-tenant
//! foreign keys (and the native request of an OIDC transaction), the
//! assignment guard, the immutability and set-once guards, the request's
//! status moves, the family's rotation and narrowing rules, the credential's
//! retry receipt, the future-row guards and the delete guards. The
//! repositories are `human_repository.rs`'s.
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

/// Two tenants with a human principal, a client, a provider, a client
/// policy for `rs_1` and an authentication each; `ten_a` also has a second
/// human `hum_a2` with its authentication `ha_a2`, an authentication
/// `ha_p2` of `hum_a` with the inactive provider `hp_a2`, a client `cli_a2`
/// with no policy, a disabled assignment of `rs_2`, a login state pointing
/// at `hp_a`, an app binding (hash `01`) and native bindings (`02` to `05`,
/// `07` and `08`), the pending request `nar_a` on `02`, the authenticated
/// requests `nar_b` on `03` and `nar_c` on `08`, both through `ha_a`, and the
/// refresh families `fam_a` (`ha_a`) and `fam_b` (`ha_a2`) with their first
/// credentials `crt_a1` (hash `31`) and `crt_b1` (`33`), all under key
/// version `k1`. `ten_b` has a native binding `06`.
const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled'), ('ten_b', 'b', 'ns_b', 'enabled');
    INSERT INTO principal VALUES
        ('hum_a', 'ten_a', 'human', 'alice', 'enabled'),
        ('hum_a2', 'ten_a', 'human', 'carol', 'enabled'),
        ('hum_b', 'ten_b', 'human', 'bob', 'enabled');
    INSERT INTO resource_server VALUES
        ('rs_1', 'api-1', 'API 1', '["wif"]', '["read"]', '[]', 'enabled'),
        ('rs_2', 'api-2', 'API 2', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO audience_tenant_assignment VALUES
        ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read"]', '[]', 'enabled'),
        ('ata_2', 'rs_2', 'ten_a', '["wif"]', '["read"]', '[]', 'disabled'),
        ('ata_3', 'rs_1', 'ten_b', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO application_origin (id, tenant_id, canonical_origin, security_status, security_reason) VALUES
        ('org_a', 'ten_a', 'https://app.a.example', 'disabled', 'not_enrolled');
    INSERT INTO oauth_client
        (id, tenant_id, client_id, name, display_name, redirect_rules, allowed_scopes, status) VALUES
        ('cli_a', 'ten_a', 'c-a', 'cli', 'CLI A', '[]', '["read"]', 'enabled'),
        ('cli_a2', 'ten_a', 'c-a2', 'cli2', 'CLI A2', '[]', '["read"]', 'enabled'),
        ('cli_b', 'ten_b', 'c-b', 'cli', 'CLI B', '[]', '["read"]', 'enabled');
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
    INSERT INTO human_access_policy (id, tenant_id, resource_server_id, oauth_client_id,
        allowed_scopes, max_ttl, required_authentication, status) VALUES
        ('hap_a', 'ten_a', 'rs_1', 'cli_a', '["read"]', 60, '{}', 'enabled'),
        ('hap_b', 'ten_b', 'rs_1', 'cli_b', '["read"]', 60, '{}', 'enabled');
    INSERT INTO human_authentication
        (id, tenant_id, principal_id, provider_id, provider_auth_epoch, tenant_auth_generation,
         auth_time, verified_auth_context, expires_at) VALUES
        ('ha_a', 'ten_a', 'hum_a', 'hp_a', 1, 1, now() - interval '1 minute', '{}',
         now() + interval '1 hour'),
        ('ha_a2', 'ten_a', 'hum_a2', 'hp_a', 1, 1, now() - interval '1 minute', '{}',
         now() + interval '1 hour'),
        ('ha_p2', 'ten_a', 'hum_a', 'hp_a2', 1, 1, now() - interval '1 minute', '{}',
         now() + interval '1 hour'),
        ('ha_b', 'ten_b', 'hum_b', 'hp_b', 1, 1, now() - interval '1 minute', '{}',
         now() + interval '1 hour');
    INSERT INTO browser_flow_binding
        (id_hash, hash_key_version, tenant_id, flow_kind, canonical_origin,
         application_origin_id, created_at, expires_at)
    SELECT decode(repeat(hash, 32), 'hex'), 'k1', tenant, kind, origin, origin_id,
           now() - interval '1 minute', now() + interval '10 minutes'
    FROM (VALUES
        ('01', 'ten_a', 'app', 'https://app.a.example', 'org_a'),
        ('02', 'ten_a', 'native', 'https://issuer.example', NULL),
        ('03', 'ten_a', 'native', 'https://issuer.example', NULL),
        ('04', 'ten_a', 'native', 'https://issuer.example', NULL),
        ('05', 'ten_a', 'native', 'https://issuer.example', NULL),
        ('06', 'ten_b', 'native', 'https://issuer.example', NULL),
        ('07', 'ten_a', 'native', 'https://issuer.example', NULL),
        ('08', 'ten_a', 'native', 'https://issuer.example', NULL))
        AS bindings (hash, tenant, kind, origin, origin_id);
    INSERT INTO oauth_authorization_request
        (id, id_hash, hash_key_version, tenant_id, oauth_client_id, browser_flow_hash,
         principal_id, human_authentication_id, provider_id, provider_auth_epoch,
         tenant_auth_generation, redirect_uri, pkce_challenge, pkce_method, resource_server_id,
         scopes, protected_client_state, client_state_key_ref, request_digest, csrf_verifier,
         confirmation_status, created_at, expires_at)
    SELECT id, decode(repeat(handle, 32), 'hex'), 'k1', 'ten_a', 'cli_a',
           decode(repeat(flow, 32), 'hex'), principal, authentication, 'hp_a', 1, 1,
           'http://127.0.0.1:8123/callback', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
           'S256', 'rs_1', '["read"]', decode(repeat('07', 24), 'hex'), 'state-1',
           decode(repeat('08', 32), 'hex'), decode(repeat('09', 32), 'hex'), status,
           now() - interval '1 minute', now() + interval '9 minutes'
    FROM (VALUES
        ('nar_a', '11', '02', NULL, NULL, 'pending'),
        ('nar_b', '12', '03', 'hum_a', 'ha_a', 'authenticated'),
        ('nar_c', '13', '08', 'hum_a', 'ha_a', 'authenticated'))
        AS requests (id, handle, flow, principal, authentication, status);
    INSERT INTO cli_refresh_family
        (id, tenant_id, oauth_client_id, principal_id, human_authentication_id,
         resource_server_id, approved_scopes, created_at, absolute_expires_at,
         idle_timeout_seconds, idle_expires_at) VALUES
        ('fam_a', 'ten_a', 'cli_a', 'hum_a', 'ha_a', 'rs_1', '["read", "write"]',
         now() - interval '1 minute', now() + interval '12 hours', 3600,
         now() + interval '59 minutes'),
        ('fam_b', 'ten_a', 'cli_a', 'hum_a2', 'ha_a2', 'rs_1', '["read", "write"]',
         now() - interval '1 minute', now() + interval '12 hours', 3600,
         now() + interval '59 minutes');
    INSERT INTO cli_refresh_credential
        (id, token_hash, hash_key_version, tenant_id, family_id, generation, scopes,
         issued_at, expires_at) VALUES
        ('crt_a1', decode(repeat('31', 32), 'hex'), 'k1', 'ten_a', 'fam_a', 1, '["read"]',
         now() - interval '1 minute', now() + interval '59 minutes'),
        ('crt_b1', decode(repeat('33', 32), 'hex'), 'k1', 'ten_a', 'fam_b', 1, '["read"]',
         now() - interval '1 minute', now() + interval '59 minutes');
"#;

/// The S256 challenge of RFC 7636's example, as SQL.
const CHALLENGE: &str = "'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'";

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

/// Approves and consumes the authenticated request `id`, as a code of it
/// needs.
async fn approve(pool: &PgPool, id: &str) {
    run(
        pool,
        &format!(
            "UPDATE oauth_authorization_request SET confirmation_status = 'approved', \
             approved_at = now(), consumed_at = now() WHERE id = '{id}'"
        ),
    )
    .await;
}

/// An `INSERT` into `table` of `columns` with some replaced: each `(column,
/// value)` of `changes` holds `value` (SQL) instead.
fn insert(table: &str, mut columns: Vec<(&str, String)>, changes: &[(&str, &str)]) -> String {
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
        "INSERT INTO {table} ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    )
}

/// A pending request `nar_x` of `ten_a` on the native binding `04`, its
/// handle hashed to `21`, with some columns replaced.
fn request(changes: &[(&str, &str)]) -> String {
    let columns = vec![
        ("id", "'nar_x'".to_owned()),
        ("id_hash", bytes("21", 32)),
        ("hash_key_version", "'k1'".into()),
        ("tenant_id", "'ten_a'".into()),
        ("flow_kind", "'native'".into()),
        ("oauth_client_id", "'cli_a'".into()),
        ("browser_flow_hash", bytes("04", 32)),
        ("principal_id", "NULL".into()),
        ("human_authentication_id", "NULL".into()),
        ("provider_id", "'hp_a'".into()),
        ("provider_auth_epoch", "1".into()),
        ("tenant_auth_generation", "1".into()),
        ("redirect_uri", "'http://127.0.0.1:8123/callback'".into()),
        ("pkce_challenge", CHALLENGE.into()),
        ("pkce_method", "'S256'".into()),
        ("resource_server_id", "'rs_1'".into()),
        ("scopes", "'[\"read\"]'".into()),
        ("protected_client_state", bytes("07", 24)),
        ("client_state_key_ref", "'state-1'".into()),
        ("request_digest", bytes("08", 32)),
        ("csrf_verifier", bytes("09", 32)),
        ("confirmation_status", "'pending'".into()),
        ("created_at", "now() - interval '1 minute'".into()),
        ("approved_at", "NULL".into()),
        ("expires_at", "now() + interval '9 minutes'".into()),
        ("consumed_at", "NULL".into()),
    ];
    insert("oauth_authorization_request", columns, changes)
}

/// A code of `nar_b` through `ha_a`, hashed to `41`, issued now and
/// expiring in a minute, with some columns replaced.
fn code(changes: &[(&str, &str)]) -> String {
    let columns = vec![
        ("code_hash", bytes("41", 32)),
        ("hash_key_version", "'k1'".to_owned()),
        ("tenant_id", "'ten_a'".into()),
        ("request_id", "'nar_b'".into()),
        ("oauth_client_id", "'cli_a'".into()),
        ("principal_id", "'hum_a'".into()),
        ("human_authentication_id", "'ha_a'".into()),
        ("redirect_uri", "'http://127.0.0.1:8123/callback'".into()),
        ("pkce_challenge", CHALLENGE.into()),
        ("pkce_method", "'S256'".into()),
        ("resource_server_id", "'rs_1'".into()),
        ("scopes", "'[\"read\"]'".into()),
        ("human_access_policy_id", "'hap_a'".into()),
        ("human_access_policy_revision", "1".into()),
        ("issued_at", "now()".into()),
        ("expires_at", "now() + interval '1 minute'".into()),
        ("consumed_at", "NULL".into()),
    ];
    insert("oauth_authorization_code", columns, changes)
}

/// A family `fam_x` of `cli_a` and `rs_1` through `ha_p2`, created a minute
/// ago, idle for an hour within twelve, with some columns replaced.
fn family(changes: &[(&str, &str)]) -> String {
    let columns = vec![
        ("id", "'fam_x'".to_owned()),
        ("tenant_id", "'ten_a'".into()),
        ("oauth_client_id", "'cli_a'".into()),
        ("principal_id", "'hum_a'".into()),
        ("human_authentication_id", "'ha_p2'".into()),
        ("resource_server_id", "'rs_1'".into()),
        ("approved_scopes", "'[\"read\"]'".into()),
        ("created_at", "now() - interval '1 minute'".into()),
        ("absolute_expires_at", "now() + interval '12 hours'".into()),
        ("idle_timeout_seconds", "3600".into()),
        ("idle_expires_at", "now() + interval '59 minutes'".into()),
        ("current_generation", "1".into()),
        ("revoked_at", "NULL".into()),
    ];
    insert("cli_refresh_family", columns, changes)
}

/// The successor `crt_x` of `crt_a1` at generation 2, hashed to `32`,
/// issued now and expiring in an hour, unconsumed, with some columns
/// replaced.
fn credential(changes: &[(&str, &str)]) -> String {
    let columns = vec![
        ("id", "'crt_x'".to_owned()),
        ("token_hash", bytes("32", 32)),
        ("hash_key_version", "'k1'".into()),
        ("tenant_id", "'ten_a'".into()),
        ("family_id", "'fam_a'".into()),
        ("generation", "2".into()),
        ("parent_id", "'crt_a1'".into()),
        ("scopes", "'[\"read\"]'".into()),
        ("issued_at", "now()".into()),
        ("expires_at", "now() + interval '1 hour'".into()),
        ("consumed_at", "NULL".into()),
        ("retry_request_id_hash", "NULL".into()),
        ("retry_payload_hash", "NULL".into()),
        ("retry_until", "NULL".into()),
        ("retry_successor_generation", "NULL".into()),
        ("retry_policy_revision", "NULL".into()),
        ("encrypted_retry_response", "NULL".into()),
        ("retry_encryption_key_ref", "NULL".into()),
    ];
    insert("cli_refresh_credential", columns, changes)
}

/// A whole retry receipt for a credential of generation 1 consumed now.
const RECEIPT: [(&str, &str); 6] = [
    ("consumed_at", "now()"),
    ("retry_request_id_hash", "decode(repeat('51', 32), 'hex')"),
    ("retry_payload_hash", "decode(repeat('52', 32), 'hex')"),
    ("retry_until", "now() + interval '30 seconds'"),
    ("retry_successor_generation", "2"),
    ("retry_policy_revision", "1"),
];

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_request_is_one_loopback_s256_request_of_its_tenant() {
    let (db, pool) = setup().await;
    let long_uri = format!(
        "'http://127.0.0.1:8123/{}'",
        "a".repeat(2048 - "http://127.0.0.1:8123/".len() + 1)
    );
    let short_hash = bytes("21", 31);
    let empty = "''::bytea".to_owned();
    let long_state = bytes("07", 1025);
    let short_digest = bytes("08", 31);
    let short_verifier = bytes("09", 31);
    let human = [
        ("principal_id", "'hum_a'"),
        ("human_authentication_id", "'ha_a'"),
    ];
    let checks: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (vec![("id", "''")], "oauth_authorization_request_id_check"),
        (
            vec![("id_hash", &short_hash)],
            "oauth_authorization_request_id_hash_octet_length_check",
        ),
        (
            vec![("hash_key_version", "''")],
            "oauth_authorization_request_hash_key_version_check",
        ),
        (
            vec![("flow_kind", "'app'")],
            "oauth_authorization_request_flow_kind_check",
        ),
        (
            vec![("browser_flow_hash", &short_hash)],
            "oauth_authorization_request_flow_hash_octet_length_check",
        ),
        (
            vec![("provider_auth_epoch", "0")],
            "oauth_authorization_request_provider_auth_epoch_check",
        ),
        (
            vec![("tenant_auth_generation", "0")],
            "oauth_authorization_request_tenant_auth_generation_check",
        ),
        (
            vec![("redirect_uri", "''")],
            "oauth_authorization_request_redirect_uri_check",
        ),
        (
            vec![("redirect_uri", "'http://localhost:8123/callback'")],
            "oauth_authorization_request_redirect_uri_loopback_check",
        ),
        (
            vec![("redirect_uri", "'https://127.0.0.1:8123/callback'")],
            "oauth_authorization_request_redirect_uri_loopback_check",
        ),
        (
            vec![("redirect_uri", "'http://127.0.0.1/callback'")],
            "oauth_authorization_request_redirect_uri_loopback_check",
        ),
        (
            vec![("redirect_uri", "'http://127.0.0.1:8123/call back'")],
            "oauth_authorization_request_redirect_uri_no_space_check",
        ),
        (
            vec![("redirect_uri", &long_uri)],
            "oauth_authorization_request_redirect_uri_octet_length_check",
        ),
        (
            vec![(
                "pkce_challenge",
                "'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c'",
            )],
            "oauth_authorization_request_pkce_challenge_check",
        ),
        (
            vec![(
                "pkce_challenge",
                "'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c='",
            )],
            "oauth_authorization_request_pkce_challenge_check",
        ),
        (
            vec![("pkce_method", "'plain'")],
            "oauth_authorization_request_pkce_method_check",
        ),
        (
            vec![("protected_client_state", &empty)],
            "oauth_authorization_request_client_state_octet_length_check",
        ),
        (
            vec![("protected_client_state", &long_state)],
            "oauth_authorization_request_client_state_octet_length_check",
        ),
        (
            vec![("client_state_key_ref", "''")],
            "oauth_authorization_request_client_state_key_ref_check",
        ),
        (
            vec![("client_state_key_ref", "'state 1'")],
            "oauth_authorization_request_state_key_ref_no_space_check",
        ),
        (
            vec![("request_digest", &short_digest)],
            "oauth_authorization_request_request_digest_octet_length_check",
        ),
        (
            vec![("csrf_verifier", &short_verifier)],
            "oauth_authorization_request_csrf_verifier_octet_length_check",
        ),
        (
            vec![("confirmation_status", "'done'")],
            "oauth_authorization_request_confirmation_status_check",
        ),
        // The human comes with its authentication, and each status with
        // what it records.
        (
            vec![("principal_id", "'hum_a'")],
            "oauth_authorization_request_principal_check",
        ),
        (
            vec![("confirmation_status", "'authenticated'")],
            "oauth_authorization_request_status_check",
        ),
        (
            vec![human[0], human[1]],
            "oauth_authorization_request_status_check",
        ),
        (
            vec![
                human[0],
                human[1],
                ("confirmation_status", "'approved'"),
                ("approved_at", "now()"),
            ],
            "oauth_authorization_request_status_check",
        ),
        (
            vec![("confirmation_status", "'denied'")],
            "oauth_authorization_request_status_check",
        ),
        (
            vec![
                ("confirmation_status", "'denied'"),
                ("approved_at", "now()"),
                ("consumed_at", "now()"),
            ],
            "oauth_authorization_request_status_check",
        ),
        (
            vec![
                human[0],
                human[1],
                ("confirmation_status", "'approved'"),
                ("approved_at", "now() - interval '2 minutes'"),
                ("consumed_at", "now()"),
            ],
            "oauth_authorization_request_approval_check",
        ),
        (
            vec![
                human[0],
                human[1],
                ("confirmation_status", "'approved'"),
                ("approved_at", "now() + interval '9 minutes'"),
                ("consumed_at", "now()"),
            ],
            "oauth_authorization_request_approval_check",
        ),
        (
            vec![(
                "expires_at",
                "now() - interval '1 minute' + interval '15 minutes 1 microsecond'",
            )],
            "oauth_authorization_request_lifetime_check",
        ),
        (
            vec![("expires_at", "now() - interval '1 minute'")],
            "oauth_authorization_request_lifetime_check",
        ),
        // An audience whose assignment is disabled.
        (
            vec![("resource_server_id", "'rs_2'")],
            "oauth_authorization_request_assignment_active",
        ),
    ];
    for (changes, constraint) in &checks {
        refused(&pool, &request(changes), "23514", constraint).await;
    }

    // The same-tenant references: a client, binding, provider or
    // authentication of another tenant, an app binding, a binding under
    // another key version, an unassigned audience, and an authentication
    // of another principal or provider.
    let app_binding = bytes("01", 32);
    let other_tenant_binding = bytes("06", 32);
    let foreign: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (
            vec![("oauth_client_id", "'cli_b'")],
            "oauth_authorization_request_client_id_fkey",
        ),
        (
            vec![("resource_server_id", "'rs_x'")],
            "oauth_authorization_request_assignment_fkey",
        ),
        (
            vec![("browser_flow_hash", &app_binding)],
            "oauth_authorization_request_browser_flow_fkey",
        ),
        (
            vec![("browser_flow_hash", &other_tenant_binding)],
            "oauth_authorization_request_browser_flow_fkey",
        ),
        (
            vec![("hash_key_version", "'k2'")],
            "oauth_authorization_request_browser_flow_fkey",
        ),
        (
            vec![("provider_id", "'hp_b'")],
            "oauth_authorization_request_provider_id_fkey",
        ),
        (
            vec![
                ("principal_id", "'hum_a'"),
                ("human_authentication_id", "'ha_a2'"),
                ("confirmation_status", "'authenticated'"),
            ],
            "oauth_authorization_request_authentication_fkey",
        ),
        (
            vec![
                ("principal_id", "'hum_a'"),
                ("human_authentication_id", "'ha_p2'"),
                ("confirmation_status", "'authenticated'"),
            ],
            "oauth_authorization_request_authentication_fkey",
        ),
        (
            vec![
                ("principal_id", "'hum_b'"),
                ("human_authentication_id", "'ha_b'"),
                ("confirmation_status", "'authenticated'"),
            ],
            "oauth_authorization_request_authentication_fkey",
        ),
    ];
    for (changes, constraint) in &foreign {
        refused(&pool, &request(changes), "23503", constraint).await;
    }

    // One request per ID, handle hash and binding.
    let nar_a_handle = bytes("11", 32);
    let nar_a_binding = bytes("02", 32);
    for (changes, constraint) in [
        (vec![("id", "'nar_a'")], "oauth_authorization_request_pkey"),
        (
            vec![("id_hash", nar_a_handle.as_str())],
            "oauth_authorization_request_id_hash_key",
        ),
        (
            vec![("browser_flow_hash", nar_a_binding.as_str())],
            "oauth_authorization_request_browser_flow_key",
        ),
    ] {
        refused(&pool, &request(&changes), "23505", constraint).await;
    }

    // Created in the future.
    guarded(
        &pool,
        &request(&[
            ("created_at", "now() + interval '1 minute'"),
            ("expires_at", "now() + interval '5 minutes'"),
        ]),
    )
    .await;
    // Exactly the 15-minute ceiling is accepted.
    run(
        &pool,
        &request(&[(
            "expires_at",
            "now() - interval '1 minute' + interval '15 minutes'",
        )]),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_request_moves_once_from_pending_to_approved_or_denied() {
    let (db, pool) = setup().await;
    let update = |id: &str, set: &str| {
        format!("UPDATE oauth_authorization_request SET {set} WHERE id = '{id}'")
    };
    let binding_04 = bytes("04", 32);
    let binding_05 = bytes("05", 32);
    let human = "principal_id = 'hum_a', human_authentication_id = 'ha_a'";

    // Pending: no rotation without the authentication, no approval.
    guarded(
        &pool,
        &update("nar_a", &format!("browser_flow_hash = {binding_04}")),
    )
    .await;
    guarded(
        &pool,
        &update(
            "nar_a",
            &format!(
                "{human}, browser_flow_hash = {binding_04}, confirmation_status = 'approved', \
                 approved_at = now(), consumed_at = now()"
            ),
        ),
    )
    .await;
    // No authentication without the rotation.
    guarded(
        &pool,
        &update(
            "nar_a",
            &format!("{human}, confirmation_status = 'authenticated'"),
        ),
    )
    .await;
    // The callback: the human, the rotation and the status together.
    run(
        &pool,
        &update(
            "nar_a",
            &format!(
                "{human}, browser_flow_hash = {binding_04}, \
                 confirmation_status = 'authenticated'"
            ),
        ),
    )
    .await;
    // Authenticated: no second rotation, no other human, no way back.
    for set in [
        format!("browser_flow_hash = {binding_05}"),
        "principal_id = 'hum_a2', human_authentication_id = 'ha_a2'".to_owned(),
        "principal_id = NULL, human_authentication_id = NULL, \
         confirmation_status = 'pending'"
            .to_owned(),
        "confirmation_status = 'pending'".to_owned(),
    ] {
        guarded(&pool, &update("nar_a", &set)).await;
    }
    // An approval is consumed with it.
    refused(
        &pool,
        &update(
            "nar_a",
            "confirmation_status = 'approved', approved_at = now()",
        ),
        "23514",
        "oauth_authorization_request_status_check",
    )
    .await;
    run(
        &pool,
        &update(
            "nar_a",
            "confirmation_status = 'approved', approved_at = now(), consumed_at = now()",
        ),
    )
    .await;
    // Consumed: fixed.
    for set in [
        "confirmation_status = 'denied'",
        "consumed_at = NULL",
        "consumed_at = consumed_at + interval '1 second'",
        "approved_at = approved_at + interval '1 second'",
        "approved_at = NULL, confirmation_status = 'authenticated', consumed_at = NULL",
    ] {
        guarded(&pool, &update("nar_a", set)).await;
    }
    // An authenticated request is denied, and then fixed too.
    run(
        &pool,
        &update(
            "nar_b",
            "confirmation_status = 'denied', consumed_at = now()",
        ),
    )
    .await;
    guarded(&pool, &update("nar_b", "confirmation_status = 'approved'")).await;

    // Expired: neither authenticated nor approved, still denied.
    run(
        &pool,
        &request(&[
            ("id", "'nar_e'"),
            ("browser_flow_hash", &binding_05),
            ("created_at", "now() - interval '10 minutes'"),
            ("expires_at", "now() - interval '1 second'"),
        ]),
    )
    .await;
    guarded(
        &pool,
        &update(
            "nar_e",
            &format!(
                "{human}, browser_flow_hash = {binding_04}, \
                 confirmation_status = 'authenticated'"
            ),
        ),
    )
    .await;
    run(
        &pool,
        &update(
            "nar_e",
            "confirmation_status = 'denied', consumed_at = now()",
        ),
    )
    .await;
    run(
        &pool,
        &request(&[
            ("id", "'nar_e2'"),
            ("id_hash", &bytes("22", 32)),
            ("browser_flow_hash", &bytes("07", 32)),
            ("principal_id", "'hum_a'"),
            ("human_authentication_id", "'ha_a'"),
            ("confirmation_status", "'authenticated'"),
            ("created_at", "now() - interval '10 minutes'"),
            ("expires_at", "now() - interval '1 second'"),
        ]),
    )
    .await;
    guarded(
        &pool,
        &update(
            "nar_e2",
            "confirmation_status = 'approved', approved_at = created_at, consumed_at = now()",
        ),
    )
    .await;

    // Every other column is fixed at insert.
    for set in [
        "id = 'nar_z'",
        "id_hash = decode(repeat('29', 32), 'hex')",
        "hash_key_version = 'k2'",
        "tenant_id = 'ten_b'",
        "flow_kind = 'app'",
        "oauth_client_id = 'cli_a2'",
        "provider_id = 'hp_a2'",
        "provider_auth_epoch = 2",
        "tenant_auth_generation = 2",
        "redirect_uri = 'http://127.0.0.1:9000/callback'",
        "pkce_challenge = 'F9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'",
        "pkce_method = 'plain'",
        "resource_server_id = 'rs_2'",
        "scopes = '[\"write\"]'",
        "protected_client_state = decode('00', 'hex')",
        "client_state_key_ref = 'state-2'",
        "request_digest = decode(repeat('00', 32), 'hex')",
        "csrf_verifier = decode(repeat('00', 32), 'hex')",
        "created_at = created_at - interval '1 minute'",
        "expires_at = expires_at + interval '1 minute'",
    ] {
        guarded(&pool, &update("nar_c", set)).await;
    }
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_code_is_one_code_of_an_authenticated_request_and_its_policy() {
    let (db, pool) = setup().await;
    let short_hash = bytes("41", 31);
    // An authenticated request has no code until it is approved.
    guarded(&pool, &code(&[])).await;
    approve(&pool, "nar_b").await;
    // A code is its request's: not another redirect, challenge or scopes.
    for change in [
        ("redirect_uri", "'http://127.0.0.1:9000/callback'"),
        (
            "pkce_challenge",
            "'F9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'",
        ),
        ("scopes", "'[\"read\", \"write\"]'"),
    ] {
        guarded(&pool, &code(&[change])).await;
    }
    refused(
        &pool,
        &code(&[("human_access_policy_revision", "0")]),
        "23514",
        "oauth_authorization_code_human_access_policy_revision_check",
    )
    .await;
    for (changes, constraint) in [
        (
            vec![("code_hash", short_hash.as_str())],
            "oauth_authorization_code_code_hash_octet_length_check",
        ),
        (
            vec![("hash_key_version", "''")],
            "oauth_authorization_code_hash_key_version_check",
        ),
        (
            vec![("redirect_uri", "'http://[::2]:8123/callback'")],
            "oauth_authorization_code_redirect_uri_loopback_check",
        ),
        (
            vec![("redirect_uri", "'http://[::1]:8123/a b'")],
            "oauth_authorization_code_redirect_uri_no_space_check",
        ),
        (
            vec![("pkce_challenge", "'short'")],
            "oauth_authorization_code_pkce_challenge_check",
        ),
        (
            vec![("pkce_method", "'plain'")],
            "oauth_authorization_code_pkce_method_check",
        ),
        (
            vec![("expires_at", "now() + interval '5 minutes 1 microsecond'")],
            "oauth_authorization_code_lifetime_check",
        ),
        (
            vec![("expires_at", "now()")],
            "oauth_authorization_code_lifetime_check",
        ),
    ] {
        refused(&pool, &code(&changes), "23514", constraint).await;
    }
    // The request's client, audience, principal and authentication, and a
    // policy of that client and audience: a pending request (no human), a
    // human the request does not name, another tenant's policy, another
    // client's.
    for (changes, constraint) in [
        (
            vec![("request_id", "'nar_a'")],
            "oauth_authorization_code_request_fkey",
        ),
        (
            vec![
                ("principal_id", "'hum_a2'"),
                ("human_authentication_id", "'ha_a2'"),
            ],
            "oauth_authorization_code_request_fkey",
        ),
        (
            vec![("human_access_policy_id", "'hap_b'")],
            "oauth_authorization_code_policy_fkey",
        ),
    ] {
        refused(&pool, &code(&changes), "23503", constraint).await;
    }
    guarded(
        &pool,
        &code(&[
            ("issued_at", "now() + interval '1 minute'"),
            ("expires_at", "now() + interval '2 minutes'"),
        ]),
    )
    .await;
    // Exactly the 5-minute ceiling is accepted; one code per request and
    // per hash.
    run(
        &pool,
        &code(&[("expires_at", "now() + interval '5 minutes'")]),
    )
    .await;
    refused(
        &pool,
        &code(&[("code_hash", &bytes("42", 32))]),
        "23505",
        "oauth_authorization_code_request_key",
    )
    .await;
    refused(
        &pool,
        &code(&[("request_id", "'nar_c'")]),
        "23505",
        "oauth_authorization_code_pkey",
    )
    .await;

    // Fixed but for one consumption.
    let update = |set: &str| format!("UPDATE oauth_authorization_code SET {set}");
    for set in [
        "code_hash = decode(repeat('49', 32), 'hex')",
        "hash_key_version = 'k2'",
        "tenant_id = 'ten_b'",
        "request_id = 'nar_c'",
        "oauth_client_id = 'cli_a2'",
        "principal_id = 'hum_a2'",
        "human_authentication_id = 'ha_a2'",
        "redirect_uri = 'http://127.0.0.1:9000/callback'",
        "pkce_challenge = 'F9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'",
        "pkce_method = 'plain'",
        "resource_server_id = 'rs_2'",
        "scopes = '[\"write\"]'",
        "human_access_policy_id = 'hap_b'",
        "human_access_policy_revision = 2",
        "issued_at = issued_at - interval '1 second'",
        "expires_at = expires_at + interval '1 second'",
    ] {
        guarded(&pool, &update(set)).await;
    }
    run(&pool, &update("consumed_at = now()")).await;
    guarded(&pool, &update("consumed_at = NULL")).await;
    guarded(
        &pool,
        &update("consumed_at = consumed_at + interval '1 second'"),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_native_rows_need_an_enabled_assignment() {
    let (db, pool) = setup().await;
    refused(
        &pool,
        &request(&[("resource_server_id", "'rs_2'")]),
        "23514",
        "oauth_authorization_request_assignment_active",
    )
    .await;
    // With the assignment enabled: a policy, an authenticated request and
    // a family for `rs_2`; then disabled again, a code and a family are
    // refused.
    let assignment = |status: &str| {
        format!(
            "UPDATE audience_tenant_assignment SET status = '{status}', revision = revision + 1 \
             WHERE id = 'ata_2'"
        )
    };
    run(&pool, &assignment("enabled")).await;
    run(
        &pool,
        "INSERT INTO human_access_policy (id, tenant_id, resource_server_id, oauth_client_id, \
         allowed_scopes, max_ttl, required_authentication, status) \
         VALUES ('hap_2', 'ten_a', 'rs_2', 'cli_a', '[\"read\"]', 60, '{}', 'enabled')",
    )
    .await;
    run(
        &pool,
        &request(&[
            ("resource_server_id", "'rs_2'"),
            ("principal_id", "'hum_a'"),
            ("human_authentication_id", "'ha_a'"),
            ("confirmation_status", "'authenticated'"),
        ]),
    )
    .await;
    run(&pool, &assignment("disabled")).await;
    refused(
        &pool,
        &code(&[
            ("request_id", "'nar_x'"),
            ("resource_server_id", "'rs_2'"),
            ("human_access_policy_id", "'hap_2'"),
        ]),
        "23514",
        "oauth_authorization_code_assignment_active",
    )
    .await;
    refused(
        &pool,
        &family(&[("resource_server_id", "'rs_2'")]),
        "23514",
        "cli_refresh_family_assignment_active",
    )
    .await;
    run(&pool, &assignment("enabled")).await;
    approve(&pool, "nar_x").await;
    run(
        &pool,
        &code(&[
            ("request_id", "'nar_x'"),
            ("resource_server_id", "'rs_2'"),
            ("human_access_policy_id", "'hap_2'"),
        ]),
    )
    .await;
    run(&pool, &family(&[("resource_server_id", "'rs_2'")])).await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_family_is_one_bounded_family_of_an_authentication_and_policy() {
    let (db, pool) = setup().await;
    for (changes, constraint) in [
        (vec![("id", "''")], "cli_refresh_family_id_check"),
        (
            vec![(
                "absolute_expires_at",
                "now() - interval '1 minute' + interval '168 hours 1 microsecond'",
            )],
            "cli_refresh_family_absolute_lifetime_check",
        ),
        (
            vec![("absolute_expires_at", "now() - interval '1 minute'")],
            "cli_refresh_family_absolute_lifetime_check",
        ),
        (
            vec![("idle_timeout_seconds", "0")],
            "cli_refresh_family_idle_timeout_seconds_check",
        ),
        (
            vec![("idle_timeout_seconds", "86401")],
            "cli_refresh_family_idle_timeout_seconds_check",
        ),
        (
            vec![("idle_expires_at", "now() + interval '13 hours'")],
            "cli_refresh_family_idle_deadline_check",
        ),
        (
            vec![("idle_expires_at", "now() - interval '1 minute'")],
            "cli_refresh_family_idle_deadline_check",
        ),
        (
            vec![("current_generation", "0")],
            "cli_refresh_family_current_generation_check",
        ),
    ] {
        refused(&pool, &family(&changes), "23514", constraint).await;
    }
    // An authentication of another principal or tenant, and a client with
    // no policy for the audience.
    for (changes, constraint) in [
        (
            vec![("principal_id", "'hum_a2'")],
            "cli_refresh_family_authentication_fkey",
        ),
        (
            vec![("human_authentication_id", "'ha_b'")],
            "cli_refresh_family_authentication_fkey",
        ),
        (
            vec![("oauth_client_id", "'cli_a2'")],
            "cli_refresh_family_policy_fkey",
        ),
        (
            vec![("oauth_client_id", "'cli_b'")],
            "cli_refresh_family_policy_fkey",
        ),
    ] {
        refused(&pool, &family(&changes), "23503", constraint).await;
    }
    for (changes, constraint) in [
        (vec![("id", "'fam_a'")], "cli_refresh_family_pkey"),
        (
            vec![("human_authentication_id", "'ha_a'")],
            "cli_refresh_family_authentication_client_audience_key",
        ),
    ] {
        refused(&pool, &family(&changes), "23505", constraint).await;
    }
    guarded(
        &pool,
        &family(&[
            ("created_at", "now() + interval '1 minute'"),
            ("idle_expires_at", "now() + interval '2 minutes'"),
        ]),
    )
    .await;
    // Exactly the 7-day ceiling is accepted.
    run(
        &pool,
        &family(&[(
            "absolute_expires_at",
            "now() - interval '1 minute' + interval '168 hours'",
        )]),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_family_rotates_while_live_and_its_limits_only_narrow() {
    let (db, pool) = setup().await;
    let update =
        |id: &str, set: &str| format!("UPDATE cli_refresh_family SET {set} WHERE id = '{id}'");
    // One generation at a time, never back.
    guarded(&pool, &update("fam_a", "current_generation = 3")).await;
    // The last issue moves only with the generation, forward, up to now.
    guarded(
        &pool,
        &update("fam_a", "last_issued_at = clock_timestamp()"),
    )
    .await;
    for issued in [
        "last_issued_at - interval '1 second'",
        "clock_timestamp() + interval '1 minute'",
    ] {
        let set = format!("current_generation = 2, last_issued_at = {issued}");
        guarded(&pool, &update("fam_a", &set)).await;
    }
    run(
        &pool,
        &update(
            "fam_a",
            "current_generation = 2, last_issued_at = clock_timestamp(), \
             idle_expires_at = now() + interval '30 minutes'",
        ),
    )
    .await;
    guarded(&pool, &update("fam_a", "current_generation = 1")).await;
    // The idle deadline at most the idle timeout after now; the absolute
    // deadline and the idle timeout never raised.
    guarded(
        &pool,
        &update("fam_a", "idle_expires_at = now() + interval '61 minutes'"),
    )
    .await;
    guarded(
        &pool,
        &update(
            "fam_a",
            "absolute_expires_at = absolute_expires_at + interval '1 second'",
        ),
    )
    .await;
    guarded(&pool, &update("fam_a", "idle_timeout_seconds = 3601")).await;
    // Narrowing is accepted.
    run(
        &pool,
        &update(
            "fam_a",
            "absolute_expires_at = absolute_expires_at - interval '1 hour', \
             idle_timeout_seconds = 600, idle_expires_at = now() + interval '5 minutes'",
        ),
    )
    .await;
    guarded(
        &pool,
        &update("fam_a", "idle_expires_at = now() + interval '11 minutes'"),
    )
    .await;
    // Every other column is fixed.
    for set in [
        "id = 'fam_z'",
        "tenant_id = 'ten_b'",
        "oauth_client_id = 'cli_a2'",
        "principal_id = 'hum_a2'",
        "human_authentication_id = 'ha_a2'",
        "resource_server_id = 'rs_2'",
        "approved_scopes = '[\"admin\"]'",
        "created_at = created_at - interval '1 second'",
    ] {
        guarded(&pool, &update("fam_a", set)).await;
    }
    // Revoked once, then frozen, narrowing included.
    run(&pool, &update("fam_a", "revoked_at = now()")).await;
    for set in [
        "revoked_at = NULL",
        "revoked_at = revoked_at + interval '1 second'",
        "current_generation = 3",
        "current_generation = 3, last_issued_at = clock_timestamp()",
        "idle_expires_at = idle_expires_at - interval '1 minute'",
        "absolute_expires_at = absolute_expires_at - interval '1 minute'",
        "idle_timeout_seconds = 60",
    ] {
        guarded(&pool, &update("fam_a", set)).await;
    }

    // Past its idle deadline: neither rotated nor extended, still narrowed.
    run(
        &pool,
        &family(&[
            ("id", "'fam_e'"),
            ("created_at", "now() - interval '2 hours'"),
            ("absolute_expires_at", "now() + interval '1 hour'"),
            ("idle_expires_at", "now() - interval '1 hour'"),
        ]),
    )
    .await;
    guarded(&pool, &update("fam_e", "current_generation = 2")).await;
    guarded(
        &pool,
        &update("fam_e", "idle_expires_at = now() + interval '10 minutes'"),
    )
    .await;
    run(
        &pool,
        &update(
            "fam_e",
            "idle_expires_at = idle_expires_at - interval '1 minute'",
        ),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_credential_is_one_generation_with_a_whole_receipt() {
    let (db, pool) = setup().await;
    let short_hash = bytes("32", 31);
    let long_response = bytes("61", 16385);
    let receipt = |extra: &[(&'static str, &'static str)]| {
        let mut changes = vec![
            ("consumed_at", "now()"),
            ("retry_request_id_hash", "decode(repeat('51', 32), 'hex')"),
            ("retry_payload_hash", "decode(repeat('52', 32), 'hex')"),
            ("retry_until", "now() + interval '30 seconds'"),
            ("retry_successor_generation", "3"),
            ("retry_policy_revision", "1"),
        ];
        for &(column, value) in extra {
            match changes.iter_mut().find(|(name, _)| *name == column) {
                Some(slot) => slot.1 = value,
                None => changes.push((column, value)),
            }
        }
        changes
    };
    let checks: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (vec![("id", "''")], "cli_refresh_credential_id_check"),
        (
            vec![("token_hash", short_hash.as_str())],
            "cli_refresh_credential_token_hash_octet_length_check",
        ),
        (
            vec![("generation", "0"), ("parent_id", "NULL")],
            "cli_refresh_credential_generation_check",
        ),
        (
            vec![("parent_id", "NULL")],
            "cli_refresh_credential_parent_check",
        ),
        (
            vec![("generation", "1")],
            "cli_refresh_credential_parent_check",
        ),
        (
            vec![("expires_at", "now()")],
            "cli_refresh_credential_lifetime_check",
        ),
        (
            vec![("expires_at", "now() + interval '168 hours 1 microsecond'")],
            "cli_refresh_credential_lifetime_check",
        ),
        // A partial receipt, or one on an unconsumed credential.
        (
            vec![
                ("consumed_at", "now()"),
                ("retry_request_id_hash", "decode(repeat('51', 32), 'hex')"),
            ],
            "cli_refresh_credential_retry_receipt_check",
        ),
        (
            receipt(&[("consumed_at", "NULL")]),
            "cli_refresh_credential_retry_receipt_check",
        ),
        // A window longer than 30 seconds or empty.
        (
            receipt(&[("retry_until", "now() + interval '30 seconds 1 microsecond'")]),
            "cli_refresh_credential_retry_window_check",
        ),
        (
            receipt(&[("retry_until", "now()")]),
            "cli_refresh_credential_retry_window_check",
        ),
        (
            receipt(&[("retry_successor_generation", "4")]),
            "cli_refresh_credential_retry_successor_check",
        ),
        (
            receipt(&[("retry_policy_revision", "0")]),
            "cli_refresh_credential_retry_policy_revision_check",
        ),
        // The envelope with its key reference, and only with a receipt.
        (
            receipt(&[("encrypted_retry_response", "decode('61', 'hex')")]),
            "cli_refresh_credential_retry_envelope_check",
        ),
        (
            vec![
                ("consumed_at", "now()"),
                ("encrypted_retry_response", "decode('61', 'hex')"),
                ("retry_encryption_key_ref", "'retry-1'"),
            ],
            "cli_refresh_credential_retry_envelope_check",
        ),
        (
            receipt(&[
                ("encrypted_retry_response", "decode('61', 'hex')"),
                ("retry_encryption_key_ref", "''"),
            ]),
            "cli_refresh_credential_retry_encryption_key_ref_check",
        ),
        (
            receipt(&[
                ("encrypted_retry_response", "decode('61', 'hex')"),
                ("retry_encryption_key_ref", "'retry 1'"),
            ]),
            "cli_refresh_credential_retry_key_ref_no_space_check",
        ),
        (
            receipt(&[
                ("encrypted_retry_response", "''::bytea"),
                ("retry_encryption_key_ref", "'retry-1'"),
            ]),
            "cli_refresh_credential_retry_response_octet_length_check",
        ),
    ];
    for (changes, constraint) in &checks {
        refused(&pool, &credential(changes), "23514", constraint).await;
    }
    refused(
        &pool,
        &credential(&[
            ("consumed_at", "now()"),
            ("retry_request_id_hash", "decode(repeat('51', 32), 'hex')"),
            ("retry_payload_hash", "decode(repeat('52', 32), 'hex')"),
            ("retry_until", "now() + interval '30 seconds'"),
            ("retry_successor_generation", "3"),
            ("retry_policy_revision", "1"),
            ("encrypted_retry_response", &long_response),
            ("retry_encryption_key_ref", "'retry-1'"),
        ]),
        "23514",
        "cli_refresh_credential_retry_response_octet_length_check",
    )
    .await;

    // A family of the tenant, and a parent within the family.
    for (changes, constraint) in [
        (
            vec![
                ("family_id", "'fam_x'"),
                ("generation", "1"),
                ("parent_id", "NULL"),
            ],
            "cli_refresh_credential_family_id_fkey",
        ),
        (
            vec![("parent_id", "'crt_b1'")],
            "cli_refresh_credential_parent_id_fkey",
        ),
    ] {
        refused(&pool, &credential(&changes), "23503", constraint).await;
    }
    // One credential per generation, one successor per credential, one per
    // token hash.
    refused(
        &pool,
        &credential(&[
            ("generation", "1"),
            ("parent_id", "NULL"),
            ("id", "'crt_y'"),
        ]),
        "23505",
        "cli_refresh_credential_family_generation_key",
    )
    .await;
    run(&pool, &credential(&[])).await;
    refused(
        &pool,
        &credential(&[
            ("id", "'crt_y'"),
            ("token_hash", &bytes("34", 32)),
            ("generation", "3"),
        ]),
        "23505",
        "cli_refresh_credential_parent_key",
    )
    .await;
    refused(
        &pool,
        &credential(&[
            ("id", "'crt_y'"),
            ("family_id", "'fam_b'"),
            ("parent_id", "'crt_b1'"),
        ]),
        "23505",
        "cli_refresh_credential_token_hash_key",
    )
    .await;
    guarded(
        &pool,
        &credential(&[
            ("id", "'crt_y'"),
            ("token_hash", &bytes("34", 32)),
            ("family_id", "'fam_b'"),
            ("parent_id", "'crt_b1'"),
            ("issued_at", "now() + interval '1 minute'"),
            ("expires_at", "now() + interval '2 minutes'"),
        ]),
    )
    .await;
    // Exactly the 7-day ceiling is accepted.
    run(
        &pool,
        &credential(&[
            ("id", "'crt_y'"),
            ("token_hash", &bytes("34", 32)),
            ("family_id", "'fam_b'"),
            ("parent_id", "'crt_b1'"),
            ("expires_at", "now() + interval '168 hours'"),
        ]),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_receipt_is_written_only_with_the_consumption() {
    let (db, pool) = setup().await;
    let update =
        |id: &str, set: &str| format!("UPDATE cli_refresh_credential SET {set} WHERE id = '{id}'");
    let receipt = RECEIPT[1..]
        .iter()
        .map(|(column, value)| format!("{column} = {value}"))
        .collect::<Vec<_>>()
        .join(", ");
    let envelope =
        "encrypted_retry_response = decode('61', 'hex'), retry_encryption_key_ref = 'retry-1'";

    // A plain consumption never gains a receipt or an envelope afterwards.
    run(&pool, &update("crt_a1", "consumed_at = now()")).await;
    guarded(&pool, &update("crt_a1", &receipt)).await;
    guarded(&pool, &update("crt_a1", &format!("{receipt}, {envelope}"))).await;
    for set in [
        "consumed_at = NULL",
        "consumed_at = consumed_at + interval '1 second'",
    ] {
        guarded(&pool, &update("crt_a1", set)).await;
    }
    // Every other column is fixed.
    for set in [
        "id = 'crt_z'",
        "token_hash = decode(repeat('39', 32), 'hex')",
        "hash_key_version = 'k2'",
        "tenant_id = 'ten_b'",
        "family_id = 'fam_b'",
        "generation = 2",
        "parent_id = 'crt_b1'",
        "scopes = '[\"write\"]'",
        "issued_at = issued_at - interval '1 second'",
        "expires_at = expires_at + interval '1 second'",
    ] {
        guarded(&pool, &update("crt_a1", set)).await;
    }

    // Consumed with its receipt and envelope in one update: the receipt is
    // then fixed, and the envelope only purged.
    run(
        &pool,
        &update(
            "crt_b1",
            &format!("consumed_at = now(), {receipt}, {envelope}"),
        ),
    )
    .await;
    for set in [
        "retry_request_id_hash = decode(repeat('59', 32), 'hex')",
        "retry_payload_hash = NULL, retry_request_id_hash = NULL, retry_until = NULL, \
         retry_successor_generation = NULL, retry_policy_revision = NULL, \
         encrypted_retry_response = NULL, retry_encryption_key_ref = NULL",
        "retry_until = retry_until - interval '1 second'",
        "retry_policy_revision = 2",
        "encrypted_retry_response = decode('62', 'hex')",
        "retry_encryption_key_ref = 'retry-2'",
    ] {
        guarded(&pool, &update("crt_b1", set)).await;
    }
    run(
        &pool,
        &update(
            "crt_b1",
            "encrypted_retry_response = NULL, retry_encryption_key_ref = NULL",
        ),
    )
    .await;
    guarded(&pool, &update("crt_b1", envelope)).await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_native_transaction_names_a_request_of_its_tenant() {
    let (db, pool) = setup().await;
    let transaction = |state: &str, request: &str| {
        format!(
            "INSERT INTO oidc_transaction (state_hash, hash_key_version, tenant_id, flow_kind, \
             browser_flow_hash, provider_id, provider_auth_epoch, tenant_auth_generation, \
             expected_issuer, expected_callback_uri, application_origin_id, nonce_hash, \
             protected_pkce_context, pkce_context_key_ref, native_request_id, created_at, \
             expires_at) VALUES \
             (decode(repeat('{state}', 32), 'hex'), 'k1', 'ten_a', 'native', \
             decode(repeat('02', 32), 'hex'), 'hp_a', 1, 1, 'https://idp.example', \
             'https://issuer.example/oauth/callback', NULL, decode(repeat('15', 32), 'hex'), \
             decode(repeat('07', 48), 'hex'), 'pkce-1', {request}, now(), \
             now() + interval '10 minutes')"
        )
    };
    refused(
        &pool,
        &transaction("14", "'nar_x'"),
        "23503",
        "oidc_transaction_native_request_id_fkey",
    )
    .await;
    run(&pool, &transaction("14", "'nar_a'")).await;
    // Whether a native transaction requires a request is open: none is
    // accepted.
    run(&pool, &transaction("16", "NULL")).await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_native_state_is_ever_deleted() {
    let (db, pool) = setup().await;
    approve(&pool, "nar_b").await;
    run(&pool, &code(&[])).await;
    for table in [
        "oauth_authorization_request",
        "oauth_authorization_code",
        "cli_refresh_family",
        "cli_refresh_credential",
    ] {
        guarded(&pool, &format!("DELETE FROM {table}")).await;
    }
    // A table no other table's foreign key references reaches its TRUNCATE
    // guard; PostgreSQL refuses to truncate the request and the family,
    // which the codes, the transactions and the credentials reference,
    // before any trigger.
    for table in ["oauth_authorization_code", "cli_refresh_credential"] {
        guarded(&pool, &format!("TRUNCATE {table}")).await;
    }
    db.drop([pool]).await;
}
