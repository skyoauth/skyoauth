//! The `0014_human_anchors` tables against a real PostgreSQL server, in raw
//! SQL: their `CHECK`s, the same-tenant foreign keys, the assignment guard,
//! the immutability, set-once and monotonic-counter guards, the origin
//! security state, the active-provider guard and the delete guards. The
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

/// Two tenants, each with a human principal, an assignment of `rs_1`, an
/// origin, a client and a provider; `ten_a` also has a second provider, a
/// disabled assignment of `rs_2`, a workload principal, an audience of its
/// client, a login state pointing at `hp_a` and one authentication. `rs_3`
/// is assigned to no tenant.
const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled'), ('ten_b', 'b', 'ns_b', 'enabled');
    INSERT INTO principal VALUES
        ('hum_a', 'ten_a', 'human', 'alice', 'enabled'),
        ('wld_a', 'ten_a', 'workload', 'w1', 'enabled'),
        ('hum_b', 'ten_b', 'human', 'bob', 'enabled');
    INSERT INTO resource_server VALUES
        ('rs_1', 'api-1', 'API 1', '["wif"]', '["read"]', '[]', 'enabled'),
        ('rs_2', 'api-2', 'API 2', '["wif"]', '["read"]', '[]', 'enabled'),
        ('rs_3', 'api-3', 'API 3', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO audience_tenant_assignment VALUES
        ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read"]', '[]', 'enabled'),
        ('ata_2', 'rs_2', 'ten_a', '["wif"]', '["read"]', '[]', 'disabled'),
        ('ata_3', 'rs_1', 'ten_b', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO application_origin (id, tenant_id, canonical_origin, security_status, security_reason) VALUES
        ('org_a', 'ten_a', 'https://app.a.example', 'disabled', 'not_enrolled'),
        ('org_b', 'ten_b', 'https://app.b.example', 'disabled', 'not_enrolled');
    INSERT INTO oauth_client
        (id, tenant_id, client_id, name, display_name, redirect_rules, allowed_scopes, status) VALUES
        ('cli_a', 'ten_a', 'c-a', 'cli', 'CLI A', '[]', '["read"]', 'enabled'),
        ('cli_b', 'ten_b', 'c-b', 'cli', 'CLI B', '[]', '["read"]', 'enabled');
    INSERT INTO oauth_client_resource_server VALUES ('cli_a', 'ten_a', 'rs_1');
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
        ('ha_a', 'ten_a', 'hum_a', 'hp_a', 1, 1, '2027-01-01T00:00:00Z', '{}',
         '2027-01-01T01:00:00Z');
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

/// An `INSERT` of a policy of `ten_a` for `rs_1`, its columns given as
/// `consumer` (the two consumer columns) and `rest` (`max_ttl`, the two
/// refresh limits and `required_authentication`).
fn policy(id: &str, consumer: &str, rest: &str) -> String {
    format!(
        "INSERT INTO human_access_policy (id, tenant_id, resource_server_id, oauth_client_id, \
         application_origin_id, allowed_scopes, max_ttl, refresh_absolute_limit_seconds, \
         refresh_idle_timeout_seconds, required_authentication, status) \
         VALUES ('{id}', 'ten_a', 'rs_1', {consumer}, '[\"read\"]', {rest}, 'enabled')"
    )
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_origin_is_one_https_origin_that_starts_not_enrolled() {
    let (db, pool) = setup().await;
    let origin = |id: &str, value: &str| {
        format!(
            "INSERT INTO application_origin (id, tenant_id, canonical_origin, security_status, \
             security_reason) VALUES ('{id}', 'ten_a', '{value}', 'disabled', 'not_enrolled')"
        )
    };
    for value in [
        "http://app.example",
        "https://",
        "https://app.example/",
        "https://app.example/path",
        "https://app.example?q",
        "https://app.example#f",
        "https://user@app.example",
        "https://app example",
        "https://:443",
        "https://app.example:",
        "https://App.example",
        "https://app.example\\evil",
        "https://[]",
    ] {
        refused(
            &pool,
            &origin("org_x", value),
            "23514",
            "application_origin_canonical_origin_https_check",
        )
        .await;
    }
    let long = format!("https://{}", "a".repeat(2041));
    refused(
        &pool,
        &origin("org_x", &long),
        "23514",
        "application_origin_canonical_origin_octet_length_check",
    )
    .await;
    // Globally unique: another tenant cannot claim the host.
    refused(
        &pool,
        &origin("org_x", "https://app.b.example"),
        "23505",
        "application_origin_canonical_origin_key",
    )
    .await;
    run(&pool, &origin("org_x", "https://app.example:8443")).await;

    // A new origin starts disabled, not_enrolled, at security revision 1.
    for (status, reason, revision) in [
        ("'enabled'", "NULL", "1"),
        ("'disabled'", "'incident'", "1"),
        ("'disabled'", "'not_enrolled'", "2"),
    ] {
        guarded(
            &pool,
            &format!(
                "INSERT INTO application_origin (id, tenant_id, canonical_origin, \
                 security_status, security_reason, security_revision) VALUES \
                 ('org_y', 'ten_a', 'https://y.example', {status}, {reason}, {revision})"
            ),
        )
        .await;
    }

    // Each change advances security_revision by exactly one, with a reason
    // exactly while disabled.
    refused(
        &pool,
        "UPDATE application_origin SET security_status = 'enabled', security_revision = 2 \
         WHERE id = 'org_a'",
        "23514",
        "application_origin_security_reason_status_check",
    )
    .await;
    refused(
        &pool,
        "UPDATE application_origin SET security_reason = NULL, security_revision = 2 \
         WHERE id = 'org_a'",
        "23514",
        "application_origin_security_reason_status_check",
    )
    .await;
    refused(
        &pool,
        "UPDATE application_origin SET security_reason = 'other', security_revision = 2 \
         WHERE id = 'org_a'",
        "23514",
        "application_origin_security_reason_check",
    )
    .await;
    for revision in ["1", "3"] {
        guarded(
            &pool,
            &format!(
                "UPDATE application_origin SET security_status = 'enabled', \
                 security_reason = NULL, security_revision = {revision} WHERE id = 'org_a'"
            ),
        )
        .await;
    }
    run(
        &pool,
        "UPDATE application_origin SET security_status = 'enabled', security_reason = NULL, \
         security_revision = 2 WHERE id = 'org_a'",
    )
    .await;
    run(
        &pool,
        "UPDATE application_origin SET security_status = 'disabled', \
         security_reason = 'incident', security_revision = 3 WHERE id = 'org_a'",
    )
    .await;
    // Never back to not_enrolled, from incident or from enabled.
    let again = "UPDATE application_origin SET security_status = 'disabled', \
                 security_reason = 'not_enrolled', security_revision = security_revision + 1 \
                 WHERE id = 'org_a'";
    guarded(&pool, again).await;
    run(
        &pool,
        "UPDATE application_origin SET security_status = 'enabled', security_reason = NULL, \
         security_revision = 4 WHERE id = 'org_a'",
    )
    .await;
    guarded(&pool, again).await;

    // The host, the tenant, the ID and the creation time are fixed.
    for set in [
        "canonical_origin = 'https://other.example'",
        "tenant_id = 'ten_b'",
        "id = 'org_z'",
        "created_at = created_at - interval '1 day'",
    ] {
        guarded(
            &pool,
            &format!(
                "UPDATE application_origin SET {set}, security_revision = 5 WHERE id = 'org_a'"
            ),
        )
        .await;
    }
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_reference_stays_within_its_tenant() {
    let (db, pool) = setup().await;
    let cases = [
        // A client, an origin, an audience of another tenant.
        (
            "INSERT INTO oauth_client_resource_server VALUES ('cli_b', 'ten_a', 'rs_1')",
            "oauth_client_resource_server_client_id_fkey",
        ),
        (
            "INSERT INTO oauth_client_resource_server VALUES ('cli_a', 'ten_a', 'rs_3')",
            "oauth_client_resource_server_assignment_fkey",
        ),
        (
            "INSERT INTO human_access_policy (id, tenant_id, resource_server_id, oauth_client_id, \
             allowed_scopes, max_ttl, required_authentication, status) \
             VALUES ('hap_x', 'ten_b', 'rs_1', 'cli_a', '[]', 60, '{}', 'enabled')",
            "human_access_policy_client_id_fkey",
        ),
        (
            "INSERT INTO human_access_policy (id, tenant_id, resource_server_id, \
             application_origin_id, allowed_scopes, max_ttl, required_authentication, status) \
             VALUES ('hap_x', 'ten_b', 'rs_1', 'org_a', '[]', 30, '{}', 'enabled')",
            "human_access_policy_origin_id_fkey",
        ),
        (
            "INSERT INTO human_access_policy (id, tenant_id, resource_server_id, oauth_client_id, \
             allowed_scopes, max_ttl, required_authentication, status) \
             VALUES ('hap_x', 'ten_a', 'rs_3', 'cli_a', '[]', 60, '{}', 'enabled')",
            "human_access_policy_assignment_fkey",
        ),
        // A provider of another tenant as the pointer.
        (
            "INSERT INTO tenant_login_state (tenant_id, active_provider_id) \
             VALUES ('ten_b', 'hp_a')",
            "tenant_login_state_active_provider_id_fkey",
        ),
        // A principal or provider of another tenant, or a principal that is
        // not human.
        (
            "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
             provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
             expires_at) VALUES ('ha_x', 'ten_b', 'hum_a', 'hp_b', 1, 1, \
             '2027-01-01T00:00:00Z', '{}', '2027-01-01T01:00:00Z')",
            "human_authentication_principal_id_fkey",
        ),
        (
            "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
             provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
             expires_at) VALUES ('ha_x', 'ten_b', 'hum_b', 'hp_a', 1, 1, \
             '2027-01-01T00:00:00Z', '{}', '2027-01-01T01:00:00Z')",
            "human_authentication_provider_id_fkey",
        ),
        (
            "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
             provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
             expires_at) VALUES ('ha_x', 'ten_a', 'wld_a', 'hp_a', 1, 1, \
             '2027-01-01T00:00:00Z', '{}', '2027-01-01T01:00:00Z')",
            "human_authentication_principal_id_fkey",
        ),
    ];
    for (sql, constraint) in cases {
        refused(&pool, sql, "23503", constraint).await;
    }
    refused(
        &pool,
        "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
         provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
         expires_at, principal_kind) VALUES ('ha_x', 'ten_a', 'wld_a', 'hp_a', 1, 1, \
         '2027-01-01T00:00:00Z', '{}', '2027-01-01T01:00:00Z', 'workload')",
        "23514",
        "human_authentication_principal_kind_check",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_audience_row_needs_an_enabled_assignment() {
    let (db, pool) = setup().await;
    refused(
        &pool,
        "INSERT INTO oauth_client_resource_server VALUES ('cli_a', 'ten_a', 'rs_2')",
        "23514",
        "oauth_client_resource_server_assignment_active",
    )
    .await;
    refused(
        &pool,
        &policy("hap_x", "'cli_a', NULL", "60, NULL, NULL, '{}'").replace("'rs_1'", "'rs_2'"),
        "23514",
        "human_access_policy_assignment_active",
    )
    .await;
    // Once the assignment is enabled, both are accepted.
    run(
        &pool,
        "UPDATE audience_tenant_assignment SET status = 'enabled', revision = revision + 1 \
         WHERE id = 'ata_2'",
    )
    .await;
    run(
        &pool,
        "INSERT INTO oauth_client_resource_server VALUES ('cli_a', 'ten_a', 'rs_2')",
    )
    .await;
    run(
        &pool,
        &policy("hap_x", "'cli_a', NULL", "60, NULL, NULL, '{}'").replace("'rs_1'", "'rs_2'"),
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_policy_has_one_consumer_and_bounded_lifetimes() {
    let (db, pool) = setup().await;
    let client = "'cli_a', NULL";
    let origin = "NULL, 'org_a'";
    let cases = [
        (
            "NULL, NULL",
            "60, NULL, NULL, '{}'",
            "human_access_policy_consumer_check",
        ),
        (
            "'cli_a', 'org_a'",
            "30, NULL, NULL, '{}'",
            "human_access_policy_consumer_check",
        ),
        (
            client,
            "0, NULL, NULL, '{}'",
            "human_access_policy_max_ttl_check",
        ),
        (
            client,
            "301, NULL, NULL, '{}'",
            "human_access_policy_max_ttl_check",
        ),
        (
            origin,
            "31, NULL, NULL, '{}'",
            "human_access_policy_origin_max_ttl_check",
        ),
        (
            origin,
            "30, 3600, NULL, '{}'",
            "human_access_policy_refresh_native_only_check",
        ),
        (
            origin,
            "30, NULL, 60, '{}'",
            "human_access_policy_refresh_native_only_check",
        ),
        (
            client,
            "60, 0, NULL, '{}'",
            "human_access_policy_refresh_absolute_limit_seconds_check",
        ),
        (
            client,
            "60, 604801, NULL, '{}'",
            "human_access_policy_refresh_absolute_limit_seconds_check",
        ),
        (
            client,
            "60, NULL, 0, '{}'",
            "human_access_policy_refresh_idle_timeout_seconds_check",
        ),
        (
            client,
            "60, NULL, 86401, '{}'",
            "human_access_policy_refresh_idle_timeout_seconds_check",
        ),
        (
            client,
            "60, 3600, 3601, '{}'",
            "human_access_policy_refresh_idle_within_absolute_check",
        ),
        // A limit left empty stands for its default (12 h, 1 h).
        (
            client,
            "60, 3599, NULL, '{}'",
            "human_access_policy_refresh_idle_within_absolute_check",
        ),
        (
            client,
            "60, NULL, 43201, '{}'",
            "human_access_policy_refresh_idle_within_absolute_check",
        ),
        (
            client,
            "60, NULL, NULL, '[]'",
            "human_access_policy_required_authentication_check",
        ),
    ];
    for (consumer, rest, constraint) in cases {
        refused(&pool, &policy("hap_x", consumer, rest), "23514", constraint).await;
    }

    // Equality with the other limit's default is accepted.
    for rest in ["60, 3600, NULL, '{}'", "60, NULL, 43200, '{}'"] {
        let insert = policy("hap_eq", client, rest);
        run(&pool, &format!("BEGIN; {insert}; ROLLBACK")).await;
    }
    // The maxima are accepted, and either limit may be left to its default.
    run(&pool, &policy("hap_1", client, "300, 604800, 86400, '{}'")).await;
    run(&pool, &policy("hap_2", origin, "30, NULL, NULL, '{}'")).await;
    // One policy per consumer and audience.
    refused(
        &pool,
        &policy("hap_3", client, "60, NULL, 3600, '{}'"),
        "23505",
        "human_access_policy_client_audience_key",
    )
    .await;
    refused(
        &pool,
        &policy("hap_3", origin, "30, NULL, NULL, '{}'"),
        "23505",
        "human_access_policy_origin_audience_key",
    )
    .await;

    // The consumer and the audience are fixed; the rest moves by revision.
    for set in [
        "oauth_client_id = NULL, application_origin_id = 'org_a'",
        "resource_server_id = 'rs_2'",
        "tenant_id = 'ten_b'",
    ] {
        guarded(
            &pool,
            &format!("UPDATE human_access_policy SET {set}, revision = 2 WHERE id = 'hap_1'"),
        )
        .await;
    }
    guarded(
        &pool,
        "UPDATE human_access_policy SET status = 'disabled' WHERE id = 'hap_1'",
    )
    .await;
    run(
        &pool,
        "UPDATE human_access_policy SET status = 'disabled', max_ttl = 120, revision = 2 \
         WHERE id = 'hap_1'",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_client_keeps_its_selector_and_its_audiences() {
    let (db, pool) = setup().await;
    let client = |id: &str, client_id: &str, name: &str, display: &str, rules: &str| {
        format!(
            "INSERT INTO oauth_client (id, tenant_id, client_id, name, display_name, \
             redirect_rules, allowed_scopes, status) \
             VALUES ('{id}', 'ten_a', '{client_id}', '{name}', '{display}', '{rules}', \
             '[\"read\"]', 'enabled')"
        )
    };
    let cases = [
        (
            client("cli_x", "c a", "x", "X", "[]"),
            "23514",
            "oauth_client_client_id_no_space_check",
        ),
        (
            client("cli_x", "", "x", "X", "[]"),
            "23514",
            "oauth_client_client_id_check",
        ),
        (
            client("cli_x", "c-x", "x y", "X", "[]"),
            "23514",
            "oauth_client_name_no_space_check",
        ),
        (
            client("cli_x", "c-x", "x", "X\tY", "[]"),
            "23514",
            "oauth_client_display_name_no_control_check",
        ),
        (
            client("cli_x", "c-x", "x", "X", "{}"),
            "23514",
            "oauth_client_redirect_rules_check",
        ),
        // The selector is global, the name tenant-local.
        (
            client("cli_x", "c-b", "x", "X", "[]"),
            "23505",
            "oauth_client_client_id_key",
        ),
        (
            client("cli_x", "c-x", "cli", "X", "[]"),
            "23505",
            "oauth_client_tenant_id_name_key",
        ),
    ];
    for (sql, code, constraint) in &cases {
        refused(&pool, sql, code, constraint).await;
    }
    // A display name may hold spaces; another tenant may reuse the name.
    run(&pool, &client("cli_x", "c-x", "x", "CLI X", "[]")).await;
    run(
        &pool,
        "INSERT INTO oauth_client (id, tenant_id, client_id, name, display_name, \
         redirect_rules, allowed_scopes, status) \
         VALUES ('cli_y', 'ten_b', 'c-y', 'x', 'Y', '[]', '[]', 'enabled')",
    )
    .await;

    for set in ["client_id = 'c-z'", "tenant_id = 'ten_b'", "id = 'cli_z'"] {
        guarded(
            &pool,
            &format!("UPDATE oauth_client SET {set}, revision = 2 WHERE id = 'cli_a'"),
        )
        .await;
    }
    run(
        &pool,
        "UPDATE oauth_client SET display_name = 'CLI', revision = 2 WHERE id = 'cli_a'",
    )
    .await;
    // An audience row is fixed whole.
    guarded(
        &pool,
        "UPDATE oauth_client_resource_server SET resource_server_id = 'rs_2' \
         WHERE oauth_client_id = 'cli_a'",
    )
    .await;
    refused(
        &pool,
        "INSERT INTO oauth_client_resource_server VALUES ('cli_a', 'ten_a', 'rs_1')",
        "23505",
        "oauth_client_resource_server_pkey",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_counters_never_go_back() {
    let (db, pool) = setup().await;
    run(
        &pool,
        "UPDATE human_provider SET auth_epoch = 3, credential_revision = 2, revision = 2 \
         WHERE id = 'hp_a'",
    )
    .await;
    for set in [
        "auth_epoch = 2",
        "credential_revision = 1",
        "auth_epoch = 0",
    ] {
        guarded(
            &pool,
            &format!("UPDATE human_provider SET {set}, revision = 3 WHERE id = 'hp_a'"),
        )
        .await;
    }
    // An unchanged counter is accepted: only its own writer advances it.
    run(
        &pool,
        "UPDATE human_provider SET status = 'enabled', revision = 3 WHERE id = 'hp_a'",
    )
    .await;
    for set in ["id = 'hp_z'", "tenant_id = 'ten_b'"] {
        guarded(
            &pool,
            // A correct revision step, so only the immutability guard refuses.
            &format!("UPDATE human_provider SET {set}, revision = revision + 1 WHERE id = 'hp_a2'"),
        )
        .await;
    }

    run(
        &pool,
        "UPDATE tenant_login_state SET auth_generation = 5, revision = 2 WHERE tenant_id = 'ten_a'",
    )
    .await;
    guarded(
        &pool,
        "UPDATE tenant_login_state SET auth_generation = 4, revision = 3 WHERE tenant_id = 'ten_a'",
    )
    .await;
    guarded(
        &pool,
        "UPDATE tenant_login_state SET tenant_id = 'ten_b', revision = 3 \
         WHERE tenant_id = 'ten_a'",
    )
    .await;
    guarded(
        &pool,
        "UPDATE tenant_login_state SET enrollment_hold = true WHERE tenant_id = 'ten_a'",
    )
    .await;
    refused(
        &pool,
        "INSERT INTO tenant_login_state (tenant_id) VALUES ('ten_a')",
        "23505",
        "tenant_login_state_pkey",
    )
    .await;
    // A tenant may have a login state with no active provider.
    run(
        &pool,
        "INSERT INTO tenant_login_state (tenant_id) VALUES ('ten_b')",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_authentication_is_fixed_but_for_one_revocation() {
    let (db, pool) = setup().await;
    refused(
        &pool,
        "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
         provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
         expires_at) VALUES ('ha_x', 'ten_a', 'hum_a', 'hp_a', 1, 1, \
         '2027-01-01T00:00:00Z', '{}', '2027-01-01T00:00:00Z')",
        "23514",
        "human_authentication_validity_check",
    )
    .await;
    refused(
        &pool,
        "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
         provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
         expires_at) VALUES ('ha_x', 'ten_a', 'hum_a', 'hp_a', 0, 1, \
         '2027-01-01T00:00:00Z', '{}', '2027-01-01T01:00:00Z')",
        "23514",
        "human_authentication_provider_auth_epoch_check",
    )
    .await;
    refused(
        &pool,
        "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
         provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
         expires_at) VALUES ('ha_x', 'ten_a', 'hum_a', 'hp_a', 1, 1, \
         '2027-01-01T00:00:00Z', '[]', '2027-01-01T01:00:00Z')",
        "23514",
        "human_authentication_verified_auth_context_check",
    )
    .await;

    for set in [
        "auth_time = auth_time - interval '1 minute'",
        "expires_at = expires_at + interval '1 hour'",
        "provider_auth_epoch = 2",
        "tenant_auth_generation = 2",
        "verified_auth_context = '{\"acr\": \"x\"}'",
        "principal_id = 'hum_b'",
        "provider_id = 'hp_a2'",
        "tenant_id = 'ten_b'",
        "id = 'ha_z'",
    ] {
        guarded(
            &pool,
            &format!("UPDATE human_authentication SET {set} WHERE id = 'ha_a'"),
        )
        .await;
    }
    run(
        &pool,
        "UPDATE human_authentication SET revoked_at = '2027-01-01T00:30:00Z' WHERE id = 'ha_a'",
    )
    .await;
    for set in ["revoked_at = NULL", "revoked_at = '2027-01-01T00:40:00Z'"] {
        guarded(
            &pool,
            &format!("UPDATE human_authentication SET {set} WHERE id = 'ha_a'"),
        )
        .await;
    }
    // Setting it again to the same time changes nothing and is accepted.
    run(
        &pool,
        "UPDATE human_authentication SET revoked_at = '2027-01-01T00:30:00Z' WHERE id = 'ha_a'",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_active_provider_cannot_be_disabled() {
    let (db, pool) = setup().await;
    refused(
        &pool,
        "UPDATE human_provider SET status = 'disabled', revision = 2 WHERE id = 'hp_a'",
        "23514",
        "human_provider_active_enabled",
    )
    .await;
    // Another provider of the tenant, and the active one's other columns.
    run(
        &pool,
        "UPDATE human_provider SET status = 'disabled', revision = 2 WHERE id = 'hp_a2'",
    )
    .await;
    run(
        &pool,
        "UPDATE human_provider SET metadata = '{\"a\": 1}', revision = 2 WHERE id = 'hp_a'",
    )
    .await;
    // A provider of a tenant without a login state.
    run(
        &pool,
        "UPDATE human_provider SET status = 'disabled', revision = 2 WHERE id = 'hp_b'",
    )
    .await;
    // Once the pointer moves away, the former active provider can be
    // disabled.
    run(
        &pool,
        "UPDATE tenant_login_state SET active_provider_id = NULL, revision = 2 \
         WHERE tenant_id = 'ten_a'",
    )
    .await;
    run(
        &pool,
        "UPDATE human_provider SET status = 'disabled', revision = 3 WHERE id = 'hp_a'",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_row_is_ever_deleted() {
    let (db, pool) = setup().await;
    run(
        &pool,
        &policy("hap_1", "'cli_a', NULL", "60, NULL, NULL, '{}'"),
    )
    .await;
    for table in [
        "application_origin",
        "oauth_client",
        "human_access_policy",
        "human_provider",
        "tenant_login_state",
        "human_authentication",
    ] {
        guarded(&pool, &format!("DELETE FROM {table}")).await;
    }
    // A table no foreign key references reaches its TRUNCATE guard;
    // PostgreSQL refuses to truncate a referenced one before any trigger
    // (`human_authentication` is referenced by `0015`'s `session`, and
    // `human_access_policy` by `0016`'s codes and refresh families).
    for table in ["oauth_client_resource_server", "tenant_login_state"] {
        guarded(&pool, &format!("TRUNCATE {table}")).await;
    }
    db.drop([pool]).await;
}
