//! The `persistence::human` repositories against a real PostgreSQL server:
//! round trips, tenant scoping, compare-and-set, the typed refusals, the
//! live read of an authentication (revocation, expiry, the provider's
//! `auth_epoch` and the tenant's `auth_generation`), the one-time consume
//! of a browser flow, the live read, touch and revocation of a session, the
//! native request's callback, approval and denial, the one-time code, the
//! refresh family's rotation, retry, narrowing and revocation, the races of
//! those one-time writes, and the writers as the runtime role. The schema
//! itself is `schema_human_anchors.rs`'s, `schema_human_browser_state.rs`'s
//! and `schema_human_native_state.rs`'s.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL`, a URL for a role that may
//! create databases; each test creates and drops its own database. They are
//! `#[ignore]`d, so runs without a database report them as ignored.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::time::{Duration, SystemTime};

use common::TestDb;
use serde_json::json;
use skyoauth_service::persistence::{
    self, PgPool,
    human::{
        self, CliRefreshCredential, CliRefreshFamily, CliRefreshRotation, ConfirmationStatus,
        FlowKind, HumanAuthentication, KeyedDigest, NewApplicationOrigin, NewBrowserFlowBinding,
        NewCliRefreshFamily, NewHumanAccessPolicy, NewHumanAuthentication, NewHumanProvider,
        NewOAuthAuthorizationCode, NewOAuthAuthorizationRequest, NewOAuthClient,
        NewOidcTransaction, NewRefreshRetryReceipt, NewSession, OAuthAuthorizationCode,
        OAuthAuthorizationRequest, OpaqueBytes, OriginSecurity, OriginSecurityTarget,
        PolicyConsumer, RefreshRetryReceipt, RetryEnvelope, Session, test_support,
    },
    registry::{InvariantKind, JsonObject, RegistryError, Status},
};
use sqlx::{AssertSqlSafe, Connection, PgConnection};

/// Two tenants with a human principal and an enabled assignment of `rs_1`
/// each; `ten_a` also has a disabled assignment of `rs_2`.
const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled'), ('ten_b', 'b', 'ns_b', 'enabled');
    INSERT INTO principal VALUES
        ('hum_a', 'ten_a', 'human', 'alice', 'enabled'),
        ('hum_b', 'ten_b', 'human', 'bob', 'enabled');
    INSERT INTO resource_server VALUES
        ('rs_1', 'api-1', 'API 1', '["wif"]', '["read"]', '[]', 'enabled'),
        ('rs_2', 'api-2', 'API 2', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO audience_tenant_assignment VALUES
        ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read"]', '[]', 'enabled'),
        ('ata_2', 'rs_2', 'ten_a', '["wif"]', '["read"]', '[]', 'disabled'),
        ('ata_3', 'rs_1', 'ten_b', '["wif"]', '["read"]', '[]', 'enabled');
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

fn object(value: serde_json::Value) -> JsonObject {
    match value {
        serde_json::Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

fn origin(id: &str, tenant: &str, canonical: &str) -> NewApplicationOrigin {
    NewApplicationOrigin {
        id: id.into(),
        tenant_id: tenant.into(),
        canonical_origin: canonical.into(),
    }
}

fn client(id: &str, tenant: &str, client_id: &str, audiences: &[&str]) -> NewOAuthClient {
    NewOAuthClient {
        id: id.into(),
        tenant_id: tenant.into(),
        client_id: client_id.into(),
        name: format!("name-{id}"),
        display_name: format!("Client {id}"),
        redirect_rules: vec![json!({"host": "127.0.0.1", "path": "/callback"})],
        resource_server_ids: audiences.iter().map(|a| (*a).into()).collect(),
        allowed_scopes: vec!["read".into()],
        status: Status::Enabled,
    }
}

fn policy(
    id: &str,
    tenant: &str,
    audience: &str,
    consumer: PolicyConsumer,
) -> NewHumanAccessPolicy {
    NewHumanAccessPolicy {
        id: id.into(),
        tenant_id: tenant.into(),
        resource_server_id: audience.into(),
        consumer,
        allowed_scopes: vec!["read".into()],
        max_ttl: 30,
        required_authentication: object(json!({"acr": "mfa"})),
        refresh_absolute_limit_seconds: None,
        refresh_idle_timeout_seconds: None,
        status: Status::Enabled,
    }
}

fn provider(id: &str, tenant: &str) -> NewHumanProvider {
    NewHumanProvider {
        id: id.into(),
        tenant_id: tenant.into(),
        name: format!("idp-{id}"),
        issuer: "https://idp.example".into(),
        upstream_client_id: format!("upstream-{id}"),
        client_auth_method: "client_secret_basic".into(),
        credential_ref: format!("{tenant}/{id}"),
        metadata: object(json!({"authorization_endpoint": "https://idp.example/authorize"})),
        app_callback_config: JsonObject::new(),
        native_callback_uri: "/oauth/callback".into(),
        status: Status::Enabled,
    }
}

/// An authentication of `hum_a` with `hp_a` at epoch and generation 1,
/// made a minute ago and expiring in an hour.
fn authentication(id: &str) -> NewHumanAuthentication {
    let now = SystemTime::now();
    NewHumanAuthentication {
        id: id.into(),
        tenant_id: "ten_a".into(),
        principal_id: "hum_a".into(),
        provider_id: "hp_a".into(),
        provider_auth_epoch: 1,
        tenant_auth_generation: 1,
        auth_time: now - Duration::from_secs(60),
        verified_auth_context: object(json!({"amr": ["pwd", "otp"]})),
        expires_at: now + Duration::from_secs(3600),
    }
}

/// The time a stored row holds: microseconds.
fn truncated(time: SystemTime) -> SystemTime {
    let since = time.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    SystemTime::UNIX_EPOCH + Duration::from_micros(since.as_micros().try_into().unwrap())
}

/// Whether an error is the expected refusal.
type Expected = Box<dyn Fn(&RegistryError) -> bool>;

fn invariant(kind: InvariantKind, constraint: &'static str) -> impl Fn(&RegistryError) -> bool {
    move |err| {
        matches!(
            err,
            RegistryError::Invariant { kind: k, constraint: Some(c) } if *k == kind && *c == constraint
        )
    }
}

/// Seeds `hp_a` as the active provider of `ten_a` (the login-state writer
/// is the later provider transition, so the owner inserts it here).
async fn activate(pool: &PgPool) {
    test_support::create_human_provider(pool, &provider("hp_a", "ten_a"))
        .await
        .unwrap();
    run(
        pool,
        "INSERT INTO tenant_login_state (tenant_id, active_provider_id) VALUES ('ten_a', 'hp_a')",
    )
    .await;
}

/// A keyed hash under key version `version`: 32 bytes of `byte`.
fn digest(version: &str, byte: u8) -> KeyedDigest {
    KeyedDigest {
        version: version.into(),
        bytes: vec![byte; 32],
    }
}

/// A ten-minute binding of `ten_a` under key version `k1`: an app binding
/// on `org_a` or a native one on the issuer origin.
fn binding(byte: u8, flow_kind: FlowKind) -> NewBrowserFlowBinding {
    let (canonical_origin, application_origin_id) = match flow_kind {
        FlowKind::App => ("https://a.example", Some("org_a".into())),
        FlowKind::Native => ("https://issuer.example", None),
    };
    NewBrowserFlowBinding {
        id_hash: digest("k1", byte),
        tenant_id: "ten_a".into(),
        flow_kind,
        canonical_origin: canonical_origin.into(),
        application_origin_id,
        lifetime: Duration::from_secs(600),
    }
}

/// A ten-minute transaction of `ten_a` with `hp_a` at epoch and generation
/// 1, on the binding of the same kind hashed to `flow`.
fn transaction(state: u8, flow: u8, flow_kind: FlowKind) -> NewOidcTransaction {
    let (application_origin_id, native_request_id) = match flow_kind {
        FlowKind::App => (Some("org_a".into()), None),
        FlowKind::Native => (None, Some("nar_1".into())),
    };
    NewOidcTransaction {
        state_hash: digest("k1", state),
        tenant_id: "ten_a".into(),
        flow_kind,
        browser_flow_hash: digest("k1", flow),
        provider_id: "hp_a".into(),
        provider_auth_epoch: 1,
        tenant_auth_generation: 1,
        expected_issuer: "https://idp.example".into(),
        expected_callback_uri: "https://a.example/oauth/callback".into(),
        application_origin_id,
        nonce_hash: digest("k1", state.wrapping_add(100)),
        protected_pkce_context: OpaqueBytes(vec![7; 48]),
        pkce_context_key_ref: "pkce-key-1".into(),
        validated_return_path: Some("/home".into()),
        native_request_id,
        lifetime: Duration::from_secs(600),
    }
}

/// A session of `hum_a` on `org_a` through `ha_1`, with an hour's idle
/// timeout and a day's absolute lifetime.
fn session(internal_ref: &str, byte: u8) -> NewSession {
    NewSession {
        internal_ref: internal_ref.into(),
        id_hash: digest("k1", byte),
        tenant_id: "ten_a".into(),
        application_origin_id: "org_a".into(),
        principal_id: "hum_a".into(),
        human_authentication_id: "ha_1".into(),
        provider_id: "hp_a".into(),
        upstream_sub: "sub-alice".into(),
        upstream_sid: Some("sid-1".into()),
        idle_timeout_seconds: 3600,
        absolute_lifetime: Duration::from_secs(86_400),
        csrf_verifier: OpaqueBytes(vec![9; 32]),
    }
}

/// [`activate`], the origin `org_a` and the authentication `ha_1`.
async fn browser(pool: &PgPool) {
    activate(pool).await;
    test_support::create_application_origin(pool, &origin("org_a", "ten_a", "https://a.example"))
        .await
        .unwrap();
    test_support::create_human_authentication(pool, &authentication("ha_1"))
        .await
        .unwrap();
}

/// The loopback redirect of the native requests.
const REDIRECT: &str = "http://127.0.0.1:8123/callback";
/// The S256 challenge of the native requests (RFC 7636's example).
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A ten-minute native request `id` of `ten_a` by `cli_a` for `rs_1` with
/// `hp_a` at epoch and generation 1, its handle hashed to `handle`, on the
/// native binding hashed to `flow`, all under `k1`.
fn request(id: &str, handle: u8, flow: u8) -> NewOAuthAuthorizationRequest {
    NewOAuthAuthorizationRequest {
        id: id.into(),
        id_hash: digest("k1", handle),
        tenant_id: "ten_a".into(),
        oauth_client_id: "cli_a".into(),
        browser_flow_hash: digest("k1", flow),
        provider_id: "hp_a".into(),
        provider_auth_epoch: 1,
        tenant_auth_generation: 1,
        redirect_uri: REDIRECT.into(),
        pkce_challenge: CHALLENGE.into(),
        resource_server_id: "rs_1".into(),
        scopes: vec!["read".into()],
        protected_client_state: OpaqueBytes(vec![5; 24]),
        client_state_key_ref: "state-key-1".into(),
        request_digest: OpaqueBytes(vec![6; 32]),
        csrf_verifier: OpaqueBytes(vec![8; 32]),
        lifetime: Duration::from_secs(600),
    }
}

/// The digest every native request of these tests carries.
fn request_digest() -> OpaqueBytes {
    OpaqueBytes(vec![6; 32])
}

/// A one-minute code hashed to `byte` under `k1`.
fn code(byte: u8) -> NewOAuthAuthorizationCode {
    NewOAuthAuthorizationCode {
        code_hash: digest("k1", byte),
        lifetime: Duration::from_secs(60),
    }
}

/// [`browser`], the client `cli_a` of `rs_1` and its policy `hap_1`.
async fn native(pool: &PgPool) {
    browser(pool).await;
    test_support::create_oauth_client(pool, &client("cli_a", "ten_a", "c-a", &["rs_1"]))
        .await
        .unwrap();
    test_support::create_human_access_policy(
        pool,
        &policy(
            "hap_1",
            "ten_a",
            "rs_1",
            PolicyConsumer::OAuthClient("cli_a".into()),
        ),
    )
    .await
    .unwrap();
}

/// The inactive provider `hp_a2` of `ten_a`.
async fn second_provider(pool: &PgPool) {
    let mut other = provider("hp_a2", "ten_a");
    other.issuer = "https://idp2.example".into();
    test_support::create_human_provider(pool, &other)
        .await
        .unwrap();
}

/// Makes `to` the active provider of `ten_a`, its epoch and generation
/// unchanged.
async fn switch(pool: &PgPool, to: &str) {
    run(
        pool,
        &format!(
            "UPDATE tenant_login_state SET active_provider_id = '{to}', revision = revision + 1 \
             WHERE tenant_id = 'ten_a'"
        ),
    )
    .await;
}

/// A live authentication `id` of `hum_a` with `hp_a`, through the writer.
async fn live_authentication(pool: &PgPool, id: &str) {
    test_support::create_human_authentication(pool, &authentication(id))
        .await
        .unwrap();
}

/// Inserts, as the owner, an authentication `id` of `hum_a` with `hp_a` at
/// `epoch` and `generation`, made two hours ago and expiring at `expires`
/// (SQL): states the writer refuses to create.
async fn raw_authentication(pool: &PgPool, id: &str, epoch: i64, generation: i64, expires: &str) {
    run(
        pool,
        &format!(
            "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
             provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
             expires_at) VALUES ('{id}', 'ten_a', 'hum_a', 'hp_a', {epoch}, {generation}, \
             now() - interval '2 hours', '{{}}', {expires})"
        ),
    )
    .await;
}

/// The authentications the dead-state cases use: `ha_e2` at epoch 2 and
/// `ha_g2` at generation 2 (the provider and the tenant are at 1), `ha_old`
/// expired, and `ha_r` revoked.
async fn dead_authentications(pool: &PgPool) {
    let hour = "now() + interval '1 hour'";
    raw_authentication(pool, "ha_e2", 2, 1, hour).await;
    raw_authentication(pool, "ha_g2", 1, 2, hour).await;
    raw_authentication(pool, "ha_old", 1, 1, "now() - interval '1 second'").await;
    live_authentication(pool, "ha_r").await;
    test_support::revoke_human_authentication(pool, "ten_a", "ha_r")
        .await
        .unwrap();
}

/// Native bindings hashed to `flow` and `rotated`, a request `id` on the
/// first, its handle hashed to `handle`, and its callback through `ha_1`,
/// which rotates it to the second.
async fn authenticated(
    pool: &PgPool,
    id: &str,
    handle: u8,
    flow: u8,
    rotated: u8,
) -> OAuthAuthorizationRequest {
    for byte in [flow, rotated] {
        test_support::create_browser_flow_binding(pool, &binding(byte, FlowKind::Native))
            .await
            .unwrap();
    }
    test_support::create_authorization_request(pool, &request(id, handle, flow))
        .await
        .unwrap();
    test_support::authenticate_authorization_request(
        pool,
        "ten_a",
        id,
        "hum_a",
        "ha_1",
        &digest("k1", rotated),
    )
    .await
    .unwrap()
    .expect("authenticated")
}

/// An authenticated native request of `ten_a` inserted as the owner with
/// its own native binding, for the states the writers never produce; the
/// defaults are live.
struct RawRequest {
    id: &'static str,
    handle: u8,
    flow: u8,
    client: &'static str,
    authentication: &'static str,
    epoch: i64,
    generation: i64,
    binding_expires: &'static str,
    expires: &'static str,
}

impl RawRequest {
    /// The request `id` by `cli_a` through `ha_1` at epoch and generation
    /// 1, its handle hashed to `handle`, on a fresh native binding hashed to
    /// `flow`, expiring in nine minutes.
    fn new(id: &'static str, handle: u8, flow: u8) -> Self {
        Self {
            id,
            handle,
            flow,
            client: "cli_a",
            authentication: "ha_1",
            epoch: 1,
            generation: 1,
            binding_expires: "now() + interval '10 minutes'",
            expires: "now() + interval '9 minutes'",
        }
    }

    async fn insert(&self, pool: &PgPool) {
        let Self {
            id,
            handle,
            flow,
            client,
            authentication,
            epoch,
            generation,
            binding_expires,
            expires,
        } = self;
        run(
            pool,
            &format!(
                "INSERT INTO browser_flow_binding (id_hash, hash_key_version, tenant_id, \
                 flow_kind, canonical_origin, created_at, expires_at) VALUES \
                 (decode(repeat('{flow:02x}', 32), 'hex'), 'k1', 'ten_a', 'native', \
                 'https://issuer.example', ({binding_expires}) - interval '10 minutes', \
                 {binding_expires}); \
                 INSERT INTO oauth_authorization_request (id, id_hash, hash_key_version, \
                 tenant_id, oauth_client_id, browser_flow_hash, principal_id, \
                 human_authentication_id, provider_id, provider_auth_epoch, \
                 tenant_auth_generation, redirect_uri, pkce_challenge, pkce_method, \
                 resource_server_id, scopes, protected_client_state, client_state_key_ref, \
                 request_digest, csrf_verifier, confirmation_status, created_at, expires_at) \
                 VALUES ('{id}', decode(repeat('{handle:02x}', 32), 'hex'), 'k1', 'ten_a', \
                 '{client}', decode(repeat('{flow:02x}', 32), 'hex'), 'hum_a', \
                 '{authentication}', 'hp_a', {epoch}, {generation}, '{REDIRECT}', \
                 '{CHALLENGE}', 'S256', 'rs_1', '[\"read\"]', decode(repeat('05', 24), 'hex'), \
                 'state-key-1', decode(repeat('06', 32), 'hex'), \
                 decode(repeat('08', 32), 'hex'), 'authenticated', \
                 ({expires}) - interval '10 minutes', {expires})"
            ),
        )
        .await;
    }
}

/// Approves, as the owner, the request `request` and inserts its code
/// hashed to `byte` with the policy `hap_1`, copying the request's fields,
/// issued at `issued` and expiring at `expires` (SQL).
async fn raw_code(pool: &PgPool, request: &str, byte: u8, issued: &str, expires: &str) {
    run(
        pool,
        &format!(
            "UPDATE oauth_authorization_request SET confirmation_status = 'approved', \
             approved_at = now(), consumed_at = now() WHERE id = '{request}'; \
             INSERT INTO oauth_authorization_code (code_hash, hash_key_version, tenant_id, \
             request_id, oauth_client_id, principal_id, human_authentication_id, redirect_uri, \
             pkce_challenge, pkce_method, resource_server_id, scopes, human_access_policy_id, \
             human_access_policy_revision, issued_at, expires_at) \
             SELECT decode(repeat('{byte:02x}', 32), 'hex'), 'k1', tenant_id, id, \
             oauth_client_id, principal_id, human_authentication_id, redirect_uri, \
             pkce_challenge, pkce_method, resource_server_id, scopes, 'hap_1', 1, {issued}, \
             {expires} FROM oauth_authorization_request WHERE id = '{request}'"
        ),
    )
    .await;
}

/// A family `id` of `cli_a` and `rs_1` through `authentication` with the
/// approved scopes `read` and `write`, twelve hours and an hour idle, and
/// its first credential `<id>_1` hashed to `token`.
fn family(id: &str, authentication: &str, token: u8) -> NewCliRefreshFamily {
    NewCliRefreshFamily {
        id: id.into(),
        tenant_id: "ten_a".into(),
        oauth_client_id: "cli_a".into(),
        principal_id: "hum_a".into(),
        human_authentication_id: authentication.into(),
        resource_server_id: "rs_1".into(),
        approved_scopes: vec!["read".into(), "write".into()],
        human_access_policy_revision: 1,
        absolute_lifetime: Duration::from_secs(12 * 3600),
        idle_timeout_seconds: 3600,
        credential_id: format!("{id}_1"),
        token_hash: digest("k1", token),
    }
}

/// A plain rotation by `cli_a` of the credential hashed to `token` to the
/// successor `successor_id` hashed to `successor`, with the scope `read`.
fn rotation(token: u8, successor_id: &str, successor: u8) -> CliRefreshRotation {
    CliRefreshRotation {
        tenant_id: "ten_a".into(),
        oauth_client_id: "cli_a".into(),
        token_hash: digest("k1", token),
        scopes: vec!["read".into()],
        successor_id: successor_id.into(),
        successor_token_hash: digest("k1", successor),
        retry: None,
    }
}

/// A retry receipt of the request ID hashed to `byte` and the payload
/// hashed to `byte + 1`, at the policy revision 1, with its envelope.
fn receipt(byte: u8) -> NewRefreshRetryReceipt {
    NewRefreshRetryReceipt {
        request_id_hash: digest("k1", byte),
        payload_hash: digest("k1", byte + 1),
        policy_revision: 1,
        envelope: RetryEnvelope {
            encrypted_response: OpaqueBytes(vec![3; 64]),
            encryption_key_ref: "retry-key-1".into(),
        },
    }
}

/// Inserts, as the owner, a family `id` of `cli_a` and `rs_1` through
/// `authentication`, created two hours ago, ending in an hour, idle until
/// `idle` (SQL) and at generation `generation`; and its credential of
/// generation 1 `<id>_1` hashed to `token`, issued two hours ago and
/// expiring at `expires` (SQL), with the columns `extra` set to `values`
/// (each a list that starts with a comma, or empty).
async fn raw_family(
    pool: &PgPool,
    (id, authentication, idle, generation): (&str, &str, &str, i64),
    (token, expires, extra, values): (u8, &str, &str, &str),
) {
    run(
        pool,
        &format!(
            "INSERT INTO cli_refresh_family (id, tenant_id, oauth_client_id, principal_id, \
             human_authentication_id, resource_server_id, approved_scopes, created_at, \
             absolute_expires_at, idle_timeout_seconds, idle_expires_at, current_generation) \
             VALUES ('{id}', 'ten_a', 'cli_a', 'hum_a', '{authentication}', 'rs_1', \
             '[\"read\", \"write\"]', now() - interval '2 hours', now() + interval '1 hour', \
             3600, {idle}, {generation}); \
             INSERT INTO cli_refresh_credential (id, token_hash, hash_key_version, tenant_id, \
             family_id, generation, scopes, issued_at, expires_at{extra}) VALUES \
             ('{id}_1', decode(repeat('{token:02x}', 32), 'hex'), 'k1', 'ten_a', '{id}', 1, \
             '[\"read\"]', now() - interval '2 hours', {expires}{values})"
        ),
    )
    .await;
}

/// The receipt columns for [`raw_family`].
const RECEIPT_COLUMNS: &str = ", consumed_at, retry_request_id_hash, retry_payload_hash, \
     retry_until, retry_successor_generation, retry_policy_revision, encrypted_retry_response, \
     retry_encryption_key_ref";

/// The values of a receipt of [`receipt`]`(0x50)` for [`raw_family`]:
/// consumed at `consumed`, retried until `until` (SQL), for generation 2 at
/// the policy revision 1, with its envelope or without.
fn raw_receipt(consumed: &str, until: &str, envelope: bool) -> String {
    let (response, key_ref) = if envelope {
        ("decode(repeat('03', 64), 'hex')", "'retry-key-1'")
    } else {
        ("NULL", "NULL")
    };
    format!(
        ", {consumed}, decode(repeat('50', 32), 'hex'), decode(repeat('51', 32), 'hex'), \
         {until}, 2, 1, {response}, {key_ref}"
    )
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_origin_is_enrolled_disabled_and_changes_by_security_revision() {
    let (db, pool) = setup().await;
    let created = test_support::create_application_origin(
        &pool,
        &origin("org_a", "ten_a", "https://app.example"),
    )
    .await
    .unwrap();
    assert_eq!(created.security, OriginSecurity::NotEnrolled);
    assert_eq!(created.security_revision, 1);
    assert_eq!(
        human::get_application_origin(&pool, "ten_a", "org_a")
            .await
            .unwrap(),
        created
    );
    assert_eq!(
        human::get_application_origin_by_canonical_origin(&pool, "https://app.example")
            .await
            .unwrap(),
        created
    );
    assert!(matches!(
        human::get_application_origin(&pool, "ten_b", "org_a").await,
        Err(RegistryError::NotFound)
    ));
    assert!(matches!(
        human::get_application_origin_by_canonical_origin(&pool, "https://APP.example").await,
        Err(RegistryError::NotFound)
    ));

    // Another tenant cannot claim the host.
    let err = test_support::create_application_origin(
        &pool,
        &origin("org_b", "ten_b", "https://app.example"),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            RegistryError::AlreadyExists {
                constraint: "application_origin_canonical_origin_key"
            }
        ),
        "{err:?}"
    );
    let err = test_support::create_application_origin(
        &pool,
        &origin("org_b", "ten_b", "https://app.example/path"),
    )
    .await
    .unwrap_err();
    assert!(
        invariant(
            InvariantKind::Check,
            "application_origin_canonical_origin_https_check"
        )(&err),
        "{err:?}"
    );

    let enabled = test_support::update_application_origin_security(
        &pool,
        "ten_a",
        "org_a",
        1,
        OriginSecurityTarget::Enabled,
    )
    .await
    .unwrap();
    assert_eq!(enabled.security, OriginSecurity::Enabled);
    assert_eq!(enabled.security_revision, 2);
    assert_eq!(enabled.created_at, created.created_at);
    // A stale revision, or another tenant, changes nothing.
    assert!(matches!(
        test_support::update_application_origin_security(
            &pool,
            "ten_a",
            "org_a",
            1,
            OriginSecurityTarget::Incident,
        )
        .await,
        Err(RegistryError::StaleRevision)
    ));
    assert!(matches!(
        test_support::update_application_origin_security(
            &pool,
            "ten_b",
            "org_a",
            2,
            OriginSecurityTarget::Incident,
        )
        .await,
        Err(RegistryError::NotFound)
    ));
    let incident = test_support::update_application_origin_security(
        &pool,
        "ten_a",
        "org_a",
        2,
        OriginSecurityTarget::Incident,
    )
    .await
    .unwrap();
    assert_eq!(incident.security, OriginSecurity::Incident);
    assert_eq!(incident.security_revision, 3);
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_client_is_written_with_its_audiences() {
    let (db, pool) = setup().await;
    let created =
        test_support::create_oauth_client(&pool, &client("cli_a", "ten_a", "c-a", &["rs_1"]))
            .await
            .unwrap();
    assert_eq!(created.resource_server_ids, ["rs_1"]);
    assert_eq!(created.revision, 1);
    assert_eq!(
        created.redirect_rules,
        client("cli_a", "ten_a", "c-a", &[]).redirect_rules
    );
    assert_eq!(
        human::get_oauth_client(&pool, "ten_a", "cli_a")
            .await
            .unwrap(),
        created
    );
    assert_eq!(
        human::get_oauth_client_by_client_id(&pool, "c-a")
            .await
            .unwrap(),
        created
    );
    assert!(matches!(
        human::get_oauth_client(&pool, "ten_b", "cli_a").await,
        Err(RegistryError::NotFound)
    ));
    // A client with no audience.
    let bare = test_support::create_oauth_client(&pool, &client("cli_b", "ten_b", "c-b", &[]))
        .await
        .unwrap();
    assert!(bare.resource_server_ids.is_empty());

    // The selector is global.
    let err = test_support::create_oauth_client(&pool, &client("cli_x", "ten_b", "c-a", &[]))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RegistryError::AlreadyExists {
                constraint: "oauth_client_client_id_key"
            }
        ),
        "{err:?}"
    );
    // An audience with a disabled assignment, or none: nothing is written.
    let err = test_support::create_oauth_client(
        &pool,
        &client("cli_x", "ten_a", "c-x", &["rs_1", "rs_2"]),
    )
    .await
    .unwrap_err();
    assert!(
        invariant(
            InvariantKind::AssignmentActive,
            "oauth_client_resource_server_assignment_active"
        )(&err),
        "{err:?}"
    );
    let err = test_support::create_oauth_client(&pool, &client("cli_x", "ten_b", "c-x", &["rs_2"]))
        .await
        .unwrap_err();
    assert!(
        invariant(
            InvariantKind::ForeignKey,
            "oauth_client_resource_server_assignment_fkey"
        )(&err),
        "{err:?}"
    );
    assert!(matches!(
        human::get_oauth_client_by_client_id(&pool, "c-x").await,
        Err(RegistryError::NotFound)
    ));

    let disabled =
        test_support::update_oauth_client_status(&pool, "ten_a", "cli_a", 1, Status::Disabled)
            .await
            .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    assert_eq!(disabled.revision, 2);
    assert_eq!(disabled.resource_server_ids, ["rs_1"]);
    assert!(matches!(
        test_support::update_oauth_client_status(&pool, "ten_a", "cli_a", 1, Status::Enabled).await,
        Err(RegistryError::StaleRevision)
    ));
    assert!(matches!(
        test_support::update_oauth_client_status(&pool, "ten_b", "cli_a", 2, Status::Enabled).await,
        Err(RegistryError::NotFound)
    ));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_policy_names_one_consumer_of_its_tenant() {
    let (db, pool) = setup().await;
    test_support::create_oauth_client(&pool, &client("cli_a", "ten_a", "c-a", &["rs_1"]))
        .await
        .unwrap();
    test_support::create_application_origin(&pool, &origin("org_a", "ten_a", "https://a.example"))
        .await
        .unwrap();

    let mut native = policy(
        "hap_1",
        "ten_a",
        "rs_1",
        PolicyConsumer::OAuthClient("cli_a".into()),
    );
    native.max_ttl = 300;
    native.refresh_absolute_limit_seconds = Some(604_800);
    native.refresh_idle_timeout_seconds = Some(86_400);
    let created = test_support::create_human_access_policy(&pool, &native)
        .await
        .unwrap();
    assert_eq!(created.consumer, native.consumer);
    assert_eq!(created.refresh_absolute_limit_seconds, Some(604_800));
    assert_eq!(
        created.required_authentication,
        native.required_authentication
    );
    assert_eq!(
        human::get_human_access_policy(&pool, "ten_a", "hap_1")
            .await
            .unwrap(),
        created
    );
    assert!(matches!(
        human::get_human_access_policy(&pool, "ten_b", "hap_1").await,
        Err(RegistryError::NotFound)
    ));
    let browser = policy(
        "hap_2",
        "ten_a",
        "rs_1",
        PolicyConsumer::ApplicationOrigin("org_a".into()),
    );
    let created = test_support::create_human_access_policy(&pool, &browser)
        .await
        .unwrap();
    assert_eq!(created.consumer, browser.consumer);
    assert_eq!(created.refresh_idle_timeout_seconds, None);

    let mut refusals: Vec<(NewHumanAccessPolicy, Expected)> = Vec::new();
    let mut again = native.clone();
    again.id = "hap_x".into();
    refusals.push((
        again,
        Box::new(|err| {
            matches!(
                err,
                RegistryError::AlreadyExists {
                    constraint: "human_access_policy_client_audience_key"
                }
            )
        }),
    ));
    // A client of another tenant.
    refusals.push((
        policy(
            "hap_x",
            "ten_b",
            "rs_1",
            PolicyConsumer::OAuthClient("cli_a".into()),
        ),
        Box::new(invariant(
            InvariantKind::ForeignKey,
            "human_access_policy_client_id_fkey",
        )),
    ));
    refusals.push((
        policy(
            "hap_x",
            "ten_b",
            "rs_1",
            PolicyConsumer::ApplicationOrigin("org_a".into()),
        ),
        Box::new(invariant(
            InvariantKind::ForeignKey,
            "human_access_policy_origin_id_fkey",
        )),
    ));
    refusals.push((
        policy(
            "hap_x",
            "ten_a",
            "rs_2",
            PolicyConsumer::OAuthClient("cli_a".into()),
        ),
        Box::new(invariant(
            InvariantKind::AssignmentActive,
            "human_access_policy_assignment_active",
        )),
    ));
    let mut refresh = browser.clone();
    refresh.id = "hap_x".into();
    refresh.refresh_idle_timeout_seconds = Some(60);
    refusals.push((
        refresh,
        Box::new(invariant(
            InvariantKind::Check,
            "human_access_policy_refresh_native_only_check",
        )),
    ));
    let mut long = browser.clone();
    long.id = "hap_x".into();
    long.max_ttl = 31;
    refusals.push((
        long,
        Box::new(invariant(
            InvariantKind::Check,
            "human_access_policy_origin_max_ttl_check",
        )),
    ));
    let mut idle = native.clone();
    idle.id = "hap_x".into();
    idle.resource_server_id = "rs_x".into();
    idle.refresh_absolute_limit_seconds = Some(60);
    idle.refresh_idle_timeout_seconds = Some(61);
    refusals.push((
        idle,
        Box::new(invariant(
            InvariantKind::Check,
            "human_access_policy_refresh_idle_within_absolute_check",
        )),
    ));
    for (new, expected) in refusals {
        let err = test_support::create_human_access_policy(&pool, &new)
            .await
            .unwrap_err();
        assert!(expected(&err), "{new:?}: {err:?}");
    }

    let disabled = test_support::update_human_access_policy_status(
        &pool,
        "ten_a",
        "hap_1",
        1,
        Status::Disabled,
    )
    .await
    .unwrap();
    assert_eq!((disabled.status, disabled.revision), (Status::Disabled, 2));
    assert!(matches!(
        test_support::update_human_access_policy_status(
            &pool,
            "ten_a",
            "hap_1",
            1,
            Status::Enabled,
        )
        .await,
        Err(RegistryError::StaleRevision)
    ));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_active_provider_refuses_a_disable() {
    let (db, pool) = setup().await;
    activate(&pool).await;
    let other = test_support::create_human_provider(&pool, &provider("hp_a2", "ten_a"))
        .await
        .unwrap();
    assert_eq!((other.auth_epoch, other.credential_revision), (1, 1));
    assert_eq!(
        human::get_human_provider(&pool, "ten_a", "hp_a2")
            .await
            .unwrap(),
        other
    );
    assert!(matches!(
        human::get_human_provider(&pool, "ten_b", "hp_a2").await,
        Err(RegistryError::NotFound)
    ));
    let err = test_support::create_human_provider(&pool, &provider("hp_a2", "ten_b"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RegistryError::AlreadyExists {
                constraint: "human_provider_pkey"
            }
        ),
        "{err:?}"
    );

    let state = human::get_tenant_login_state(&pool, "ten_a").await.unwrap();
    assert_eq!(state.active_provider_id.as_deref(), Some("hp_a"));
    assert_eq!((state.auth_generation, state.enrollment_hold), (1, false));
    assert!(matches!(
        human::get_tenant_login_state(&pool, "ten_b").await,
        Err(RegistryError::NotFound)
    ));

    let err =
        test_support::update_human_provider_status(&pool, "ten_a", "hp_a", 1, Status::Disabled)
            .await
            .unwrap_err();
    assert!(
        invariant(InvariantKind::Check, "human_provider_active_enabled")(&err),
        "{err:?}"
    );
    let disabled =
        test_support::update_human_provider_status(&pool, "ten_a", "hp_a2", 1, Status::Disabled)
            .await
            .unwrap();
    assert_eq!((disabled.status, disabled.revision), (Status::Disabled, 2));
    assert!(matches!(
        test_support::update_human_provider_status(&pool, "ten_a", "hp_a2", 1, Status::Enabled)
            .await,
        Err(RegistryError::StaleRevision)
    ));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_live_authentication_is_read_for_a_decision() {
    let (db, pool) = setup().await;
    activate(&pool).await;

    let new = authentication("ha_1");
    let created = test_support::create_human_authentication(&pool, &new)
        .await
        .unwrap();
    assert_eq!(created.auth_time, truncated(new.auth_time));
    assert_eq!(created.expires_at, truncated(new.expires_at));
    assert_eq!(created.revoked_at, None);
    assert_eq!(created.verified_auth_context, new.verified_auth_context);
    let live = |id: &'static str| {
        let pool = pool.clone();
        async move {
            human::get_live_human_authentication(&pool, "ten_a", id)
                .await
                .unwrap()
        }
    };
    assert_eq!(live("ha_1").await, Some(created.clone()));
    assert_eq!(
        human::get_live_human_authentication(&pool, "ten_b", "ha_1")
            .await
            .unwrap(),
        None
    );
    assert_eq!(live("ha_missing").await, None);

    // Expired by the database's clock.
    let mut expired = authentication("ha_2");
    expired.auth_time = SystemTime::now() - Duration::from_secs(7200);
    expired.expires_at = SystemTime::now() - Duration::from_secs(1);
    test_support::create_human_authentication(&pool, &expired)
        .await
        .unwrap();
    assert_eq!(live("ha_2").await, None);
    assert!(
        human::get_human_authentication(&pool, "ten_a", "ha_2")
            .await
            .is_ok()
    );

    // Revoked: once, idempotently, and never live again.
    let revoked = test_support::revoke_human_authentication(&pool, "ten_a", "ha_1")
        .await
        .unwrap();
    let at = revoked.revoked_at.expect("revoked");
    assert_eq!(
        HumanAuthentication {
            revoked_at: None,
            ..revoked.clone()
        },
        created
    );
    let again = test_support::revoke_human_authentication(&pool, "ten_a", "ha_1")
        .await
        .unwrap();
    assert_eq!(again.revoked_at, Some(at));
    assert_eq!(live("ha_1").await, None);
    assert!(matches!(
        test_support::revoke_human_authentication(&pool, "ten_b", "ha_1").await,
        Err(RegistryError::NotFound)
    ));

    // A new provider epoch, then a new tenant generation, ends the rest.
    test_support::create_human_authentication(&pool, &authentication("ha_3"))
        .await
        .unwrap();
    assert!(live("ha_3").await.is_some());
    run(
        &pool,
        "UPDATE human_provider SET auth_epoch = 2, revision = revision + 1 WHERE id = 'hp_a'",
    )
    .await;
    assert_eq!(live("ha_3").await, None);
    // The old epoch can no longer be recorded.
    assert!(matches!(
        test_support::create_human_authentication(&pool, &authentication("ha_old")).await,
        Err(RegistryError::StaleRevision)
    ));
    let mut epoch_2 = authentication("ha_4");
    epoch_2.provider_auth_epoch = 2;
    test_support::create_human_authentication(&pool, &epoch_2)
        .await
        .unwrap();
    assert!(live("ha_4").await.is_some());
    // Another provider becomes active, no counter advancing: the row's
    // provider is inactive at the current generation, and not live.
    test_support::create_human_provider(&pool, &provider("hp_a2", "ten_a"))
        .await
        .unwrap();
    let pointer = |id: &str| {
        format!(
            "UPDATE tenant_login_state SET active_provider_id = '{id}', \
             revision = revision + 1 WHERE tenant_id = 'ten_a'"
        )
    };
    run(&pool, &pointer("hp_a2")).await;
    assert_eq!(live("ha_4").await, None);
    let mut inactive = authentication("ha_inactive");
    inactive.provider_auth_epoch = 2;
    assert!(matches!(
        test_support::create_human_authentication(&pool, &inactive).await,
        Err(RegistryError::StaleRevision)
    ));
    run(&pool, &pointer("hp_a")).await;
    assert!(live("ha_4").await.is_some());
    run(
        &pool,
        "UPDATE tenant_login_state SET auth_generation = 2, revision = revision + 1 \
         WHERE tenant_id = 'ten_a'",
    )
    .await;
    assert_eq!(live("ha_4").await, None);
    // A stale authentication is still read as stored.
    assert_eq!(
        human::get_human_authentication(&pool, "ten_a", "ha_4")
            .await
            .unwrap()
            .tenant_auth_generation,
        1
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_authentication_needs_a_human_and_a_provider_of_its_tenant() {
    let (db, pool) = setup().await;
    activate(&pool).await;
    test_support::create_human_provider(&pool, &provider("hp_b", "ten_b"))
        .await
        .unwrap();

    let mut other_principal = authentication("ha_x");
    other_principal.principal_id = "hum_b".into();
    let mut other_provider = authentication("ha_x");
    other_provider.provider_id = "hp_b".into();
    let mut backwards = authentication("ha_x");
    backwards.expires_at = backwards.auth_time;
    for (new, constraint, kind) in [
        (
            other_principal,
            "human_authentication_principal_id_fkey",
            InvariantKind::ForeignKey,
        ),
        (
            other_provider,
            "human_authentication_provider_id_fkey",
            InvariantKind::ForeignKey,
        ),
        (
            backwards,
            "human_authentication_validity_check",
            InvariantKind::Check,
        ),
    ] {
        let err = test_support::create_human_authentication(&pool, &new)
            .await
            .unwrap_err();
        assert!(invariant(kind, constraint)(&err), "{err:?}");
    }
    // Without a login state there is no active provider to record.
    let mut b = authentication("ha_b");
    b.tenant_id = "ten_b".into();
    b.principal_id = "hum_b".into();
    b.provider_id = "hp_b".into();
    assert!(matches!(
        test_support::create_human_authentication(&pool, &b).await,
        Err(RegistryError::StaleRevision)
    ));
    assert!(matches!(
        human::get_human_authentication(&pool, "ten_b", "ha_b").await,
        Err(RegistryError::NotFound)
    ));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stale_tenant_generation_refuses_a_new_authentication() {
    let (db, pool) = setup().await;
    activate(&pool).await;
    run(
        &pool,
        "UPDATE tenant_login_state SET auth_generation = 2, revision = revision + 1 \
         WHERE tenant_id = 'ten_a'",
    )
    .await;

    // `hp_a` is active at epoch 1, but the tenant is at generation 2.
    assert!(matches!(
        test_support::create_human_authentication(&pool, &authentication("ha_old")).await,
        Err(RegistryError::StaleRevision)
    ));
    assert!(matches!(
        human::get_human_authentication(&pool, "ten_a", "ha_old").await,
        Err(RegistryError::NotFound)
    ));
    let mut current = authentication("ha_new");
    current.tenant_auth_generation = 2;
    let created = test_support::create_human_authentication(&pool, &current)
        .await
        .unwrap();
    assert_eq!(
        (created.provider_auth_epoch, created.tenant_auth_generation),
        (1, 2)
    );
    assert!(
        human::get_live_human_authentication(&pool, "ten_a", "ha_new")
            .await
            .unwrap()
            .is_some()
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_transaction_is_consumed_once_with_its_binding() {
    let (db, pool) = setup().await;
    browser(&pool).await;

    let new_binding = binding(1, FlowKind::App);
    let stored = test_support::create_browser_flow_binding(&pool, &new_binding)
        .await
        .unwrap();
    assert_eq!(stored.id_hash, new_binding.id_hash);
    assert_eq!(stored.application_origin_id.as_deref(), Some("org_a"));
    assert_eq!(
        stored.expires_at.duration_since(stored.created_at).unwrap(),
        Duration::from_secs(600)
    );
    assert_eq!(stored.consumed_at, None);
    assert_eq!(
        human::get_browser_flow_binding(&pool, "ten_a", &new_binding.id_hash)
            .await
            .unwrap(),
        stored
    );
    assert!(matches!(
        human::get_browser_flow_binding(&pool, "ten_b", &new_binding.id_hash).await,
        Err(RegistryError::NotFound)
    ));
    // Another key version is another hash.
    assert!(matches!(
        human::get_browser_flow_binding(&pool, "ten_a", &digest("k2", 1)).await,
        Err(RegistryError::NotFound)
    ));
    // The bytes never show in a debug rendering.
    let shown = format!("{stored:?}");
    assert!(!shown.contains("[1, 1"), "{shown}");

    let new = transaction(10, 1, FlowKind::App);
    let created = test_support::create_oidc_transaction(&pool, &new)
        .await
        .unwrap();
    assert_eq!(created.state_hash, new.state_hash);
    assert_eq!(created.browser_flow_hash, new.browser_flow_hash);
    assert_eq!(created.nonce_hash, new.nonce_hash);
    assert_eq!(created.protected_pkce_context, new.protected_pkce_context);
    assert_eq!(created.validated_return_path.as_deref(), Some("/home"));
    assert_eq!(created.consumed_at, None);
    assert_eq!(
        human::get_oidc_transaction(&pool, "ten_a", &new.state_hash)
            .await
            .unwrap(),
        created
    );
    let shown = format!("{created:?}");
    assert!(!shown.contains("[7, 7"), "{shown}");

    let state = &new.state_hash;
    let flow = &new.browser_flow_hash;
    let app = Some("org_a");
    assert_eq!(
        human::get_live_oidc_transaction(&pool, "ten_a", FlowKind::App, app, state, flow)
            .await
            .unwrap(),
        Some(created.clone())
    );
    // A state alone, or with anything but its binding, kind, origin and
    // tenant, consumes nothing.
    for (tenant, kind, origin, state, flow) in [
        ("ten_a", FlowKind::App, app, state, &digest("k1", 2)),
        ("ten_a", FlowKind::App, app, state, &digest("k2", 1)),
        ("ten_a", FlowKind::Native, None, state, flow),
        ("ten_a", FlowKind::App, Some("org_x"), state, flow),
        ("ten_a", FlowKind::App, None, state, flow),
        ("ten_b", FlowKind::App, app, state, flow),
        ("ten_a", FlowKind::App, app, &digest("k1", 11), flow),
    ] {
        assert_eq!(
            test_support::consume_oidc_transaction(&pool, tenant, kind, origin, state, flow)
                .await
                .unwrap(),
            None
        );
    }
    // Another origin of the tenant than the binding's, on the transaction.
    test_support::create_application_origin(
        &pool,
        &origin("org_a2", "ten_a", "https://a2.example"),
    )
    .await
    .unwrap();
    let mut elsewhere = transaction(12, 1, FlowKind::App);
    elsewhere.application_origin_id = Some("org_a2".into());
    test_support::create_oidc_transaction(&pool, &elsewhere)
        .await
        .unwrap();
    let (other, other_state) = (Some("org_a2"), &elsewhere.state_hash);
    assert_eq!(
        human::get_live_oidc_transaction(&pool, "ten_a", FlowKind::App, other, other_state, flow)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        test_support::consume_oidc_transaction(
            &pool,
            "ten_a",
            FlowKind::App,
            other,
            other_state,
            flow
        )
        .await
        .unwrap(),
        None
    );
    // Two racing consumes: exactly one wins.
    let (first, second) = tokio::join!(
        test_support::consume_oidc_transaction(&pool, "ten_a", FlowKind::App, app, state, flow),
        test_support::consume_oidc_transaction(&pool, "ten_a", FlowKind::App, app, state, flow),
    );
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(
        usize::from(first.is_some()) + usize::from(second.is_some()),
        1
    );
    let consumed = first.or(second).unwrap();
    let at = consumed.consumed_at.expect("consumed");
    // Both rows carry the time, and neither is live again.
    let read = human::get_oidc_transaction(&pool, "ten_a", state)
        .await
        .unwrap();
    assert_eq!(read.consumed_at, Some(at));
    let read = human::get_browser_flow_binding(&pool, "ten_a", flow)
        .await
        .unwrap();
    assert_eq!(read.consumed_at, Some(at));
    assert_eq!(
        human::get_live_oidc_transaction(&pool, "ten_a", FlowKind::App, app, state, flow)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        test_support::consume_oidc_transaction(&pool, "ten_a", FlowKind::App, app, state, flow)
            .await
            .unwrap(),
        None
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_transaction_needs_a_live_binding_and_current_epochs() {
    let (db, pool) = setup().await;
    browser(&pool).await;
    let app = Some("org_a");
    let consume = |state: u8, flow: u8| {
        let pool = pool.clone();
        async move {
            test_support::consume_oidc_transaction(
                &pool,
                "ten_a",
                FlowKind::App,
                app,
                &digest("k1", state),
                &digest("k1", flow),
            )
            .await
            .unwrap()
        }
    };

    // Two transactions of one binding: the first consumes the binding.
    test_support::create_browser_flow_binding(&pool, &binding(1, FlowKind::App))
        .await
        .unwrap();
    for state in [10, 11] {
        test_support::create_oidc_transaction(&pool, &transaction(state, 1, FlowKind::App))
            .await
            .unwrap();
    }
    assert!(consume(10, 1).await.is_some());
    assert_eq!(consume(11, 1).await, None);

    // A new flow in the same slot consumes the old binding: its transaction
    // is dead, and the binding is consumed once.
    test_support::create_browser_flow_binding(&pool, &binding(2, FlowKind::App))
        .await
        .unwrap();
    test_support::create_oidc_transaction(&pool, &transaction(20, 2, FlowKind::App))
        .await
        .unwrap();
    let replaced = |kind: FlowKind, origin: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            test_support::consume_browser_flow_binding(
                &pool,
                "ten_a",
                kind,
                origin,
                &digest("k1", 2),
            )
            .await
            .unwrap()
        }
    };
    assert_eq!(replaced(FlowKind::Native, None).await, None);
    assert_eq!(replaced(FlowKind::App, Some("org_x")).await, None);
    let consumed = replaced(FlowKind::App, app).await.expect("consumed");
    assert!(consumed.consumed_at.is_some());
    assert_eq!(replaced(FlowKind::App, app).await, None);
    assert_eq!(consume(20, 2).await, None);
    // The transaction itself is unconsumed: only its binding is gone.
    assert_eq!(
        human::get_oidc_transaction(&pool, "ten_a", &digest("k1", 20))
            .await
            .unwrap()
            .consumed_at,
        None
    );

    // Expired by the database's clock: a transaction and a binding.
    test_support::create_browser_flow_binding(&pool, &binding(3, FlowKind::App))
        .await
        .unwrap();
    let mut short = transaction(30, 3, FlowKind::App);
    short.lifetime = Duration::from_micros(1);
    test_support::create_oidc_transaction(&pool, &short)
        .await
        .unwrap();
    assert_eq!(consume(30, 3).await, None);
    let mut short = binding(4, FlowKind::App);
    short.lifetime = Duration::from_micros(1);
    test_support::create_browser_flow_binding(&pool, &short)
        .await
        .unwrap();
    test_support::create_oidc_transaction(&pool, &transaction(40, 4, FlowKind::App))
        .await
        .unwrap();
    assert_eq!(consume(40, 4).await, None);

    // A provider epoch, a tenant generation or another active provider
    // ends every transaction made before it.
    test_support::create_browser_flow_binding(&pool, &binding(5, FlowKind::App))
        .await
        .unwrap();
    for state in [50, 51] {
        test_support::create_oidc_transaction(&pool, &transaction(state, 5, FlowKind::App))
            .await
            .unwrap();
    }
    let live = |state: u8| {
        let pool = pool.clone();
        async move {
            human::get_live_oidc_transaction(
                &pool,
                "ten_a",
                FlowKind::App,
                app,
                &digest("k1", state),
                &digest("k1", 5),
            )
            .await
            .unwrap()
            .is_some()
        }
    };
    assert!(live(50).await);
    // Another active provider, the epoch and generation unchanged.
    let mut other = provider("hp_a2", "ten_a");
    other.issuer = "https://idp2.example".into();
    test_support::create_human_provider(&pool, &other)
        .await
        .unwrap();
    let switch = |to: &str| {
        format!(
            "UPDATE tenant_login_state SET active_provider_id = '{to}', revision = revision + 1 \
             WHERE tenant_id = 'ten_a'"
        )
    };
    run(&pool, &switch("hp_a2")).await;
    assert!(!live(51).await);
    assert_eq!(consume(51, 5).await, None);
    run(&pool, &switch("hp_a")).await;
    assert!(live(51).await);
    run(
        &pool,
        "UPDATE human_provider SET auth_epoch = 2, revision = revision + 1 WHERE id = 'hp_a'",
    )
    .await;
    assert!(!live(50).await);
    assert_eq!(consume(50, 5).await, None);
    let mut current = transaction(53, 5, FlowKind::App);
    current.provider_auth_epoch = 2;
    test_support::create_oidc_transaction(&pool, &current)
        .await
        .unwrap();
    assert!(live(53).await);
    run(
        &pool,
        "UPDATE tenant_login_state SET auth_generation = 2, revision = revision + 1 \
         WHERE tenant_id = 'ten_a'",
    )
    .await;
    assert!(!live(53).await);
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_flow_writers_refuse_what_the_schema_refuses() {
    let (db, pool) = setup().await;
    browser(&pool).await;
    test_support::create_application_origin(&pool, &origin("org_b", "ten_b", "https://b.example"))
        .await
        .unwrap();
    test_support::create_human_provider(&pool, &provider("hp_b", "ten_b"))
        .await
        .unwrap();

    let mut long = binding(1, FlowKind::App);
    long.lifetime = Duration::from_secs(15 * 60 + 1);
    let mut zero = binding(1, FlowKind::App);
    zero.lifetime = Duration::ZERO;
    let mut other_tenant = binding(1, FlowKind::App);
    other_tenant.application_origin_id = Some("org_b".into());
    let mut native_with_origin = binding(1, FlowKind::Native);
    native_with_origin.application_origin_id = Some("org_a".into());
    let mut short_hash = binding(1, FlowKind::App);
    short_hash.id_hash.bytes.truncate(31);
    let at_ceiling = {
        let mut new = binding(1, FlowKind::App);
        new.lifetime = Duration::from_secs(15 * 60);
        new
    };
    let cases: [(NewBrowserFlowBinding, Expected); 5] = [
        (
            long,
            Box::new(invariant(
                InvariantKind::Check,
                "browser_flow_binding_lifetime_check",
            )),
        ),
        (
            zero,
            Box::new(invariant(
                InvariantKind::Check,
                "browser_flow_binding_lifetime_check",
            )),
        ),
        (
            other_tenant,
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "browser_flow_binding_origin_id_fkey",
            )),
        ),
        (
            native_with_origin,
            Box::new(invariant(
                InvariantKind::Check,
                "browser_flow_binding_origin_kind_check",
            )),
        ),
        (
            short_hash,
            Box::new(invariant(
                InvariantKind::Check,
                "browser_flow_binding_id_hash_octet_length_check",
            )),
        ),
    ];
    for (new, expected) in cases {
        let err = test_support::create_browser_flow_binding(&pool, &new)
            .await
            .unwrap_err();
        assert!(expected(&err), "{err:?}");
    }
    test_support::create_browser_flow_binding(&pool, &at_ceiling)
        .await
        .unwrap();
    assert!(matches!(
        test_support::create_browser_flow_binding(&pool, &binding(1, FlowKind::App)).await,
        Err(RegistryError::AlreadyExists { .. })
    ));
    test_support::create_browser_flow_binding(&pool, &binding(2, FlowKind::Native))
        .await
        .unwrap();

    // An app transaction on a native binding, a binding under another key
    // version, a provider of another tenant, mixed key versions, and a
    // native request on an app flow.
    let mut on_native = transaction(10, 2, FlowKind::App);
    on_native.browser_flow_hash = digest("k1", 2);
    let mut other_version = transaction(10, 1, FlowKind::App);
    other_version.state_hash.version = "k2".into();
    other_version.browser_flow_hash.version = "k2".into();
    other_version.nonce_hash.version = "k2".into();
    let mut other_provider = transaction(10, 1, FlowKind::App);
    other_provider.provider_id = "hp_b".into();
    let mut app_request = transaction(10, 1, FlowKind::App);
    app_request.native_request_id = Some("nar_1".into());
    let mut mixed = transaction(10, 1, FlowKind::App);
    mixed.nonce_hash.version = "k2".into();
    let cases: [(NewOidcTransaction, Expected); 5] = [
        (
            on_native,
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "oidc_transaction_browser_flow_fkey",
            )),
        ),
        (
            other_version,
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "oidc_transaction_browser_flow_fkey",
            )),
        ),
        (
            other_provider,
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "oidc_transaction_provider_id_fkey",
            )),
        ),
        (
            app_request,
            Box::new(invariant(
                InvariantKind::Check,
                "oidc_transaction_native_request_kind_check",
            )),
        ),
        (
            mixed,
            Box::new(|err: &RegistryError| matches!(err, RegistryError::Other(_))),
        ),
    ];
    for (new, expected) in cases {
        let err = test_support::create_oidc_transaction(&pool, &new)
            .await
            .unwrap_err();
        assert!(expected(&err), "{err:?}");
    }
    let mut long = transaction(10, 1, FlowKind::App);
    long.lifetime = Duration::from_secs(15 * 60 + 1);
    let err = test_support::create_oidc_transaction(&pool, &long)
        .await
        .unwrap_err();
    assert!(
        invariant(InvariantKind::Check, "oidc_transaction_lifetime_check")(&err),
        "{err:?}"
    );

    // A native transaction on its native binding, with no origin, naming
    // the native request on that binding (`0016`'s foreign key); one
    // naming no such request is refused.
    let mut unknown_request = transaction(21, 2, FlowKind::Native);
    unknown_request.native_request_id = Some("nar_x".into());
    let err = test_support::create_oidc_transaction(&pool, &unknown_request)
        .await
        .unwrap_err();
    assert!(
        invariant(
            InvariantKind::ForeignKey,
            "oidc_transaction_native_request_id_fkey"
        )(&err),
        "{err:?}"
    );
    test_support::create_oauth_client(&pool, &client("cli_a", "ten_a", "c-a", &["rs_1"]))
        .await
        .unwrap();
    test_support::create_authorization_request(&pool, &request("nar_1", 40, 2))
        .await
        .unwrap();
    let native = transaction(20, 2, FlowKind::Native);
    test_support::create_oidc_transaction(&pool, &native)
        .await
        .unwrap();
    let consumed = test_support::consume_oidc_transaction(
        &pool,
        "ten_a",
        FlowKind::Native,
        None,
        &native.state_hash,
        &native.browser_flow_hash,
    )
    .await
    .unwrap()
    .expect("consumed");
    assert_eq!(consumed.native_request_id.as_deref(), Some("nar_1"));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_session_needs_a_live_authentication_of_its_principal() {
    let (db, pool) = setup().await;
    browser(&pool).await;

    let new = session("ses_1", 1);
    let created = test_support::create_session(&pool, &new).await.unwrap();
    assert_eq!(created.id_hash, new.id_hash);
    assert_eq!(created.csrf_verifier, new.csrf_verifier);
    assert_eq!(created.last_seen_at, created.created_at);
    assert_eq!(
        created
            .absolute_expires_at
            .duration_since(created.created_at)
            .unwrap(),
        Duration::from_secs(86_400)
    );
    assert_eq!(
        created
            .idle_expires_at
            .duration_since(created.last_seen_at)
            .unwrap(),
        Duration::from_secs(3600)
    );
    assert_eq!(
        human::get_session(&pool, "ten_a", "ses_1").await.unwrap(),
        created
    );
    assert!(matches!(
        human::get_session(&pool, "ten_b", "ses_1").await,
        Err(RegistryError::NotFound)
    ));
    let shown = format!("{created:?}");
    assert!(!shown.contains("[9, 9"), "{shown}");

    // Another principal, provider, tenant or a missing authentication.
    let mut other_principal = session("ses_x", 2);
    other_principal.principal_id = "hum_b".into();
    let mut missing = session("ses_x", 2);
    missing.human_authentication_id = "ha_missing".into();
    let mut other_tenant = session("ses_x", 2);
    other_tenant.tenant_id = "ten_b".into();
    let mut other_origin = session("ses_x", 2);
    other_origin.application_origin_id = "org_x".into();
    let mut too_long = session("ses_x", 2);
    too_long.absolute_lifetime = Duration::from_secs(7 * 86_400 + 1);
    let mut idle_too_long = session("ses_x", 2);
    idle_too_long.idle_timeout_seconds = 86_401;
    let fkey = "session_human_authentication_id_fkey";
    let cases: [(NewSession, Expected); 6] = [
        (
            other_principal,
            Box::new(invariant(InvariantKind::ForeignKey, fkey)),
        ),
        (
            missing,
            Box::new(invariant(InvariantKind::ForeignKey, fkey)),
        ),
        (
            other_tenant,
            Box::new(invariant(InvariantKind::ForeignKey, fkey)),
        ),
        (
            other_origin,
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "session_origin_id_fkey",
            )),
        ),
        (
            too_long,
            Box::new(invariant(
                InvariantKind::Check,
                "session_absolute_lifetime_check",
            )),
        ),
        (
            idle_too_long,
            Box::new(invariant(
                InvariantKind::Check,
                "session_idle_timeout_seconds_check",
            )),
        ),
    ];
    for (new, expected) in cases {
        let err = test_support::create_session(&pool, &new).await.unwrap_err();
        assert!(expected(&err), "{err:?}");
    }
    assert!(matches!(
        test_support::create_session(&pool, &session("ses_1", 3)).await,
        Err(RegistryError::AlreadyExists { .. })
    ));
    assert!(matches!(
        test_support::create_session(&pool, &session("ses_2", 1)).await,
        Err(RegistryError::AlreadyExists { .. })
    ));
    // The idle deadline never passes the absolute one.
    let mut capped = session("ses_2", 2);
    capped.absolute_lifetime = Duration::from_secs(60);
    let capped = test_support::create_session(&pool, &capped).await.unwrap();
    assert_eq!(capped.idle_expires_at, capped.absolute_expires_at);

    // A session of a dead authentication is never written.
    test_support::revoke_human_authentication(&pool, "ten_a", "ha_1")
        .await
        .unwrap();
    assert!(matches!(
        test_support::create_session(&pool, &session("ses_3", 3)).await,
        Err(RegistryError::StaleRevision)
    ));
    assert!(matches!(
        human::get_session(&pool, "ten_a", "ses_3").await,
        Err(RegistryError::NotFound)
    ));
    test_support::create_human_authentication(&pool, &authentication("ha_2"))
        .await
        .unwrap();
    run(
        &pool,
        "UPDATE human_provider SET auth_epoch = 2, revision = revision + 1 WHERE id = 'hp_a'",
    )
    .await;
    let mut stale = session("ses_3", 3);
    stale.human_authentication_id = "ha_2".into();
    assert!(matches!(
        test_support::create_session(&pool, &stale).await,
        Err(RegistryError::StaleRevision)
    ));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_live_session_is_read_and_touched() {
    let (db, pool) = setup().await;
    browser(&pool).await;
    let live = |byte: u8| {
        let pool = pool.clone();
        async move {
            human::get_live_session(&pool, "ten_a", "org_a", &digest("k1", byte))
                .await
                .unwrap()
        }
    };

    let mut new = session("ses_1", 1);
    new.idle_timeout_seconds = 60;
    let created = test_support::create_session(&pool, &new).await.unwrap();
    assert_eq!(live(1).await, Some(created.clone()));
    assert_eq!(
        human::get_live_session(&pool, "ten_a", "org_b", &digest("k1", 1))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        human::get_live_session(&pool, "ten_a", "org_a", &digest("k2", 1))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        human::get_live_session(&pool, "ten_b", "org_a", &digest("k1", 1))
            .await
            .unwrap(),
        None
    );

    // A touch moves the last-seen time and the idle deadline forward and
    // never the absolute deadline.
    let touched = test_support::touch_session(&pool, "ten_a", "ses_1")
        .await
        .unwrap()
        .expect("touched");
    assert!(touched.last_seen_at >= created.last_seen_at);
    assert_eq!(
        touched
            .idle_expires_at
            .duration_since(touched.last_seen_at)
            .unwrap(),
        Duration::from_secs(60)
    );
    assert_eq!(touched.absolute_expires_at, created.absolute_expires_at);
    assert_eq!(
        Session {
            last_seen_at: created.last_seen_at,
            idle_expires_at: created.idle_expires_at,
            ..touched.clone()
        },
        created
    );
    assert_eq!(
        test_support::touch_session(&pool, "ten_b", "ses_1")
            .await
            .unwrap(),
        None
    );

    // An expired session is neither live nor touched back to life.
    let mut short = session("ses_2", 2);
    short.absolute_lifetime = Duration::from_micros(1);
    test_support::create_session(&pool, &short).await.unwrap();
    assert_eq!(live(2).await, None);
    assert_eq!(
        test_support::touch_session(&pool, "ten_a", "ses_2")
            .await
            .unwrap(),
        None
    );

    // Past its idle deadline, within its absolute one.
    run(
        &pool,
        "INSERT INTO session (internal_ref, id_hash, hash_key_version, tenant_id, \
         application_origin_id, principal_id, human_authentication_id, provider_id, \
         upstream_sub, created_at, last_seen_at, idle_timeout_seconds, idle_expires_at, \
         absolute_expires_at, csrf_verifier) VALUES ('ses_idle', decode(repeat('07', 32), 'hex'), \
         'k1', 'ten_a', 'org_a', 'hum_a', 'ha_1', 'hp_a', 'sub-a', now() - interval '2 hours', \
         now() - interval '2 hours', 3600, now() - interval '1 hour', \
         now() + interval '1 hour', decode(repeat('09', 32), 'hex'))",
    )
    .await;
    assert_eq!(live(7).await, None);
    assert_eq!(
        test_support::touch_session(&pool, "ten_a", "ses_idle")
            .await
            .unwrap(),
        None
    );

    // Another active provider, the epoch and generation unchanged: neither
    // created, live nor touched.
    let mut other = provider("hp_a2", "ten_a");
    other.issuer = "https://idp2.example".into();
    test_support::create_human_provider(&pool, &other)
        .await
        .unwrap();
    let switch = |to: &str| {
        format!(
            "UPDATE tenant_login_state SET active_provider_id = '{to}', revision = revision + 1 \
             WHERE tenant_id = 'ten_a'"
        )
    };
    run(&pool, &switch("hp_a2")).await;
    assert_eq!(live(1).await, None);
    assert_eq!(
        test_support::touch_session(&pool, "ten_a", "ses_1")
            .await
            .unwrap(),
        None
    );
    assert!(matches!(
        test_support::create_session(&pool, &session("ses_6", 6)).await,
        Err(RegistryError::StaleRevision)
    ));
    run(&pool, &switch("hp_a")).await;
    assert!(live(1).await.is_some());

    // Revoked: once, and neither live nor touched again.
    let revoked = test_support::revoke_session(&pool, "ten_a", "ses_1")
        .await
        .unwrap();
    let at = revoked.revoked_at.expect("revoked");
    let again = test_support::revoke_session(&pool, "ten_a", "ses_1")
        .await
        .unwrap();
    assert_eq!(again.revoked_at, Some(at));
    assert_eq!(live(1).await, None);
    assert_eq!(
        test_support::touch_session(&pool, "ten_a", "ses_1")
            .await
            .unwrap(),
        None
    );
    assert!(matches!(
        test_support::revoke_session(&pool, "ten_b", "ses_1").await,
        Err(RegistryError::NotFound)
    ));

    // The authentication's liveness is the session's: revocation, a
    // provider epoch or a tenant generation ends it.
    let state = |ha: &str, internal_ref: &str, byte: u8| {
        let mut new = session(internal_ref, byte);
        new.human_authentication_id = ha.into();
        new
    };
    test_support::create_session(&pool, &state("ha_1", "ses_3", 3))
        .await
        .unwrap();
    assert!(live(3).await.is_some());
    test_support::revoke_human_authentication(&pool, "ten_a", "ha_1")
        .await
        .unwrap();
    assert_eq!(live(3).await, None);
    test_support::create_human_authentication(&pool, &authentication("ha_2"))
        .await
        .unwrap();
    test_support::create_session(&pool, &state("ha_2", "ses_4", 4))
        .await
        .unwrap();
    assert!(live(4).await.is_some());
    run(
        &pool,
        "UPDATE human_provider SET auth_epoch = 2, revision = revision + 1 WHERE id = 'hp_a'",
    )
    .await;
    assert_eq!(live(4).await, None);
    let mut epoch_2 = authentication("ha_3");
    epoch_2.provider_auth_epoch = 2;
    test_support::create_human_authentication(&pool, &epoch_2)
        .await
        .unwrap();
    test_support::create_session(&pool, &state("ha_3", "ses_5", 5))
        .await
        .unwrap();
    assert!(live(5).await.is_some());
    run(
        &pool,
        "UPDATE tenant_login_state SET auth_generation = 2, revision = revision + 1 \
         WHERE tenant_id = 'ten_a'",
    )
    .await;
    assert_eq!(live(5).await, None);
    db.drop([pool]).await;
}

/// Two detached connections of `pool` and their backend PIDs.
async fn two_connections(pool: &PgPool) -> ((PgConnection, i32), (PgConnection, i32)) {
    let mut first = pool.acquire().await.unwrap().detach();
    let mut second = pool.acquire().await.unwrap().detach();
    let pid = "SELECT pg_backend_pid()";
    let first_pid = sqlx::query_scalar(pid).fetch_one(&mut first).await.unwrap();
    let second_pid = sqlx::query_scalar(pid)
        .fetch_one(&mut second)
        .await
        .unwrap();
    ((first, first_pid), (second, second_pid))
}

/// Returns once backend `blocked` waits for a lock that `holder` holds.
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
    .expect("the second writer never waited for the first");
}

/// Two transactions of one binding compete: the second waits for the first
/// one's open transaction. If the first commits, the second gets `None` and
/// its transaction is consumed all the same; if it rolls back, the second
/// wins and the first state stays unconsumed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn two_states_compete_for_one_binding() {
    let (db, pool) = setup().await;
    browser(&pool).await;
    for (commit, flow, states) in [(true, 1, [10, 11]), (false, 2, [20, 21])] {
        test_support::create_browser_flow_binding(&pool, &binding(flow, FlowKind::App))
            .await
            .unwrap();
        for state in states {
            test_support::create_oidc_transaction(&pool, &transaction(state, flow, FlowKind::App))
                .await
                .unwrap();
        }
        let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
        let mut tx = first.begin().await.unwrap();
        let won = test_support::consume_oidc_transaction(
            &mut *tx,
            "ten_a",
            FlowKind::App,
            Some("org_a"),
            &digest("k1", states[0]),
            &digest("k1", flow),
        )
        .await
        .unwrap();
        assert!(won.is_some());
        let waiting = tokio::spawn(async move {
            let outcome = test_support::consume_oidc_transaction(
                &mut second,
                "ten_a",
                FlowKind::App,
                Some("org_a"),
                &digest("k1", states[1]),
                &digest("k1", flow),
            )
            .await;
            (outcome, second)
        });
        wait_until_blocked(&pool, second_pid, first_pid).await;
        if commit {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let (outcome, second) = waiting.await.unwrap();
        assert_eq!(outcome.unwrap().is_some(), !commit);
        let mut consumed = Vec::new();
        for state in states {
            let read = human::get_oidc_transaction(&pool, "ten_a", &digest("k1", state))
                .await
                .unwrap();
            consumed.push(read.consumed_at.is_some());
        }
        assert_eq!(consumed, [commit, true]);
        drop((first, second));
    }
    db.drop([pool]).await;
}

/// A touch that waits for the row lock across the idle deadline is judged
/// when it gets the lock, not when it started: the repository's returns
/// `None`, a raw `UPDATE` is refused, and nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_touch_that_waits_past_the_idle_deadline_revives_nothing() {
    let (db, pool) = setup().await;
    browser(&pool).await;
    for (raw, internal_ref, byte) in [(false, "ses_1", 1), (true, "ses_2", 2)] {
        let mut new = session(internal_ref, byte);
        new.idle_timeout_seconds = 3;
        let created = test_support::create_session(&pool, &new).await.unwrap();
        let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
        let mut tx = first.begin().await.unwrap();
        sqlx::query("SELECT FROM session WHERE internal_ref = $1 FOR UPDATE")
            .bind(internal_ref)
            .execute(&mut *tx)
            .await
            .unwrap();
        let waiting = tokio::spawn(async move {
            let outcome = if raw {
                sqlx::query(
                    "UPDATE session SET last_seen_at = statement_timestamp(), \
                     idle_expires_at = statement_timestamp() + interval '3 seconds' \
                     WHERE internal_ref = $1",
                )
                .bind(internal_ref)
                .execute(&mut second)
                .await
                .map(|_| None)
                .map_err(RegistryError::from)
            } else {
                test_support::touch_session(&mut second, "ten_a", internal_ref).await
            };
            (outcome, second)
        });
        wait_until_blocked(&pool, second_pid, first_pid).await;
        // Past the idle deadline, by the database's clock.
        run(&pool, "SELECT pg_sleep(3.5)").await;
        tx.rollback().await.unwrap();
        let (outcome, second) = waiting.await.unwrap();
        if raw {
            assert!(outcome.is_err(), "{outcome:?}");
        } else {
            assert_eq!(outcome.unwrap(), None);
        }
        assert_eq!(
            human::get_session(&pool, "ten_a", internal_ref)
                .await
                .unwrap(),
            created
        );
        drop((first, second));
    }
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_verified_logout_revokes_by_upstream_subject() {
    let (db, pool) = setup().await;
    browser(&pool).await;
    let with = |internal_ref: &str, byte: u8, sub: &str, sid: Option<&str>| {
        let mut new = session(internal_ref, byte);
        new.upstream_sub = sub.into();
        new.upstream_sid = sid.map(Into::into);
        new
    };
    for new in [
        with("ses_1", 1, "sub-alice", Some("sid-1")),
        with("ses_2", 2, "sub-alice", Some("sid-2")),
        with("ses_3", 3, "sub-alice", None),
        with("ses_4", 4, "sub-carol", Some("sid-1")),
    ] {
        test_support::create_session(&pool, &new).await.unwrap();
    }
    let refs = |sessions: Vec<Session>| {
        sessions
            .into_iter()
            .map(|s| s.internal_ref)
            .collect::<Vec<_>>()
    };

    // By subject and sid: that upstream session only.
    let revoked = test_support::revoke_sessions_by_upstream_subject(
        &pool,
        "ten_a",
        "hp_a",
        "sub-alice",
        Some("sid-1"),
    )
    .await
    .unwrap();
    assert_eq!(refs(revoked), ["ses_1"]);
    // Another tenant or provider selects nothing.
    for (tenant, provider) in [("ten_b", "hp_a"), ("ten_a", "hp_x")] {
        assert!(
            test_support::revoke_sessions_by_upstream_subject(
                &pool,
                tenant,
                provider,
                "sub-alice",
                None
            )
            .await
            .unwrap()
            .is_empty()
        );
    }
    // By subject alone: the rest of the subject's, not the revoked one.
    let revoked = test_support::revoke_sessions_by_upstream_subject(
        &pool,
        "ten_a",
        "hp_a",
        "sub-alice",
        None,
    )
    .await
    .unwrap();
    assert_eq!(refs(revoked), ["ses_2", "ses_3"]);
    assert!(
        human::get_session(&pool, "ten_a", "ses_4")
            .await
            .unwrap()
            .revoked_at
            .is_none()
    );
    db.drop([pool]).await;
}

/// The writers as the runtime role of `docs/proposals/runtime-role-split.md`
/// (section 4), which holds only the grants file's privileges: every write
/// here succeeds, and the role can neither write the login state nor
/// delete a row.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_writers_run_as_the_runtime_role() {
    let (mut db, pool) = setup().await;
    activate(&pool).await;
    let runtime = db.runtime_pool().await;

    test_support::create_application_origin(
        &runtime,
        &origin("org_a", "ten_a", "https://a.example"),
    )
    .await
    .unwrap();
    test_support::update_application_origin_security(
        &runtime,
        "ten_a",
        "org_a",
        1,
        OriginSecurityTarget::Enabled,
    )
    .await
    .unwrap();
    test_support::create_oauth_client(&runtime, &client("cli_a", "ten_a", "c-a", &["rs_1"]))
        .await
        .unwrap();
    // The assignment guard runs as the runtime role too.
    let err =
        test_support::create_oauth_client(&runtime, &client("cli_x", "ten_a", "c-x", &["rs_2"]))
            .await
            .unwrap_err();
    assert!(
        invariant(
            InvariantKind::AssignmentActive,
            "oauth_client_resource_server_assignment_active"
        )(&err),
        "{err:?}"
    );
    test_support::update_oauth_client_status(&runtime, "ten_a", "cli_a", 1, Status::Disabled)
        .await
        .unwrap();
    test_support::create_human_access_policy(
        &runtime,
        &policy(
            "hap_1",
            "ten_a",
            "rs_1",
            PolicyConsumer::OAuthClient("cli_a".into()),
        ),
    )
    .await
    .unwrap();
    test_support::update_human_access_policy_status(
        &runtime,
        "ten_a",
        "hap_1",
        1,
        Status::Disabled,
    )
    .await
    .unwrap();
    test_support::create_human_provider(&runtime, &provider("hp_a2", "ten_a"))
        .await
        .unwrap();
    test_support::update_human_provider_status(&runtime, "ten_a", "hp_a2", 1, Status::Disabled)
        .await
        .unwrap();
    // The active-provider guard reads the login state as the runtime role.
    let err =
        test_support::update_human_provider_status(&runtime, "ten_a", "hp_a", 1, Status::Disabled)
            .await
            .unwrap_err();
    assert!(
        invariant(InvariantKind::Check, "human_provider_active_enabled")(&err),
        "{err:?}"
    );
    test_support::create_human_authentication(&runtime, &authentication("ha_1"))
        .await
        .unwrap();
    assert!(
        human::get_live_human_authentication(&runtime, "ten_a", "ha_1")
            .await
            .unwrap()
            .is_some()
    );
    human::get_tenant_login_state(&runtime, "ten_a")
        .await
        .unwrap();
    // The browser state: a flow, its consumption, and a session's life.
    for byte in [1, 2] {
        test_support::create_browser_flow_binding(&runtime, &binding(byte, FlowKind::App))
            .await
            .unwrap();
    }
    let new = transaction(10, 1, FlowKind::App);
    test_support::create_oidc_transaction(&runtime, &new)
        .await
        .unwrap();
    assert!(
        human::get_live_oidc_transaction(
            &runtime,
            "ten_a",
            FlowKind::App,
            Some("org_a"),
            &new.state_hash,
            &new.browser_flow_hash
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(
        test_support::consume_oidc_transaction(
            &runtime,
            "ten_a",
            FlowKind::App,
            Some("org_a"),
            &new.state_hash,
            &new.browser_flow_hash
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(
        test_support::consume_browser_flow_binding(
            &runtime,
            "ten_a",
            FlowKind::App,
            Some("org_a"),
            &digest("k1", 2)
        )
        .await
        .unwrap()
        .is_some()
    );
    human::get_browser_flow_binding(&runtime, "ten_a", &digest("k1", 1))
        .await
        .unwrap();
    human::get_oidc_transaction(&runtime, "ten_a", &new.state_hash)
        .await
        .unwrap();
    test_support::create_session(&runtime, &session("ses_1", 1))
        .await
        .unwrap();
    assert!(
        human::get_live_session(&runtime, "ten_a", "org_a", &digest("k1", 1))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        test_support::touch_session(&runtime, "ten_a", "ses_1")
            .await
            .unwrap()
            .is_some()
    );
    human::get_session(&runtime, "ten_a", "ses_1")
        .await
        .unwrap();
    test_support::revoke_session(&runtime, "ten_a", "ses_1")
        .await
        .unwrap();
    test_support::create_session(&runtime, &session("ses_2", 2))
        .await
        .unwrap();
    assert_eq!(
        test_support::revoke_sessions_by_upstream_subject(
            &runtime,
            "ten_a",
            "hp_a",
            "sub-alice",
            None
        )
        .await
        .unwrap()
        .len(),
        1
    );
    // The native state: a request's callback, approval, code, denial and
    // supersession, and a refresh family's rotation with its retry
    // receipt, live reads, narrowing, purge and revocation.
    let callback = authenticated(&runtime, "nar_1", 1, 3, 4).await;
    human::get_authorization_request(&runtime, "ten_a", "nar_1")
        .await
        .unwrap();
    assert!(
        human::get_live_authorization_request(
            &runtime,
            "ten_a",
            &callback.id_hash,
            &callback.browser_flow_hash
        )
        .await
        .unwrap()
        .is_some()
    );
    let issued = test_support::approve_authorization_request(
        &runtime,
        "ten_a",
        &callback.id_hash,
        &callback.browser_flow_hash,
        &request_digest(),
        &code(1),
    )
    .await
    .unwrap()
    .expect("approved");
    human::get_authorization_code(&runtime, "ten_a", &issued.code_hash)
        .await
        .unwrap();
    assert!(
        test_support::consume_authorization_code(
            &runtime,
            "ten_a",
            "cli_a",
            &issued.code_hash,
            REDIRECT,
            CHALLENGE
        )
        .await
        .unwrap()
        .is_some()
    );
    for (id, handle, flow) in [("nar_2", 2, 5), ("nar_3", 3, 6)] {
        test_support::create_browser_flow_binding(&runtime, &binding(flow, FlowKind::Native))
            .await
            .unwrap();
        test_support::create_authorization_request(&runtime, &request(id, handle, flow))
            .await
            .unwrap();
    }
    assert!(
        test_support::deny_authorization_request(
            &runtime,
            "ten_a",
            &digest("k1", 2),
            &digest("k1", 5)
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(
        test_support::consume_authorization_request(&runtime, "ten_a", &digest("k1", 6))
            .await
            .unwrap()
            .is_some()
    );
    // The family takes the revision the consumed code was approved under,
    // 2 after the policy's disable above.
    let mut new = family("fam_1", "ha_1", 1);
    new.human_access_policy_revision = issued.human_access_policy_revision;
    test_support::create_cli_refresh_family(&runtime, &new)
        .await
        .unwrap();
    let mut with_retry = rotation(1, "fam_1_2", 2);
    let mut retry_receipt = receipt(0x50);
    retry_receipt.policy_revision = 2;
    with_retry.retry = Some(retry_receipt);
    assert!(
        test_support::rotate_cli_refresh_credential(&runtime, &with_retry)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        human::get_live_refresh_retry(
            &runtime,
            "ten_a",
            &digest("k1", 1),
            &digest("k1", 0x50),
            &digest("k1", 0x51)
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(
        human::get_live_cli_refresh_family(&runtime, "ten_a", "ha_1", "cli_a", "rs_1")
            .await
            .unwrap()
            .is_some()
    );
    human::get_cli_refresh_credential(&runtime, "ten_a", &digest("k1", 2))
        .await
        .unwrap();
    assert_eq!(
        test_support::narrow_cli_refresh_families(
            &runtime,
            "ten_a",
            "cli_a",
            "rs_1",
            Duration::from_secs(6 * 3600),
            600
        )
        .await
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        test_support::purge_expired_refresh_retry_envelopes(&runtime, "ten_a")
            .await
            .unwrap(),
        0
    );
    test_support::revoke_cli_refresh_family(&runtime, "ten_a", "fam_1")
        .await
        .unwrap();
    human::get_cli_refresh_family(&runtime, "ten_a", "fam_1")
        .await
        .unwrap();

    test_support::revoke_human_authentication(&runtime, "ten_a", "ha_1")
        .await
        .unwrap();

    for sql in [
        "INSERT INTO tenant_login_state (tenant_id) VALUES ('ten_b')",
        "UPDATE tenant_login_state SET auth_generation = 2, revision = 2",
        "DELETE FROM human_authentication",
        "DELETE FROM oauth_client_resource_server",
        "UPDATE human_provider SET auth_epoch = 2, revision = revision + 1",
        "UPDATE oauth_client SET client_id = 'c-z'",
        "DELETE FROM browser_flow_binding",
        "DELETE FROM oidc_transaction",
        "DELETE FROM session",
        "UPDATE browser_flow_binding SET expires_at = expires_at",
        "UPDATE oidc_transaction SET expires_at = expires_at",
        "UPDATE session SET absolute_expires_at = absolute_expires_at",
        "DELETE FROM oauth_authorization_request",
        "DELETE FROM oauth_authorization_code",
        "DELETE FROM cli_refresh_family",
        "DELETE FROM cli_refresh_credential",
        "UPDATE oauth_authorization_request SET expires_at = expires_at",
        "UPDATE oauth_authorization_code SET expires_at = expires_at",
        "UPDATE cli_refresh_family SET created_at = created_at",
        "UPDATE cli_refresh_credential SET expires_at = expires_at",
    ] {
        let err = sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(&runtime)
            .await
            .expect_err(sql);
        assert_eq!(
            err.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{sql}: {err}"
        );
    }
    db.drop([pool, runtime]).await;
}

/// A unique violation of `constraint`.
fn already(constraint: &'static str) -> Expected {
    Box::new(
        move |err| matches!(err, RegistryError::AlreadyExists { constraint: c } if *c == constraint),
    )
}

/// An error of [`RegistryError::Other`]: refused before any statement.
fn other() -> Expected {
    Box::new(|err| matches!(err, RegistryError::Other(_)))
}

/// Whether the binding hashed to `flow` under `k1` is consumed.
async fn binding_consumed(pool: &PgPool, flow: u8) -> bool {
    human::get_browser_flow_binding(pool, "ten_a", &digest("k1", flow))
        .await
        .unwrap()
        .consumed_at
        .is_some()
}

/// The callback of the native request `id` of `ten_a`, to the binding `to`.
async fn authenticate(
    pool: &PgPool,
    id: &str,
    principal: &str,
    authentication: &str,
    to: &KeyedDigest,
) -> Option<OAuthAuthorizationRequest> {
    test_support::authenticate_authorization_request(
        pool,
        "ten_a",
        id,
        principal,
        authentication,
        to,
    )
    .await
    .unwrap()
}

/// The live read of the native request of `ten_a` whose handle hashes to
/// `handle` on the binding hashed to `flow`, under `k1`.
async fn live_request(pool: &PgPool, handle: u8, flow: u8) -> Option<OAuthAuthorizationRequest> {
    human::get_live_authorization_request(pool, "ten_a", &digest("k1", handle), &digest("k1", flow))
        .await
        .unwrap()
}

/// The approval of that request with [`request_digest`], issuing the code
/// hashed to `byte`.
async fn approve(
    pool: &PgPool,
    handle: u8,
    flow: u8,
    byte: u8,
) -> Result<Option<OAuthAuthorizationCode>, RegistryError> {
    test_support::approve_authorization_request(
        pool,
        "ten_a",
        &digest("k1", handle),
        &digest("k1", flow),
        &request_digest(),
        &code(byte),
    )
    .await
}

/// The redemption by `client` of the code `code` of `ten_a`.
async fn redeem(
    pool: &PgPool,
    tenant: &str,
    client: &str,
    code: &KeyedDigest,
    redirect: &str,
    challenge: &str,
) -> Option<OAuthAuthorizationCode> {
    test_support::consume_authorization_code(pool, tenant, client, code, redirect, challenge)
        .await
        .unwrap()
}

/// The rotation `rotation`, which must not fail.
async fn rotate(pool: &PgPool, rotation: &CliRefreshRotation) -> Option<CliRefreshCredential> {
    test_support::rotate_cli_refresh_credential(pool, rotation)
        .await
        .unwrap()
}

/// The stored credential of `ten_a` hashed to `token` under `k1`.
async fn credential(pool: &PgPool, token: u8) -> CliRefreshCredential {
    human::get_cli_refresh_credential(pool, "ten_a", &digest("k1", token))
        .await
        .unwrap()
}

/// The stored family `id` of `ten_a`.
async fn stored_family(pool: &PgPool, id: &str) -> CliRefreshFamily {
    human::get_cli_refresh_family(pool, "ten_a", id)
        .await
        .unwrap()
}

/// The live family of `ten_a`, `authentication`, `cli_a` and `rs_1`.
async fn live_family(pool: &PgPool, authentication: &str) -> Option<CliRefreshFamily> {
    human::get_live_cli_refresh_family(pool, "ten_a", authentication, "cli_a", "rs_1")
        .await
        .unwrap()
}

/// The live retry of the credential of `tenant` hashed to `token` with the
/// receipt hashes `request_id` and `payload`.
async fn retry(
    pool: &PgPool,
    tenant: &str,
    token: u8,
    request_id: &KeyedDigest,
    payload: &KeyedDigest,
) -> Result<Option<CliRefreshCredential>, RegistryError> {
    human::get_live_refresh_retry(pool, tenant, &digest("k1", token), request_id, payload).await
}

/// The authentication `ha_p2` of `hum_a` with the inactive provider `hp_a2`
/// at epoch and generation 1, inserted as the owner.
async fn other_provider_authentication(pool: &PgPool) {
    run(
        pool,
        "INSERT INTO human_authentication (id, tenant_id, principal_id, provider_id, \
         provider_auth_epoch, tenant_auth_generation, auth_time, verified_auth_context, \
         expires_at) VALUES ('ha_p2', 'ten_a', 'hum_a', 'hp_a2', 1, 1, \
         now() - interval '1 minute', '{}', now() + interval '1 hour')",
    )
    .await;
}

/// A request is recorded pending with no human, and the callback stores the
/// human and rotates the binding once, only while the request, the
/// authentication, the provider and the replacement binding are live: each
/// condition alone refuses it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_native_request_is_authenticated_once_by_a_live_human() {
    let (db, pool) = setup().await;
    native(&pool).await;
    second_provider(&pool).await;
    dead_authentications(&pool).await;
    other_provider_authentication(&pool).await;
    // Bindings made before the request expire before it.
    for byte in [1, 2, 4, 7, 8, 9, 10, 12, 13] {
        test_support::create_browser_flow_binding(&pool, &binding(byte, FlowKind::Native))
            .await
            .unwrap();
    }
    test_support::create_browser_flow_binding(&pool, &binding(3, FlowKind::App))
        .await
        .unwrap();

    let new = request("nar_1", 1, 1);
    let created = test_support::create_authorization_request(&pool, &new)
        .await
        .unwrap();
    assert_eq!(created.id, "nar_1");
    assert_eq!(created.id_hash, new.id_hash);
    assert_eq!(created.browser_flow_hash, new.browser_flow_hash);
    assert_eq!(created.confirmation_status, ConfirmationStatus::Pending);
    assert_eq!(
        (
            created.principal_id.as_deref(),
            created.human_authentication_id.as_deref(),
            created.approved_at,
            created.consumed_at
        ),
        (None, None, None, None)
    );
    assert_eq!(
        (
            created.oauth_client_id.as_str(),
            created.provider_id.as_str(),
            created.redirect_uri.as_str(),
            created.pkce_challenge.as_str(),
            created.resource_server_id.as_str(),
            created.client_state_key_ref.as_str(),
        ),
        ("cli_a", "hp_a", REDIRECT, CHALLENGE, "rs_1", "state-key-1")
    );
    assert_eq!(
        (
            created.provider_auth_epoch,
            created.tenant_auth_generation,
            &created.scopes
        ),
        (1, 1, &new.scopes)
    );
    assert_eq!(
        (
            &created.protected_client_state,
            &created.request_digest,
            &created.csrf_verifier
        ),
        (
            &new.protected_client_state,
            &new.request_digest,
            &new.csrf_verifier
        )
    );
    assert_eq!(
        created
            .expires_at
            .duration_since(created.created_at)
            .unwrap(),
        Duration::from_secs(600)
    );
    assert_eq!(
        human::get_authorization_request(&pool, "ten_a", "nar_1")
            .await
            .unwrap(),
        created
    );
    assert!(matches!(
        human::get_authorization_request(&pool, "ten_b", "nar_1").await,
        Err(RegistryError::NotFound)
    ));
    // A pending request is not live.
    assert_eq!(live_request(&pool, 1, 1).await, None);

    // The writer's refusals, each on the free binding 13 but the binding's.
    let mut mixed = request("nar_x", 20, 13);
    mixed.id_hash.version = "k2".into();
    let mut long = request("nar_x", 20, 13);
    long.lifetime = Duration::from_secs(15 * 60 + 1);
    let mut disabled_audience = request("nar_x", 20, 13);
    disabled_audience.resource_server_id = "rs_2".into();
    let mut unknown_client = request("nar_x", 20, 13);
    unknown_client.oauth_client_id = "cli_x".into();
    let mut not_loopback = request("nar_x", 20, 13);
    not_loopback.redirect_uri = "http://localhost:8123/callback".into();
    let cases: [(NewOAuthAuthorizationRequest, Expected); 9] = [
        (mixed, other()),
        (
            request("nar_1", 20, 13),
            already("oauth_authorization_request_pkey"),
        ),
        (
            request("nar_x", 1, 13),
            already("oauth_authorization_request_id_hash_key"),
        ),
        (
            request("nar_x", 20, 1),
            already("oauth_authorization_request_browser_flow_key"),
        ),
        (
            request("nar_x", 20, 3),
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "oauth_authorization_request_browser_flow_fkey",
            )),
        ),
        (
            long,
            Box::new(invariant(
                InvariantKind::Check,
                "oauth_authorization_request_lifetime_check",
            )),
        ),
        (
            disabled_audience,
            Box::new(invariant(
                InvariantKind::AssignmentActive,
                "oauth_authorization_request_assignment_active",
            )),
        ),
        (
            unknown_client,
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "oauth_authorization_request_client_id_fkey",
            )),
        ),
        (
            not_loopback,
            Box::new(invariant(
                InvariantKind::Check,
                "oauth_authorization_request_redirect_uri_loopback_check",
            )),
        ),
    ];
    for (new, expected) in cases {
        let err = test_support::create_authorization_request(&pool, &new)
            .await
            .unwrap_err();
        assert!(expected(&err), "{}: {err:?}", new.id);
    }

    // The replacement bindings the callback refuses: consumed (4), expired
    // (5) and outliving the request (6).
    test_support::consume_browser_flow_binding(
        &pool,
        "ten_a",
        FlowKind::Native,
        None,
        &digest("k1", 4),
    )
    .await
    .unwrap()
    .expect("consumed");
    run(
        &pool,
        "INSERT INTO browser_flow_binding (id_hash, hash_key_version, tenant_id, flow_kind, \
         canonical_origin, created_at, expires_at) VALUES (decode(repeat('05', 32), 'hex'), \
         'k1', 'ten_a', 'native', 'https://issuer.example', now() - interval '10 minutes', \
         now() - interval '1 second')",
    )
    .await;
    test_support::create_browser_flow_binding(&pool, &binding(6, FlowKind::Native))
        .await
        .unwrap();
    for (principal, authentication, to) in [
        // Its own binding, another key version, an app binding, consumed,
        // expired, outliving the request, and none.
        ("hum_a", "ha_1", digest("k1", 1)),
        ("hum_a", "ha_1", digest("k2", 2)),
        ("hum_a", "ha_1", digest("k1", 3)),
        ("hum_a", "ha_1", digest("k1", 4)),
        ("hum_a", "ha_1", digest("k1", 5)),
        ("hum_a", "ha_1", digest("k1", 6)),
        ("hum_a", "ha_1", digest("k1", 99)),
        // Another principal or provider; a stale epoch or generation,
        // revoked, expired, or no authentication.
        ("hum_x", "ha_1", digest("k1", 2)),
        ("hum_a", "ha_p2", digest("k1", 2)),
        ("hum_a", "ha_e2", digest("k1", 2)),
        ("hum_a", "ha_g2", digest("k1", 2)),
        ("hum_a", "ha_r", digest("k1", 2)),
        ("hum_a", "ha_old", digest("k1", 2)),
        ("hum_a", "ha_x", digest("k1", 2)),
    ] {
        assert_eq!(
            authenticate(&pool, "nar_1", principal, authentication, &to).await,
            None,
            "{principal} {authentication} {to:?}"
        );
    }
    // Another tenant.
    assert_eq!(
        test_support::authenticate_authorization_request(
            &pool,
            "ten_b",
            "nar_1",
            "hum_a",
            "ha_1",
            &digest("k1", 2)
        )
        .await
        .unwrap(),
        None
    );
    // Another active provider, both epochs unchanged.
    switch(&pool, "hp_a2").await;
    assert_eq!(
        authenticate(&pool, "nar_1", "hum_a", "ha_1", &digest("k1", 2)).await,
        None
    );
    switch(&pool, "hp_a").await;
    // A request whose epoch or generation the provider or the tenant left,
    // with an authentication at that epoch or generation.
    let mut stale_epoch = request("nar_4", 4, 9);
    stale_epoch.provider_auth_epoch = 2;
    let mut stale_generation = request("nar_5", 5, 10);
    stale_generation.tenant_auth_generation = 2;
    for (new, authentication) in [(stale_epoch, "ha_e2"), (stale_generation, "ha_g2")] {
        test_support::create_authorization_request(&pool, &new)
            .await
            .unwrap();
        assert_eq!(
            authenticate(&pool, &new.id, "hum_a", authentication, &digest("k1", 2)).await,
            None,
            "{}",
            new.id
        );
    }
    // A superseded request.
    test_support::create_authorization_request(&pool, &request("nar_3", 3, 8))
        .await
        .unwrap();
    test_support::consume_authorization_request(&pool, "ten_a", &digest("k1", 8))
        .await
        .unwrap()
        .expect("superseded");
    assert_eq!(
        authenticate(&pool, "nar_3", "hum_a", "ha_1", &digest("k1", 2)).await,
        None
    );
    // An expired request.
    let mut brief = request("nar_2", 2, 7);
    brief.lifetime = Duration::from_secs(1);
    test_support::create_authorization_request(&pool, &brief)
        .await
        .unwrap();
    run(&pool, "SELECT pg_sleep(1.1)").await;
    assert_eq!(
        authenticate(&pool, "nar_2", "hum_a", "ha_1", &digest("k1", 2)).await,
        None
    );
    assert_eq!(
        human::get_authorization_request(&pool, "ten_a", "nar_1")
            .await
            .unwrap(),
        created
    );
    assert!(!binding_consumed(&pool, 1).await);

    // The callback: the human, the replacement binding, the same expiry;
    // the old binding is consumed.
    let callback = authenticate(&pool, "nar_1", "hum_a", "ha_1", &digest("k1", 2))
        .await
        .expect("authenticated");
    assert_eq!(
        callback.confirmation_status,
        ConfirmationStatus::Authenticated
    );
    assert_eq!(
        (
            callback.principal_id.as_deref(),
            callback.human_authentication_id.as_deref()
        ),
        (Some("hum_a"), Some("ha_1"))
    );
    assert_eq!(callback.browser_flow_hash, digest("k1", 2));
    assert_eq!(callback.expires_at, created.expires_at);
    assert_eq!(callback.consumed_at, None);
    assert!(binding_consumed(&pool, 1).await);
    assert!(!binding_consumed(&pool, 2).await);
    assert_eq!(live_request(&pool, 1, 2).await.as_ref(), Some(&callback));
    // Once only.
    assert_eq!(
        authenticate(&pool, "nar_1", "hum_a", "ha_1", &digest("k1", 12)).await,
        None
    );
    assert!(!binding_consumed(&pool, 12).await);
    db.drop([pool]).await;
}

/// The live read and the approval of a native request refuse every dead
/// state, one condition at a time; an approval issues one code with the
/// request's fields and consumes the request and its binding.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_live_native_request_is_read_and_approved() {
    let (db, pool) = setup().await;
    native(&pool).await;
    second_provider(&pool).await;
    dead_authentications(&pool).await;
    test_support::create_oauth_client(&pool, &client("cli_c", "ten_a", "c-c", &["rs_1"]))
        .await
        .unwrap();

    let dead = [
        RawRequest {
            expires: "now() - interval '1 second'",
            ..RawRequest::new("nar_expired", 1, 1)
        },
        RawRequest {
            binding_expires: "now() - interval '1 second'",
            ..RawRequest::new("nar_flow_expired", 2, 2)
        },
        RawRequest {
            epoch: 2,
            authentication: "ha_e2",
            ..RawRequest::new("nar_epoch", 3, 3)
        },
        RawRequest {
            generation: 2,
            authentication: "ha_g2",
            ..RawRequest::new("nar_generation", 4, 4)
        },
        RawRequest {
            authentication: "ha_r",
            ..RawRequest::new("nar_revoked", 5, 5)
        },
        RawRequest {
            authentication: "ha_old",
            ..RawRequest::new("nar_old", 6, 6)
        },
        RawRequest::new("nar_consumed", 7, 7),
        RawRequest::new("nar_flow_consumed", 8, 8),
        // The request's epochs current, its authentication's not.
        RawRequest {
            authentication: "ha_e2",
            ..RawRequest::new("nar_auth_epoch", 13, 13)
        },
        RawRequest {
            authentication: "ha_g2",
            ..RawRequest::new("nar_auth_generation", 14, 14)
        },
    ];
    for raw in &dead {
        raw.insert(&pool).await;
    }
    // Consumed alone, its binding not; its binding alone, the request not.
    run(
        &pool,
        "UPDATE oauth_authorization_request SET consumed_at = now() WHERE id = 'nar_consumed'",
    )
    .await;
    test_support::consume_browser_flow_binding(
        &pool,
        "ten_a",
        FlowKind::Native,
        None,
        &digest("k1", 8),
    )
    .await
    .unwrap()
    .expect("consumed");
    // A pending request on binding 9.
    test_support::create_browser_flow_binding(&pool, &binding(9, FlowKind::Native))
        .await
        .unwrap();
    test_support::create_authorization_request(&pool, &request("nar_pending", 9, 9))
        .await
        .unwrap();
    for (id, handle, flow) in dead
        .iter()
        .map(|raw| (raw.id, raw.handle, raw.flow))
        .chain([("nar_pending", 9, 9)])
    {
        assert_eq!(live_request(&pool, handle, flow).await, None, "{id}");
        assert_eq!(
            approve(&pool, handle, flow, 0xF0).await.unwrap(),
            None,
            "{id}"
        );
    }

    let live = RawRequest::new("nar_live", 10, 10);
    live.insert(&pool).await;
    let read = live_request(&pool, 10, 10).await.expect("live");
    assert_eq!(read.id, "nar_live");
    // Another tenant, handle or binding, or another key version of either.
    for (tenant, handle, flow) in [
        ("ten_b", digest("k1", 10), digest("k1", 10)),
        ("ten_a", digest("k1", 11), digest("k1", 10)),
        ("ten_a", digest("k1", 10), digest("k1", 9)),
        ("ten_a", digest("k2", 10), digest("k1", 10)),
        ("ten_a", digest("k1", 10), digest("k2", 10)),
    ] {
        assert_eq!(
            human::get_live_authorization_request(&pool, tenant, &handle, &flow)
                .await
                .unwrap(),
            None,
            "{tenant} {handle:?} {flow:?}"
        );
        assert_eq!(
            test_support::approve_authorization_request(
                &pool,
                tenant,
                &handle,
                &flow,
                &request_digest(),
                &code(0xF0)
            )
            .await
            .unwrap(),
            None,
            "{tenant} {handle:?} {flow:?}"
        );
    }
    // Another active provider, both epochs unchanged.
    switch(&pool, "hp_a2").await;
    assert_eq!(live_request(&pool, 10, 10).await, None);
    assert_eq!(approve(&pool, 10, 10, 0xF0).await.unwrap(), None);
    switch(&pool, "hp_a").await;
    assert_eq!(live_request(&pool, 10, 10).await, Some(read.clone()));
    // Another request digest.
    assert_eq!(
        test_support::approve_authorization_request(
            &pool,
            "ten_a",
            &digest("k1", 10),
            &digest("k1", 10),
            &OpaqueBytes(vec![7; 32]),
            &code(0xF0)
        )
        .await
        .unwrap(),
        None
    );
    // A client with no policy for the audience: live, but not approved.
    RawRequest {
        client: "cli_c",
        ..RawRequest::new("nar_no_policy", 12, 12)
    }
    .insert(&pool)
    .await;
    assert!(live_request(&pool, 12, 12).await.is_some());
    assert_eq!(approve(&pool, 12, 12, 0xF0).await.unwrap(), None);
    // A code outliving its ceiling writes nothing.
    let mut long = code(0xF0);
    long.lifetime = Duration::from_secs(5 * 60 + 1);
    let err = test_support::approve_authorization_request(
        &pool,
        "ten_a",
        &digest("k1", 10),
        &digest("k1", 10),
        &request_digest(),
        &long,
    )
    .await
    .unwrap_err();
    assert!(
        invariant(
            InvariantKind::Check,
            "oauth_authorization_code_lifetime_check"
        )(&err),
        "{err:?}"
    );
    // A refusal writes nothing: nor does one over a consumed binding, which
    // alone would still approve and consume the request without its code.
    for id in ["nar_live", "nar_no_policy", "nar_flow_consumed"] {
        let unchanged = human::get_authorization_request(&pool, "ten_a", id)
            .await
            .unwrap();
        assert_eq!(unchanged.consumed_at, None, "{id}");
        assert_eq!(
            unchanged.confirmation_status,
            ConfirmationStatus::Authenticated,
            "{id}"
        );
    }
    assert!(!binding_consumed(&pool, 10).await);
    assert!(!binding_consumed(&pool, 12).await);

    // The approval: one code with the request's fields and its policy.
    let issued = approve(&pool, 10, 10, 1).await.unwrap().expect("approved");
    assert_eq!(issued.code_hash, digest("k1", 1));
    assert_eq!(
        (
            issued.tenant_id.as_str(),
            issued.request_id.as_str(),
            issued.oauth_client_id.as_str(),
            issued.principal_id.as_str(),
            issued.human_authentication_id.as_str(),
            issued.redirect_uri.as_str(),
            issued.pkce_challenge.as_str(),
            issued.resource_server_id.as_str(),
            issued.human_access_policy_id.as_str(),
        ),
        (
            "ten_a", "nar_live", "cli_a", "hum_a", "ha_1", REDIRECT, CHALLENGE, "rs_1", "hap_1"
        )
    );
    assert_eq!(issued.scopes, ["read"]);
    assert_eq!(issued.human_access_policy_revision, 1);
    assert_eq!(
        issued.expires_at.duration_since(issued.issued_at).unwrap(),
        Duration::from_secs(60)
    );
    assert_eq!(issued.consumed_at, None);
    let approved = human::get_authorization_request(&pool, "ten_a", "nar_live")
        .await
        .unwrap();
    assert_eq!(approved.confirmation_status, ConfirmationStatus::Approved);
    assert_eq!(
        (approved.approved_at, approved.consumed_at),
        (Some(issued.issued_at), Some(issued.issued_at))
    );
    assert!(binding_consumed(&pool, 10).await);
    assert_eq!(
        human::get_authorization_code(&pool, "ten_a", &digest("k1", 1))
            .await
            .unwrap(),
        issued
    );
    assert!(matches!(
        human::get_authorization_code(&pool, "ten_b", &digest("k1", 1)).await,
        Err(RegistryError::NotFound)
    ));
    // Once only.
    assert_eq!(live_request(&pool, 10, 10).await, None);
    assert_eq!(approve(&pool, 10, 10, 2).await.unwrap(), None);
    db.drop([pool]).await;
}

/// A denial consumes a pending, authenticated or expired request with its
/// binding, once; a supersession consumes the request on a binding keeping
/// its status; a binding consumed before keeps its time.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_native_request_is_denied_or_superseded_once_with_its_binding() {
    let (db, pool) = setup().await;
    native(&pool).await;
    let deny = |tenant: &'static str, handle: KeyedDigest, flow: KeyedDigest| {
        let pool = pool.clone();
        async move {
            test_support::deny_authorization_request(&pool, tenant, &handle, &flow)
                .await
                .unwrap()
        }
    };

    // Pending.
    test_support::create_browser_flow_binding(&pool, &binding(1, FlowKind::Native))
        .await
        .unwrap();
    test_support::create_authorization_request(&pool, &request("nar_1", 1, 1))
        .await
        .unwrap();
    for (tenant, handle, flow) in [
        ("ten_b", digest("k1", 1), digest("k1", 1)),
        ("ten_a", digest("k1", 2), digest("k1", 1)),
        ("ten_a", digest("k1", 1), digest("k1", 2)),
        ("ten_a", digest("k2", 1), digest("k1", 1)),
        ("ten_a", digest("k1", 1), digest("k2", 1)),
    ] {
        assert_eq!(deny(tenant, handle, flow).await, None);
    }
    assert!(!binding_consumed(&pool, 1).await);
    let denied = deny("ten_a", digest("k1", 1), digest("k1", 1))
        .await
        .expect("denied");
    assert_eq!(denied.confirmation_status, ConfirmationStatus::Denied);
    assert!(denied.consumed_at.is_some());
    assert_eq!(denied.approved_at, None);
    assert!(binding_consumed(&pool, 1).await);
    assert_eq!(deny("ten_a", digest("k1", 1), digest("k1", 1)).await, None);
    assert_eq!(
        test_support::consume_authorization_request(&pool, "ten_a", &digest("k1", 1))
            .await
            .unwrap(),
        None
    );

    // Authenticated, on its rotated binding.
    authenticated(&pool, "nar_2", 2, 2, 3).await;
    let denied = deny("ten_a", digest("k1", 2), digest("k1", 3))
        .await
        .expect("denied");
    assert_eq!(denied.confirmation_status, ConfirmationStatus::Denied);
    assert!(binding_consumed(&pool, 3).await);

    // Expired: denied all the same.
    RawRequest {
        expires: "now() - interval '1 second'",
        ..RawRequest::new("nar_3", 4, 4)
    }
    .insert(&pool)
    .await;
    let denied = deny("ten_a", digest("k1", 4), digest("k1", 4))
        .await
        .expect("denied");
    assert_eq!(denied.confirmation_status, ConfirmationStatus::Denied);
    assert!(binding_consumed(&pool, 4).await);

    // A binding consumed before keeps its time.
    RawRequest::new("nar_4", 5, 5).insert(&pool).await;
    let retired = test_support::consume_browser_flow_binding(
        &pool,
        "ten_a",
        FlowKind::Native,
        None,
        &digest("k1", 5),
    )
    .await
    .unwrap()
    .expect("consumed");
    deny("ten_a", digest("k1", 5), digest("k1", 5))
        .await
        .expect("denied");
    assert_eq!(
        human::get_browser_flow_binding(&pool, "ten_a", &digest("k1", 5))
            .await
            .unwrap()
            .consumed_at,
        retired.consumed_at
    );

    // Superseded: consumed, its status kept.
    test_support::create_browser_flow_binding(&pool, &binding(6, FlowKind::Native))
        .await
        .unwrap();
    test_support::create_authorization_request(&pool, &request("nar_5", 6, 6))
        .await
        .unwrap();
    for (tenant, flow) in [("ten_b", digest("k1", 6)), ("ten_a", digest("k2", 6))] {
        assert_eq!(
            test_support::consume_authorization_request(&pool, tenant, &flow)
                .await
                .unwrap(),
            None
        );
    }
    let superseded = test_support::consume_authorization_request(&pool, "ten_a", &digest("k1", 6))
        .await
        .unwrap()
        .expect("superseded");
    assert_eq!(superseded.id, "nar_5");
    assert_eq!(superseded.confirmation_status, ConfirmationStatus::Pending);
    assert!(superseded.consumed_at.is_some());
    assert!(binding_consumed(&pool, 6).await);
    assert_eq!(
        test_support::consume_authorization_request(&pool, "ten_a", &digest("k1", 6))
            .await
            .unwrap(),
        None
    );
    assert_eq!(deny("ten_a", digest("k1", 6), digest("k1", 6)).await, None);
    db.drop([pool]).await;
}

/// A code is redeemed once, only by its client with its exact redirect and
/// challenge, unexpired and with a live authentication: each condition
/// alone refuses it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_code_is_redeemed_once_by_its_client_redirect_and_challenge() {
    let (db, pool) = setup().await;
    native(&pool).await;
    second_provider(&pool).await;
    dead_authentications(&pool).await;
    let now = "now()";
    let minute = "now() + interval '1 minute'";
    let codes = [
        (RawRequest::new("nar_1", 1, 1), now, minute),
        (
            RawRequest::new("nar_2", 2, 2),
            "now() - interval '2 minutes'",
            "now() - interval '1 second'",
        ),
        (RawRequest::new("nar_3", 3, 3), now, minute),
        (
            RawRequest {
                authentication: "ha_r",
                ..RawRequest::new("nar_4", 4, 4)
            },
            now,
            minute,
        ),
        (
            RawRequest {
                authentication: "ha_old",
                ..RawRequest::new("nar_5", 5, 5)
            },
            now,
            minute,
        ),
        (
            RawRequest {
                epoch: 2,
                authentication: "ha_e2",
                ..RawRequest::new("nar_6", 6, 6)
            },
            now,
            minute,
        ),
        (
            RawRequest {
                generation: 2,
                authentication: "ha_g2",
                ..RawRequest::new("nar_7", 7, 7)
            },
            now,
            minute,
        ),
    ];
    for (raw, issued, expires) in &codes {
        raw.insert(&pool).await;
        raw_code(&pool, raw.id, raw.handle, issued, expires).await;
    }
    run(
        &pool,
        "UPDATE oauth_authorization_code SET consumed_at = now() WHERE request_id = 'nar_3'",
    )
    .await;
    // Expired, consumed, and an authentication revoked, expired, or at a
    // stale epoch or generation.
    for byte in 2..=7 {
        assert_eq!(
            redeem(
                &pool,
                "ten_a",
                "cli_a",
                &digest("k1", byte),
                REDIRECT,
                CHALLENGE
            )
            .await,
            None,
            "{byte}"
        );
    }
    // Another tenant, client, code, key version, redirect or challenge.
    let other_challenge = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    for (tenant, client, code, redirect, challenge) in [
        ("ten_b", "cli_a", digest("k1", 1), REDIRECT, CHALLENGE),
        ("ten_a", "cli_x", digest("k1", 1), REDIRECT, CHALLENGE),
        ("ten_a", "cli_a", digest("k1", 8), REDIRECT, CHALLENGE),
        ("ten_a", "cli_a", digest("k2", 1), REDIRECT, CHALLENGE),
        (
            "ten_a",
            "cli_a",
            digest("k1", 1),
            "http://127.0.0.1:8124/callback",
            CHALLENGE,
        ),
        ("ten_a", "cli_a", digest("k1", 1), REDIRECT, other_challenge),
    ] {
        assert_eq!(
            redeem(&pool, tenant, client, &code, redirect, challenge).await,
            None,
            "{tenant} {client} {code:?} {redirect} {challenge}"
        );
    }
    // Another active provider, both epochs unchanged.
    switch(&pool, "hp_a2").await;
    assert_eq!(
        redeem(
            &pool,
            "ten_a",
            "cli_a",
            &digest("k1", 1),
            REDIRECT,
            CHALLENGE
        )
        .await,
        None
    );
    switch(&pool, "hp_a").await;
    let stored = human::get_authorization_code(&pool, "ten_a", &digest("k1", 1))
        .await
        .unwrap();
    assert_eq!(stored.consumed_at, None);
    let redeemed = redeem(
        &pool,
        "ten_a",
        "cli_a",
        &digest("k1", 1),
        REDIRECT,
        CHALLENGE,
    )
    .await
    .expect("redeemed");
    assert!(redeemed.consumed_at.is_some());
    assert_eq!(
        redeemed,
        OAuthAuthorizationCode {
            consumed_at: redeemed.consumed_at,
            ..stored
        }
    );
    assert_eq!(
        human::get_authorization_code(&pool, "ten_a", &digest("k1", 1))
            .await
            .unwrap(),
        redeemed
    );
    // Once only.
    assert_eq!(
        redeem(
            &pool,
            "ten_a",
            "cli_a",
            &digest("k1", 1),
            REDIRECT,
            CHALLENGE
        )
        .await,
        None
    );
    db.drop([pool]).await;
}

/// A family and its first credential are written together only for a live
/// authentication of its principal and a client with a policy for the
/// audience, within the lifetime ceilings; its live read refuses every dead
/// state.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_refresh_family_needs_a_live_authentication_and_a_policy() {
    let (db, pool) = setup().await;
    native(&pool).await;
    second_provider(&pool).await;
    dead_authentications(&pool).await;
    for id in ["ha_2", "ha_3", "ha_4"] {
        live_authentication(&pool, id).await;
    }
    test_support::create_oauth_client(&pool, &client("cli_c", "ten_a", "c-c", &["rs_1"]))
        .await
        .unwrap();

    let created = test_support::create_cli_refresh_family(&pool, &family("fam_1", "ha_1", 1))
        .await
        .unwrap();
    assert_eq!(
        (
            created.id.as_str(),
            created.tenant_id.as_str(),
            created.oauth_client_id.as_str(),
            created.principal_id.as_str(),
            created.human_authentication_id.as_str(),
            created.resource_server_id.as_str(),
        ),
        ("fam_1", "ten_a", "cli_a", "hum_a", "ha_1", "rs_1")
    );
    assert_eq!(created.approved_scopes, ["read", "write"]);
    assert_eq!(
        (
            created.idle_timeout_seconds,
            created.current_generation,
            created.revoked_at
        ),
        (3600, 1, None)
    );
    assert_eq!(
        created
            .absolute_expires_at
            .duration_since(created.created_at)
            .unwrap(),
        Duration::from_secs(12 * 3600)
    );
    assert_eq!(
        created
            .idle_expires_at
            .duration_since(created.created_at)
            .unwrap(),
        Duration::from_secs(3600)
    );
    assert_eq!(stored_family(&pool, "fam_1").await, created);
    assert!(matches!(
        human::get_cli_refresh_family(&pool, "ten_b", "fam_1").await,
        Err(RegistryError::NotFound)
    ));
    let first = credential(&pool, 1).await;
    assert_eq!(
        first,
        CliRefreshCredential {
            id: "fam_1_1".into(),
            token_hash: digest("k1", 1),
            tenant_id: "ten_a".into(),
            family_id: "fam_1".into(),
            generation: 1,
            parent_id: None,
            scopes: vec!["read".into(), "write".into()],
            issued_at: created.created_at,
            expires_at: created.idle_expires_at,
            consumed_at: None,
            retry: None,
        }
    );
    assert!(matches!(
        human::get_cli_refresh_credential(&pool, "ten_b", &digest("k1", 1)).await,
        Err(RegistryError::NotFound)
    ));
    // The idle deadline never passes the absolute one.
    let mut short = family("fam_2", "ha_2", 2);
    short.absolute_lifetime = Duration::from_secs(60);
    let short = test_support::create_cli_refresh_family(&pool, &short)
        .await
        .unwrap();
    assert_eq!(short.idle_expires_at, short.absolute_expires_at);

    let with = |id: &str, authentication: &str, token: u8, change: fn(&mut NewCliRefreshFamily)| {
        let mut new = family(id, authentication, token);
        change(&mut new);
        new
    };
    let stale = || -> Expected {
        Box::new(|err: &RegistryError| matches!(err, RegistryError::StaleRevision))
    };
    let cases: [(NewCliRefreshFamily, Expected); 15] = [
        // A policy no longer at the approved revision.
        (
            with("fam_x", "ha_3", 9, |new| {
                new.human_access_policy_revision = 2
            }),
            stale(),
        ),
        (
            family("fam_x", "ha_1", 9),
            already("cli_refresh_family_authentication_client_audience_key"),
        ),
        (
            family("fam_1", "ha_3", 9),
            already("cli_refresh_family_pkey"),
        ),
        (
            family("fam_x", "ha_3", 1),
            already("cli_refresh_credential_token_hash_key"),
        ),
        (
            with("fam_x", "ha_3", 9, |new| {
                new.credential_id = "fam_1_1".into();
            }),
            already("cli_refresh_credential_pkey"),
        ),
        (
            with("fam_x", "ha_3", 9, |new| {
                new.oauth_client_id = "cli_c".into()
            }),
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "cli_refresh_family_policy_fkey",
            )),
        ),
        (
            family("fam_x", "ha_x", 9),
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "cli_refresh_family_authentication_fkey",
            )),
        ),
        (
            with("fam_x", "ha_3", 9, |new| new.principal_id = "hum_x".into()),
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "cli_refresh_family_authentication_fkey",
            )),
        ),
        (
            with("fam_x", "ha_3", 9, |new| new.tenant_id = "ten_b".into()),
            Box::new(invariant(
                InvariantKind::ForeignKey,
                "cli_refresh_family_authentication_fkey",
            )),
        ),
        (
            with("fam_x", "ha_3", 9, |new| {
                new.absolute_lifetime = Duration::ZERO
            }),
            Box::new(invariant(
                InvariantKind::Check,
                "cli_refresh_family_absolute_lifetime_check",
            )),
        ),
        // A zero idle timeout fails the deadline's check first.
        (
            with("fam_x", "ha_3", 9, |new| new.idle_timeout_seconds = 0),
            Box::new(invariant(
                InvariantKind::Check,
                "cli_refresh_family_idle_deadline_check",
            )),
        ),
        (family("fam_x", "ha_r", 9), stale()),
        (family("fam_x", "ha_old", 9), stale()),
        (family("fam_x", "ha_e2", 9), stale()),
        (family("fam_x", "ha_g2", 9), stale()),
    ];
    for (new, expected) in cases {
        let err = test_support::create_cli_refresh_family(&pool, &new)
            .await
            .unwrap_err();
        assert!(
            expected(&err),
            "{} {}: {err:?}",
            new.id,
            new.human_authentication_id
        );
    }
    // Another active provider, both epochs unchanged.
    switch(&pool, "hp_a2").await;
    assert!(matches!(
        test_support::create_cli_refresh_family(&pool, &family("fam_x", "ha_3", 9)).await,
        Err(RegistryError::StaleRevision)
    ));
    assert_eq!(live_family(&pool, "ha_1").await, None);
    switch(&pool, "hp_a").await;
    test_support::create_cli_refresh_family(&pool, &family("fam_x", "ha_3", 9))
        .await
        .unwrap();

    // The live read.
    assert_eq!(live_family(&pool, "ha_1").await, Some(created.clone()));
    for (tenant, client, audience) in [
        ("ten_b", "cli_a", "rs_1"),
        ("ten_a", "cli_c", "rs_1"),
        ("ten_a", "cli_a", "rs_2"),
    ] {
        assert_eq!(
            human::get_live_cli_refresh_family(&pool, tenant, "ha_1", client, audience)
                .await
                .unwrap(),
            None
        );
    }
    // Idle-expired, and a dead authentication each.
    let half = "now() + interval '30 minutes'";
    for (id, authentication, idle, token) in [
        ("fam_idle", "ha_4", "now() - interval '1 second'", 0x20),
        ("fam_r", "ha_r", half, 0x21),
        ("fam_old", "ha_old", half, 0x22),
        ("fam_e2", "ha_e2", half, 0x23),
        ("fam_g2", "ha_g2", half, 0x24),
    ] {
        raw_family(&pool, (id, authentication, idle, 1), (token, half, "", "")).await;
        assert_eq!(live_family(&pool, authentication).await, None, "{id}");
    }
    // Revoked, once.
    let revoked = test_support::revoke_cli_refresh_family(&pool, "ten_a", "fam_1")
        .await
        .unwrap();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(live_family(&pool, "ha_1").await, None);
    assert_eq!(
        test_support::revoke_cli_refresh_family(&pool, "ten_a", "fam_1")
            .await
            .unwrap(),
        revoked
    );
    assert!(matches!(
        test_support::revoke_cli_refresh_family(&pool, "ten_b", "fam_2").await,
        Err(RegistryError::NotFound)
    ));
    db.drop([pool]).await;
}

/// A rotation consumes the presented credential and issues its one
/// successor while the credential is current and unexpired, its family live
/// and of the presenting client, the scopes within the approved ones and
/// the authentication live: each condition alone refuses it, and a consumed
/// credential presented again gets nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_refresh_credential_rotates_once_within_its_family() {
    let (db, pool) = setup().await;
    native(&pool).await;
    second_provider(&pool).await;
    dead_authentications(&pool).await;
    for id in ["ha_2", "ha_3", "ha_4", "ha_5", "ha_6"] {
        live_authentication(&pool, id).await;
    }
    let created = test_support::create_cli_refresh_family(&pool, &family("fam_1", "ha_1", 1))
        .await
        .unwrap();

    let second = rotate(&pool, &rotation(1, "fam_1_2", 2))
        .await
        .expect("rotated");
    assert_eq!(
        (
            second.id.as_str(),
            second.family_id.as_str(),
            second.generation,
            second.parent_id.as_deref(),
            second.consumed_at,
            &second.retry
        ),
        ("fam_1_2", "fam_1", 2, Some("fam_1_1"), None, &None)
    );
    assert_eq!(second.token_hash, digest("k1", 2));
    assert_eq!(second.scopes, ["read"]);
    assert_eq!(
        second.expires_at.duration_since(second.issued_at).unwrap(),
        Duration::from_secs(3600)
    );
    let rotated = stored_family(&pool, "fam_1").await;
    assert_eq!(rotated.current_generation, 2);
    assert_eq!(rotated.idle_expires_at, second.expires_at);
    assert_eq!(rotated.absolute_expires_at, created.absolute_expires_at);
    let first = credential(&pool, 1).await;
    assert_eq!(first.consumed_at, Some(second.issued_at));
    assert_eq!(first.retry, None);
    assert_eq!(credential(&pool, 2).await, second);

    // The consumed credential presented again.
    assert_eq!(rotate(&pool, &rotation(1, "fam_1_x", 9)).await, None);
    // A successor ID or token hash already stored writes nothing.
    for (successor_id, successor, constraint) in [
        ("fam_1_1", 9, "cli_refresh_credential_pkey"),
        ("fam_1_x", 1, "cli_refresh_credential_token_hash_key"),
    ] {
        let err = test_support::rotate_cli_refresh_credential(
            &pool,
            &rotation(2, successor_id, successor),
        )
        .await
        .unwrap_err();
        assert!(already(constraint)(&err), "{err:?}");
    }
    // Another client, scopes beyond the approved, another tenant, or
    // another key version.
    let mut other_client = rotation(2, "fam_1_x", 9);
    other_client.oauth_client_id = "cli_x".into();
    let mut wider = rotation(2, "fam_1_x", 9);
    wider.scopes = vec!["read".into(), "admin".into()];
    let mut other_tenant = rotation(2, "fam_1_x", 9);
    other_tenant.tenant_id = "ten_b".into();
    let mut other_version = rotation(2, "fam_1_x", 9);
    other_version.token_hash.version = "k2".into();
    for refused in [other_client, wider, other_tenant, other_version] {
        assert_eq!(rotate(&pool, &refused).await, None, "{refused:?}");
    }
    // Another active provider, both epochs unchanged.
    switch(&pool, "hp_a2").await;
    assert_eq!(rotate(&pool, &rotation(2, "fam_1_x", 9)).await, None);
    switch(&pool, "hp_a").await;
    assert_eq!(stored_family(&pool, "fam_1").await, rotated);
    assert_eq!(credential(&pool, 2).await, second);

    // Within the approved scopes.
    let mut both = rotation(2, "fam_1_3", 3);
    both.scopes = vec!["read".into(), "write".into()];
    let third = rotate(&pool, &both).await.expect("rotated");
    assert_eq!((third.generation, third.scopes.len()), (3, 2));
    // Revoked.
    test_support::revoke_cli_refresh_family(&pool, "ten_a", "fam_1")
        .await
        .unwrap();
    assert_eq!(rotate(&pool, &rotation(3, "fam_1_4", 4)).await, None);
    assert_eq!(credential(&pool, 3).await.consumed_at, None);

    // Idle-expired family, expired credential, a credential behind its
    // family's generation, a consumed current credential, and a dead
    // authentication each.
    let half = "now() + interval '30 minutes'";
    let past = "now() - interval '1 second'";
    let consumed = ", now() - interval '1 minute'";
    let dead = [
        (("fam_idle", "ha_2", past, 1), (0x21, half, "", "")),
        (("fam_expired", "ha_3", half, 1), (0x22, past, "", "")),
        (("fam_behind", "ha_4", half, 2), (0x23, half, "", "")),
        (
            ("fam_consumed", "ha_5", half, 1),
            (0x24, half, ", consumed_at", consumed),
        ),
        (("fam_r", "ha_r", half, 1), (0x25, half, "", "")),
        (("fam_old", "ha_old", half, 1), (0x26, half, "", "")),
        (("fam_e2", "ha_e2", half, 1), (0x27, half, "", "")),
        (("fam_g2", "ha_g2", half, 1), (0x28, half, "", "")),
    ];
    for (raw, first) in dead {
        raw_family(&pool, raw, first).await;
        assert_eq!(
            rotate(&pool, &rotation(first.0, "fam_s", 0x30)).await,
            None,
            "{}",
            raw.0
        );
    }
    // The idle deadline stops at the absolute one: the raw family ends in
    // an hour, which is before an hour after the rotation.
    raw_family(&pool, ("fam_short", "ha_6", half, 1), (0x29, half, "", "")).await;
    let successor = rotate(&pool, &rotation(0x29, "fam_short_2", 0x2A))
        .await
        .expect("rotated");
    let short = stored_family(&pool, "fam_short").await;
    assert_eq!(successor.expires_at, short.absolute_expires_at);
    assert_eq!(short.idle_expires_at, short.absolute_expires_at);
    db.drop([pool]).await;
}

/// A rotation with a receipt records it on the consumed credential; the
/// retry read returns that credential with its envelope only within the
/// window, while its successor is current, its family live, its policy at
/// the issued revision and its authentication live: each condition alone
/// refuses it. The purge clears expired envelopes and keeps the receipts.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_retry_returns_the_same_response_only_within_its_window() {
    let (db, pool) = setup().await;
    native(&pool).await;
    second_provider(&pool).await;
    dead_authentications(&pool).await;
    for id in ["ha_2", "ha_3", "ha_4", "ha_5", "ha_6", "ha_7"] {
        live_authentication(&pool, id).await;
    }
    let (request_id, payload) = (digest("k1", 0x50), digest("k1", 0x51));

    test_support::create_cli_refresh_family(&pool, &family("fam_1", "ha_1", 1))
        .await
        .unwrap();
    let mut with_retry = rotation(1, "fam_1_2", 2);
    with_retry.retry = Some(receipt(0x50));
    let second = rotate(&pool, &with_retry).await.expect("rotated");
    let consumed = credential(&pool, 1).await;
    assert_eq!(consumed.consumed_at, Some(second.issued_at));
    assert_eq!(
        consumed.retry,
        Some(RefreshRetryReceipt {
            request_id_hash: request_id.clone(),
            payload_hash: payload.clone(),
            until: second.issued_at + Duration::from_secs(30),
            successor_generation: 2,
            policy_revision: 1,
            envelope: Some(RetryEnvelope {
                encrypted_response: OpaqueBytes(vec![3; 64]),
                encryption_key_ref: "retry-key-1".into(),
            }),
        })
    );
    assert_eq!(
        retry(&pool, "ten_a", 1, &request_id, &payload)
            .await
            .unwrap(),
        Some(consumed.clone())
    );
    // Another tenant, request ID or payload, or the successor, which has
    // no receipt.
    for (tenant, token, id, body) in [
        ("ten_b", 1, &request_id, &payload),
        ("ten_a", 1, &digest("k1", 0x52), &payload),
        ("ten_a", 1, &request_id, &digest("k1", 0x52)),
        ("ten_a", 2, &request_id, &payload),
    ] {
        assert_eq!(
            retry(&pool, tenant, token, id, body).await.unwrap(),
            None,
            "{tenant} {token} {id:?} {body:?}"
        );
    }
    // Mixed key versions are refused before any statement.
    for (id, body) in [
        (digest("k2", 0x50), payload.clone()),
        (request_id.clone(), digest("k2", 0x51)),
    ] {
        let err = retry(&pool, "ten_a", 1, &id, &body).await.unwrap_err();
        assert!(other()(&err), "{err:?}");
    }
    let mut mixed = rotation(2, "fam_1_x", 9);
    let mut mixed_receipt = receipt(0x52);
    mixed_receipt.payload_hash.version = "k2".into();
    mixed.retry = Some(mixed_receipt);
    let err = test_support::rotate_cli_refresh_credential(&pool, &mixed)
        .await
        .unwrap_err();
    assert!(other()(&err), "{err:?}");
    // Another active provider, both epochs unchanged.
    switch(&pool, "hp_a2").await;
    assert_eq!(
        retry(&pool, "ten_a", 1, &request_id, &payload)
            .await
            .unwrap(),
        None
    );
    switch(&pool, "hp_a").await;
    // The successor rotated.
    rotate(&pool, &rotation(2, "fam_1_3", 3))
        .await
        .expect("rotated");
    assert_eq!(
        retry(&pool, "ten_a", 1, &request_id, &payload)
            .await
            .unwrap(),
        None
    );

    // A revoked family.
    test_support::create_cli_refresh_family(&pool, &family("fam_2", "ha_2", 4))
        .await
        .unwrap();
    let mut with_retry = rotation(4, "fam_2_2", 5);
    with_retry.retry = Some(receipt(0x50));
    rotate(&pool, &with_retry).await.expect("rotated");
    assert!(
        retry(&pool, "ten_a", 4, &request_id, &payload)
            .await
            .unwrap()
            .is_some()
    );
    test_support::revoke_cli_refresh_family(&pool, "ten_a", "fam_2")
        .await
        .unwrap();
    assert_eq!(
        retry(&pool, "ten_a", 4, &request_id, &payload)
            .await
            .unwrap(),
        None
    );

    // Receipts as the owner: idle-expired, the window passed, the envelope
    // purged within the window, the family past the successor, and a
    // revoked authentication; then a live one.
    let half = "now() + interval '30 minutes'";
    let hour = "now() + interval '1 hour'";
    let open = raw_receipt(
        "now() - interval '5 seconds'",
        "now() + interval '25 seconds'",
        true,
    );
    let passed = raw_receipt(
        "now() - interval '1 minute'",
        "now() - interval '31 seconds'",
        true,
    );
    let purged = raw_receipt(
        "now() - interval '5 seconds'",
        "now() + interval '25 seconds'",
        false,
    );
    for (id, authentication, idle, generation, token, values) in [
        (
            "fam_idle",
            "ha_3",
            "now() - interval '1 second'",
            2,
            0x31,
            &open,
        ),
        ("fam_passed", "ha_4", half, 2, 0x32, &passed),
        ("fam_purged", "ha_5", half, 2, 0x33, &purged),
        ("fam_ahead", "ha_7", half, 3, 0x35, &open),
        ("fam_r", "ha_r", half, 2, 0x36, &open),
        // An expired authentication, not revoked; one at another provider
        // epoch; one at another tenant generation.
        ("fam_old", "ha_old", half, 2, 0x37, &open),
        ("fam_e2", "ha_e2", half, 2, 0x38, &open),
        ("fam_g2", "ha_g2", half, 2, 0x39, &open),
    ] {
        raw_family(
            &pool,
            (id, authentication, idle, generation),
            (token, hour, RECEIPT_COLUMNS, values),
        )
        .await;
        assert_eq!(
            retry(&pool, "ten_a", token, &request_id, &payload)
                .await
                .unwrap(),
            None,
            "{id}"
        );
    }
    raw_family(
        &pool,
        ("fam_live", "ha_6", half, 2),
        (0x34, hour, RECEIPT_COLUMNS, &open),
    )
    .await;
    assert!(
        retry(&pool, "ten_a", 0x34, &request_id, &payload)
            .await
            .unwrap()
            .is_some()
    );

    // The purge: only the envelope whose window passed; its receipt stays.
    let before = credential(&pool, 0x32).await;
    assert_eq!(
        test_support::purge_expired_refresh_retry_envelopes(&pool, "ten_b")
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        test_support::purge_expired_refresh_retry_envelopes(&pool, "ten_a")
            .await
            .unwrap(),
        1
    );
    let after = credential(&pool, 0x32).await;
    let receipt_after = after.retry.clone().expect("a receipt");
    assert_eq!(receipt_after.envelope, None);
    assert_eq!(
        RefreshRetryReceipt {
            envelope: None,
            ..before.retry.clone().expect("a receipt")
        },
        receipt_after
    );
    assert!(
        credential(&pool, 0x34)
            .await
            .retry
            .unwrap()
            .envelope
            .is_some()
    );
    assert_eq!(
        test_support::purge_expired_refresh_retry_envelopes(&pool, "ten_a")
            .await
            .unwrap(),
        0
    );

    // The policy past the issued revision.
    test_support::update_human_access_policy_status(&pool, "ten_a", "hap_1", 1, Status::Disabled)
        .await
        .unwrap();
    assert_eq!(
        retry(&pool, "ten_a", 0x34, &request_id, &payload)
            .await
            .unwrap(),
        None
    );
    db.drop([pool]).await;
}

/// Sets the refresh limits of `hap_1` (SQL) at the next revision, as the
/// owner: no writer changes them yet.
fn tighten(absolute: &str, idle: &str) -> String {
    format!(
        "UPDATE human_access_policy SET refresh_absolute_limit_seconds = {absolute}, \
         refresh_idle_timeout_seconds = {idle}, revision = revision + 1 WHERE id = 'hap_1'"
    )
}

/// A family takes the policy's limits at the approved revision, or the
/// caller's where they are stricter.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_family_takes_the_stricter_of_the_policy_and_the_caller_limits() {
    let (db, pool) = setup().await;
    native(&pool).await;
    live_authentication(&pool, "ha_2").await;
    run(&pool, &tighten("600", "60")).await;
    for (id, authentication, token, absolute, idle, expected) in [
        ("fam_1", "ha_1", 1, 12 * 3600, 3600, (600, 60)),
        ("fam_2", "ha_2", 2, 300, 30, (300, 30)),
    ] {
        let mut new = family(id, authentication, token);
        new.human_access_policy_revision = 2;
        new.absolute_lifetime = Duration::from_secs(absolute);
        new.idle_timeout_seconds = idle;
        let created = test_support::create_cli_refresh_family(&pool, &new)
            .await
            .unwrap();
        let after = |at: SystemTime| at.duration_since(created.created_at).unwrap().as_secs();
        assert_eq!(
            (
                after(created.absolute_expires_at),
                created.idle_timeout_seconds
            ),
            (expected.0, expected.1),
            "{id}"
        );
        assert_eq!(
            after(created.idle_expires_at),
            u64::try_from(expected.1).unwrap(),
            "{id}"
        );
    }
    db.drop([pool]).await;
}

/// A family created while a tightening of its policy is uncommitted waits
/// for it and is refused; one created first is narrowed by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_family_and_a_tightening_of_its_policy_serialize() {
    let (db, pool) = setup().await;
    native(&pool).await;
    live_authentication(&pool, "ha_2").await;

    let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
    let mut tightening = first.begin().await.unwrap();
    sqlx::query(AssertSqlSafe(tighten("600", "60")))
        .execute(&mut *tightening)
        .await
        .unwrap();
    let writer = tokio::spawn(async move {
        let new = family("fam_1", "ha_1", 1);
        let outcome = test_support::create_cli_refresh_family(&mut second, &new).await;
        (outcome, second)
    });
    wait_until_blocked(&pool, second_pid, first_pid).await;
    tightening.commit().await.unwrap();
    let (outcome, second) = writer.await.unwrap();
    assert!(matches!(outcome, Err(RegistryError::StaleRevision)));
    drop((first, second));

    // The other way round: the tightening waits, and its narrowing sees the
    // family.
    let mut new = family("fam_2", "ha_2", 2);
    new.human_access_policy_revision = 2;
    new.absolute_lifetime = Duration::from_secs(600);
    new.idle_timeout_seconds = 60;
    let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
    let mut creating = first.begin().await.unwrap();
    test_support::create_cli_refresh_family(&mut *creating, &new)
        .await
        .unwrap();
    let writer = tokio::spawn(async move {
        let mut tightening = second.begin().await.unwrap();
        sqlx::query(AssertSqlSafe(tighten("300", "30")))
            .execute(&mut *tightening)
            .await
            .unwrap();
        let narrowed = test_support::narrow_cli_refresh_families(
            &mut *tightening,
            "ten_a",
            "cli_a",
            "rs_1",
            Duration::from_secs(300),
            30,
        )
        .await
        .unwrap();
        tightening.commit().await.unwrap();
        drop(second);
        narrowed
    });
    wait_until_blocked(&pool, second_pid, first_pid).await;
    creating.commit().await.unwrap();
    let narrowed = writer.await.unwrap();
    assert_eq!(narrowed.len(), 1);
    assert_eq!(narrowed[0].idle_timeout_seconds, 30);
    drop(first);
    db.drop([pool]).await;
}

/// The narrowed idle deadline counts from the last rotation, not from the
/// narrowing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn narrowing_counts_the_idle_timeout_from_the_last_rotation() {
    let (db, pool) = setup().await;
    native(&pool).await;
    test_support::create_cli_refresh_family(&pool, &family("fam_1", "ha_1", 1))
        .await
        .unwrap();
    run(&pool, "SELECT pg_sleep(1.1)").await;
    let successor = rotate(&pool, &rotation(1, "fam_1_2", 2))
        .await
        .expect("rotated");
    run(&pool, "SELECT pg_sleep(1.1)").await;
    let narrowed = test_support::narrow_cli_refresh_families(
        &pool,
        "ten_a",
        "cli_a",
        "rs_1",
        Duration::from_secs(3600),
        600,
    )
    .await
    .unwrap();
    assert_eq!(
        narrowed[0].idle_expires_at,
        successor.issued_at + Duration::from_secs(600)
    );
    // Idle longer than the new timeout already: expired at once.
    let narrowed = test_support::narrow_cli_refresh_families(
        &pool,
        "ten_a",
        "cli_a",
        "rs_1",
        Duration::from_secs(3600),
        1,
    )
    .await
    .unwrap();
    assert_eq!(
        narrowed[0].idle_expires_at,
        successor.issued_at + Duration::from_secs(1)
    );
    assert_eq!(live_family(&pool, "ha_1").await, None);
    assert_eq!(rotate(&pool, &rotation(2, "fam_1_3", 3)).await, None);
    db.drop([pool]).await;
}

/// A narrowing that waits for a rotation counts from that rotation's issue:
/// limits looser than the family's leave its new idle deadline as it is.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_narrowing_that_waited_for_a_rotation_counts_from_it() {
    let (db, pool) = setup().await;
    native(&pool).await;
    let created = test_support::create_cli_refresh_family(&pool, &family("fam_1", "ha_1", 1))
        .await
        .unwrap();
    assert_eq!(created.last_issued_at, created.created_at);
    run(&pool, "SELECT pg_sleep(1.1)").await;
    let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
    let mut tx = first.begin().await.unwrap();
    let successor =
        test_support::rotate_cli_refresh_credential(&mut *tx, &rotation(1, "fam_1_2", 2))
            .await
            .unwrap()
            .expect("rotated");
    let writer = tokio::spawn(async move {
        test_support::narrow_cli_refresh_families(
            &mut second,
            "ten_a",
            "cli_a",
            "rs_1",
            Duration::from_secs(6 * 3600),
            7200,
        )
        .await
        .unwrap()
    });
    wait_until_blocked(&pool, second_pid, first_pid).await;
    tx.commit().await.unwrap();
    let narrowed = writer.await.unwrap();
    assert_eq!(narrowed[0].last_issued_at, successor.issued_at);
    assert_eq!(narrowed[0].idle_expires_at, successor.expires_at);
    drop(first);
    db.drop([pool]).await;
}

/// Narrowing lowers the limits of the unrevoked families of one client and
/// audience and never raises any; a limit narrowed into the past expires
/// the family.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn narrowing_only_tightens_the_unrevoked_families_of_a_policy() {
    let (db, pool) = setup().await;
    native(&pool).await;
    for id in ["ha_2", "ha_3"] {
        live_authentication(&pool, id).await;
    }
    test_support::create_oauth_client(&pool, &client("cli_b", "ten_a", "c-b", &["rs_1"]))
        .await
        .unwrap();
    test_support::create_human_access_policy(
        &pool,
        &policy(
            "hap_2",
            "ten_a",
            "rs_1",
            PolicyConsumer::OAuthClient("cli_b".into()),
        ),
    )
    .await
    .unwrap();
    let first = test_support::create_cli_refresh_family(&pool, &family("fam_1", "ha_1", 1))
        .await
        .unwrap();
    test_support::create_cli_refresh_family(&pool, &family("fam_2", "ha_2", 2))
        .await
        .unwrap();
    let revoked = test_support::revoke_cli_refresh_family(&pool, "ten_a", "fam_2")
        .await
        .unwrap();
    let mut other_client = family("fam_3", "ha_3", 3);
    other_client.oauth_client_id = "cli_b".into();
    let other_client = test_support::create_cli_refresh_family(&pool, &other_client)
        .await
        .unwrap();
    let narrow = |tenant: &'static str, client: &'static str, absolute: u64, idle: i32| {
        let pool = pool.clone();
        async move {
            test_support::narrow_cli_refresh_families(
                &pool,
                tenant,
                client,
                "rs_1",
                Duration::from_secs(absolute),
                idle,
            )
            .await
        }
    };

    // Looser limits extend nothing.
    assert_eq!(
        narrow("ten_a", "cli_a", 86_400, 7200).await.unwrap(),
        std::slice::from_ref(&first)
    );
    // Tighter limits narrow the one unrevoked family of the client.
    let narrowed = narrow("ten_a", "cli_a", 6 * 3600, 600).await.unwrap();
    assert_eq!(narrowed.len(), 1);
    let narrowed = &narrowed[0];
    assert_eq!(narrowed.id, "fam_1");
    assert_eq!(
        narrowed
            .absolute_expires_at
            .duration_since(first.created_at)
            .unwrap(),
        Duration::from_secs(6 * 3600)
    );
    assert_eq!(narrowed.idle_timeout_seconds, 600);
    assert!(narrowed.idle_expires_at < first.idle_expires_at);
    assert!(
        narrowed
            .idle_expires_at
            .duration_since(first.created_at)
            .unwrap()
            < Duration::from_secs(660)
    );
    assert_eq!(stored_family(&pool, "fam_2").await, revoked);
    assert_eq!(stored_family(&pool, "fam_3").await, other_client);
    for (tenant, client) in [("ten_b", "cli_a"), ("ten_a", "cli_c")] {
        assert!(narrow(tenant, client, 3600, 60).await.unwrap().is_empty());
    }
    // Zero limits are refused, and nothing changes.
    for (absolute, idle, constraint) in [
        (0, 600, "cli_refresh_family_absolute_lifetime_check"),
        // A zero idle timeout fails the deadline's check first.
        (6 * 3600, 0, "cli_refresh_family_idle_deadline_check"),
    ] {
        let err = narrow("ten_a", "cli_a", absolute, idle).await.unwrap_err();
        assert!(invariant(InvariantKind::Check, constraint)(&err), "{err:?}");
    }
    assert_eq!(&stored_family(&pool, "fam_1").await, narrowed);
    // Narrowed into the past (a second after its creation, which has
    // passed): expired.
    run(&pool, "SELECT pg_sleep(1.1)").await;
    let expired = narrow("ten_a", "cli_a", 1, 600).await.unwrap();
    assert_eq!(
        expired[0]
            .absolute_expires_at
            .duration_since(first.created_at)
            .unwrap(),
        Duration::from_secs(1)
    );
    assert_eq!(expired[0].idle_expires_at, expired[0].absolute_expires_at);
    assert_eq!(live_family(&pool, "ha_1").await, None);
    assert_eq!(rotate(&pool, &rotation(1, "fam_1_2", 4)).await, None);
    db.drop([pool]).await;
}

/// Two rotations of one credential compete: the second waits for the first
/// one's open transaction. If the first commits, the second gets `None`; if
/// it rolls back, the second wins. Either way the family has one successor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn two_rotations_compete_for_one_credential() {
    let (db, pool) = setup().await;
    native(&pool).await;
    live_authentication(&pool, "ha_2").await;
    for (commit, id, authentication, token) in
        [(true, "fam_1", "ha_1", 1), (false, "fam_2", "ha_2", 11)]
    {
        test_support::create_cli_refresh_family(&pool, &family(id, authentication, token))
            .await
            .unwrap();
        let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
        let mut tx = first.begin().await.unwrap();
        let won = test_support::rotate_cli_refresh_credential(
            &mut *tx,
            &rotation(token, &format!("{id}_a"), token + 1),
        )
        .await
        .unwrap();
        assert!(won.is_some());
        let competing = rotation(token, &format!("{id}_b"), token + 2);
        let waiting = tokio::spawn(async move {
            let outcome =
                test_support::rotate_cli_refresh_credential(&mut second, &competing).await;
            (outcome, second)
        });
        wait_until_blocked(&pool, second_pid, first_pid).await;
        if commit {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let (outcome, second) = waiting.await.unwrap();
        let outcome = outcome.unwrap();
        let (winner, loser) = if commit {
            (token + 1, token + 2)
        } else {
            (token + 2, token + 1)
        };
        assert_eq!(
            outcome.map(|c| c.token_hash),
            (!commit).then(|| digest("k1", winner))
        );
        assert_eq!(stored_family(&pool, id).await.current_generation, 2);
        let successor = credential(&pool, winner).await;
        assert_eq!(
            (successor.generation, successor.parent_id),
            (2, Some(format!("{id}_1")))
        );
        assert!(matches!(
            human::get_cli_refresh_credential(&pool, "ten_a", &digest("k1", loser)).await,
            Err(RegistryError::NotFound)
        ));
        assert_eq!(
            credential(&pool, token).await.consumed_at,
            Some(successor.issued_at)
        );
        drop((first, second));
    }
    db.drop([pool]).await;
}

/// A rotation that waits for the family's lock across the idle deadline is
/// judged when it gets the lock, not when it started: the repository's
/// returns `None`, a raw `UPDATE` is refused, and nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_rotation_that_waits_past_the_idle_deadline_extends_nothing() {
    let (db, pool) = setup().await;
    native(&pool).await;
    live_authentication(&pool, "ha_2").await;
    for (raw, id, authentication, token) in
        [(false, "fam_1", "ha_1", 1), (true, "fam_2", "ha_2", 11)]
    {
        let mut new = family(id, authentication, token);
        new.idle_timeout_seconds = 3;
        let created = test_support::create_cli_refresh_family(&pool, &new)
            .await
            .unwrap();
        let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
        let mut tx = first.begin().await.unwrap();
        sqlx::query("SELECT FROM cli_refresh_family WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let competing = rotation(token, &format!("{id}_2"), token + 1);
        let waiting = tokio::spawn(async move {
            let outcome = if raw {
                sqlx::query(
                    "UPDATE cli_refresh_family SET current_generation = current_generation + 1, \
                     idle_expires_at = statement_timestamp() + interval '3 seconds' \
                     WHERE id = $1",
                )
                .bind(id)
                .execute(&mut second)
                .await
                .map(|_| None)
                .map_err(RegistryError::from)
            } else {
                test_support::rotate_cli_refresh_credential(&mut second, &competing).await
            };
            (outcome, second)
        });
        wait_until_blocked(&pool, second_pid, first_pid).await;
        // Past the idle deadline, by the database's clock.
        run(&pool, "SELECT pg_sleep(3.5)").await;
        tx.rollback().await.unwrap();
        let (outcome, second) = waiting.await.unwrap();
        if raw {
            assert!(outcome.is_err(), "{outcome:?}");
        } else {
            assert_eq!(outcome.unwrap(), None);
        }
        assert_eq!(stored_family(&pool, id).await, created);
        assert_eq!(credential(&pool, token).await.consumed_at, None);
        drop((first, second));
    }
    db.drop([pool]).await;
}

/// Two approvals of one request compete: the second waits for the first
/// one's open transaction. If the first commits, the second gets `None`; if
/// it rolls back, the second wins. Either way the request has one code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn two_approvals_compete_for_one_request() {
    let (db, pool) = setup().await;
    native(&pool).await;
    for (commit, id, handle) in [(true, "nar_1", 1), (false, "nar_2", 2)] {
        RawRequest::new(id, handle, handle).insert(&pool).await;
        let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
        let mut tx = first.begin().await.unwrap();
        let won = test_support::approve_authorization_request(
            &mut *tx,
            "ten_a",
            &digest("k1", handle),
            &digest("k1", handle),
            &request_digest(),
            &code(handle * 10),
        )
        .await
        .unwrap();
        assert!(won.is_some());
        let waiting = tokio::spawn(async move {
            let outcome = test_support::approve_authorization_request(
                &mut second,
                "ten_a",
                &digest("k1", handle),
                &digest("k1", handle),
                &request_digest(),
                &code(handle * 10 + 1),
            )
            .await;
            (outcome, second)
        });
        wait_until_blocked(&pool, second_pid, first_pid).await;
        if commit {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let (outcome, second) = waiting.await.unwrap();
        let (winner, loser) = if commit {
            (handle * 10, handle * 10 + 1)
        } else {
            (handle * 10 + 1, handle * 10)
        };
        assert_eq!(
            outcome.unwrap().map(|c| c.code_hash),
            (!commit).then(|| digest("k1", winner))
        );
        assert_eq!(
            human::get_authorization_code(&pool, "ten_a", &digest("k1", winner))
                .await
                .unwrap()
                .request_id,
            id
        );
        assert!(matches!(
            human::get_authorization_code(&pool, "ten_a", &digest("k1", loser)).await,
            Err(RegistryError::NotFound)
        ));
        assert_eq!(
            human::get_authorization_request(&pool, "ten_a", id)
                .await
                .unwrap()
                .confirmation_status,
            ConfirmationStatus::Approved
        );
        drop((first, second));
    }
    db.drop([pool]).await;
}

/// An approval whose binding a new native start consumes while it runs
/// approves and consumes the request but issues no code (fail closed); if
/// that start rolls back, the approval issues its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_whose_binding_is_consumed_issues_no_code() {
    let (db, pool) = setup().await;
    native(&pool).await;
    for (commit, id, handle) in [(true, "nar_1", 1), (false, "nar_2", 2)] {
        RawRequest::new(id, handle, handle).insert(&pool).await;
        let ((mut first, first_pid), (mut second, second_pid)) = two_connections(&pool).await;
        let mut tx = first.begin().await.unwrap();
        test_support::consume_browser_flow_binding(
            &mut *tx,
            "ten_a",
            FlowKind::Native,
            None,
            &digest("k1", handle),
        )
        .await
        .unwrap()
        .expect("consumed");
        let waiting = tokio::spawn(async move {
            let outcome = test_support::approve_authorization_request(
                &mut second,
                "ten_a",
                &digest("k1", handle),
                &digest("k1", handle),
                &request_digest(),
                &code(handle * 10),
            )
            .await;
            (outcome, second)
        });
        wait_until_blocked(&pool, second_pid, first_pid).await;
        if commit {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let (outcome, second) = waiting.await.unwrap();
        assert_eq!(outcome.unwrap().is_some(), !commit);
        assert_eq!(
            human::get_authorization_code(&pool, "ten_a", &digest("k1", handle * 10))
                .await
                .is_ok(),
            !commit
        );
        let request = human::get_authorization_request(&pool, "ten_a", id)
            .await
            .unwrap();
        assert_eq!(request.confirmation_status, ConfirmationStatus::Approved);
        assert!(request.consumed_at.is_some());
        assert!(binding_consumed(&pool, handle).await);
        drop((first, second));
    }
    db.drop([pool]).await;
}
