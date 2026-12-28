//! The `persistence::human` repositories against a real PostgreSQL server:
//! round trips, tenant scoping, compare-and-set, the typed refusals, the
//! live read of an authentication (revocation, expiry, the provider's
//! `auth_epoch` and the tenant's `auth_generation`), the one-time consume
//! of a browser flow, the live read, touch and revocation of a session and
//! the writers as the runtime role. The schema itself is
//! `schema_human_anchors.rs`'s and `schema_human_browser_state.rs`'s.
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
        self, FlowKind, HumanAuthentication, KeyedDigest, NewApplicationOrigin,
        NewBrowserFlowBinding, NewHumanAccessPolicy, NewHumanAuthentication, NewHumanProvider,
        NewOAuthClient, NewOidcTransaction, NewSession, OpaqueBytes, OriginSecurity,
        OriginSecurityTarget, PolicyConsumer, Session, test_support,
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

    // A native transaction on its native binding, with no origin.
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
