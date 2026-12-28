//! The `persistence::human` repositories against a real PostgreSQL server:
//! round trips, tenant scoping, compare-and-set, the typed refusals, the
//! live read of an authentication (revocation, expiry, the provider's
//! `auth_epoch` and the tenant's `auth_generation`) and the writers as the
//! runtime role. The schema itself is `schema_human_anchors.rs`'s.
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
        self, HumanAuthentication, NewApplicationOrigin, NewHumanAccessPolicy,
        NewHumanAuthentication, NewHumanProvider, NewOAuthClient, OriginSecurity,
        OriginSecurityTarget, PolicyConsumer, test_support,
    },
    registry::{InvariantKind, JsonObject, RegistryError, Status},
};
use sqlx::AssertSqlSafe;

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
