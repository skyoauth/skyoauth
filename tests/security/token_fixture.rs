//! Shared fixture of the scenarios that exchange a proof at `POST
//! /oauth/token` (the M2 "exchange" stages): the built `skyoauth-service`
//! run as a token-issuing replica on a test database, with an issuer key
//! generated at run time and the exchange login, and two tenants that
//! exchange `uploaded_jwks` reusable proofs. Not a scenario: it holds no
//! test.
//!
//! The server is started as `security::a48_server_start` starts it
//! ([`launch`]): `SKYOAUTH_SERVICE_BIN` names the built binary; it must
//! be set, so a test fails, never skips, without it. The database state a
//! running replica needs and no route writes is set by the owner's pool: the
//! active issuer key before the start, the audit sink digest after it, and
//! the records through the bare registry writers.
//!
//! Both tenants have the same object graph, their sources the same issuer,
//! audience and key, so only the tenant tells their records apart. The source
//! and grant IDs are the service's generated ones: [`selector`] gives the ID
//! of the name used below. Every other ID carries the tenant's suffix
//! ([`Side::id`]). Per tenant:
//!
//! - workloads `wld_a` and `wld_b`, services `svc_1` and `svc_2` with their
//!   identities (at most `read` and `write`, on `rs_1`);
//! - resource servers `rs_1` and `rs_2`, assigned to the tenant, and `rs_3`,
//!   not assigned; each defines `read`, `write` and `admin`, and an
//!   assignment allows `read` and `write`;
//! - one keyset with one version holding [`KEY`], and the source `src`;
//! - bindings `bnd_a` (`sub` = [`JOB_A`], `wld_a`) and `bnd_b` (`sub` =
//!   [`JOB_B`], `wld_b`);
//! - grants on `rs_1` with `read` and `write`, default `read`: `grt_direct`
//!   (`wld_a`), `grt_svc1` and `grt_svc2` (`wld_a` to each service),
//!   `grt_b_svc1` (`wld_b` to `svc_1`), and `grt_nodef` (`wld_a` direct,
//!   no default scopes).

use std::{
    ffi::OsString,
    fs,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    encoding::AsDer as _,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use skyoauth_scenarios::{
    jws::{b64url, b64url_decode},
    pg::{TestDb, login_url},
};
use skyoauth_service::ids::{IdGenerator as _, IdKind, test_support::SequentialIds};
use skyoauth_service::persistence::{
    self, PgPool,
    registry::{
        self, ActivationState, AssertionProfile, BindingProfile, GrantMode, JsonObject,
        NewAudienceTenantAssignment, NewPrincipal, NewPrincipalBinding, NewResourceServer,
        NewServiceGrant, NewServiceIdentity, NewTenant, NewTrustKeyset, NewTrustKeysetVersion,
        NewTrustSource, PrincipalKind, Profile, ReplayMode, Status, TrustSourceKind,
    },
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};

use super::{
    a48_server_start::{Server, launch},
    grant_fixture::changes,
    selection_fixture::{A, B, Side},
    tls_fixture::{DEFAULT_BUNDLES, PrivateDir, listener_variables},
};
use crate::harness::admin_tls::Fixture;

pub(super) const ISSUER: &str = "https://identity.example.com";
pub(super) const SOURCE_ISSUER: &str = "https://jobs.partner.example";
pub(super) const SOURCE_AUDIENCE: &str = "https://skyoauth.example";
pub(super) const JOB_A: &str = "job:a";
pub(super) const JOB_B: &str = "job:b";
pub(super) const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
/// The signing seed and `kid` of the key both tenants' keysets hold.
pub(super) const KEY: (u8, &str) = (7, "k1");

const DIRECT_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const DELEGATION_GRANT: &str = "urn:skyoauth:params:oauth:grant-type:service-delegation";
/// A bound on the start and on one answer; never reached by a passing run.
const GUARD: Duration = Duration::from_secs(60);

/// The public JWK of the Ed25519 key of `seed`.
pub(super) fn jwk((seed, kid): (u8, &str)) -> Value {
    let key = SigningKey::from_bytes(&[seed; 32]);
    json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
           "x": b64url(key.verifying_key().as_bytes())})
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A proof of `sub` signed by the key of `seed` under `kid`, valid for ten
/// minutes. No two calls give the same bytes.
pub(super) fn proof_by((seed, kid): (u8, &str), sub: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let now = unix_now();
    let header = json!({"alg": "EdDSA", "kid": kid}).to_string();
    let claims = json!({
        "iss": SOURCE_ISSUER, "aud": SOURCE_AUDIENCE, "sub": sub,
        "iat": now, "exp": now + 600, "n": NEXT.fetch_add(1, Ordering::Relaxed),
    })
    .to_string();
    let input = format!(
        "{}.{}",
        b64url(header.as_bytes()),
        b64url(claims.as_bytes())
    );
    let signature = SigningKey::from_bytes(&[seed; 32]).sign(input.as_bytes());
    format!("{input}.{}", b64url(&signature.to_bytes()))
}

/// [`proof_by`] the enrolled key.
pub(super) fn proof(sub: &str) -> String {
    proof_by(KEY, sub)
}

/// A token request as its form parameters.
#[derive(Clone)]
pub(super) struct Request(Vec<(&'static str, String)>);

impl Request {
    fn exchange(
        grant_type: &str,
        names: [&'static str; 2],
        proof: &str,
        side: Side,
        grant: &str,
    ) -> Self {
        Self(vec![
            ("grant_type", grant_type.into()),
            (names[0], proof.into()),
            (names[1], JWT.into()),
            ("skyoauth_trust_source", selector(side, "src")),
            ("skyoauth_grant_id", selector(side, grant)),
            ("audience", audience(side, "rs_1")),
        ])
    }

    /// A direct exchange of `proof` through grant `grant` of `side`, for
    /// `rs_1`, with no `scope`.
    pub(super) fn direct(proof: &str, side: Side, grant: &str) -> Self {
        let names = ["subject_token", "subject_token_type"];
        Self::exchange(DIRECT_GRANT, names, proof, side, grant)
    }

    /// [`Request::direct`], as a service delegation.
    pub(super) fn delegation(proof: &str, side: Side, grant: &str) -> Self {
        let names = ["actor_token", "actor_token_type"];
        Self::exchange(DELEGATION_GRANT, names, proof, side, grant)
    }

    /// With `name` set to `value`, replacing any value it had.
    pub(super) fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.0.retain(|(other, _)| *other != name);
        self.0.push((name, value.into()));
        self
    }

    fn body(&self) -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&self.0)
            .finish()
    }
}

/// The source and the grants, whose IDs a request names: each has the ID the
/// service's generator gives it (API-011), the same on every run.
const SELECTORS: [(IdKind, &str); 10] = [
    (IdKind::TrustSource, "src"),
    (IdKind::ServiceGrant, "grt_direct"),
    (IdKind::ServiceGrant, "grt_svc1"),
    (IdKind::ServiceGrant, "grt_svc2"),
    (IdKind::ServiceGrant, "grt_b_svc1"),
    (IdKind::ServiceGrant, "grt_nodef"),
    // Created by single tests.
    (IdKind::ServiceGrant, "grt_both"),
    (IdKind::ServiceGrant, "grt_match"),
    (IdKind::ServiceGrant, "grt_multi"),
    (IdKind::ServiceGrant, "grt_imp"),
];

/// The generated ID of the source or grant `base` of `side`.
pub(super) fn selector(side: Side, base: &str) -> String {
    let at = SELECTORS.iter().position(|(_, other)| *other == base);
    let at = at.unwrap_or_else(|| panic!("{base} has no generated ID"));
    let ids = SequentialIds::with_seed(if side.tenant == A.tenant { 1 } else { 2 });
    // Every earlier one is drawn too: each draw moves its kind's counter.
    let mut id = String::new();
    for (kind, _) in &SELECTORS[..=at] {
        id = ids.new_id(*kind).unwrap();
    }
    id
}

/// The audience URI of resource server `base` of `side`.
pub(super) fn audience(side: Side, base: &str) -> String {
    format!("https://{}.example", side.id(base).replace('_', "-"))
}

/// The answer to a token request.
pub(super) struct Reply {
    pub(super) status: u16,
    head: String,
    pub(super) body: Value,
}

impl Reply {
    /// Asserts the refusal `code` with status 400 and no token.
    pub(super) fn assert_refused(&self, code: &str, case: &str) {
        assert_eq!(self.status, 400, "{case}: {}", self.body);
        assert_eq!(self.body["error"], code, "{case}: {}", self.body);
        assert_eq!(self.body.get("access_token"), None, "{case}");
    }

    /// Asserts the success shape and returns the token's claims.
    pub(super) fn claims(&self, case: &str) -> Value {
        assert_eq!(self.status, 200, "{case}: {}", self.body);
        assert!(
            self.head.contains("cache-control: no-store"),
            "{case}: {}",
            self.head
        );
        assert_eq!(self.body["token_type"], "Bearer", "{case}");
        assert_eq!(self.body["issued_token_type"], ACCESS_TOKEN, "{case}");
        assert_eq!(self.body.get("refresh_token"), None, "{case}");
        let token = self.body["access_token"].as_str().unwrap();
        let claims = b64url_decode(token.split('.').nth(1).unwrap()).unwrap();
        let claims: Value = serde_json::from_slice(&claims).unwrap();
        assert_eq!(claims["iss"], ISSUER, "{case}");
        assert_eq!(claims["scope"], self.body["scope"], "{case}");
        claims
    }
}

/// What the database holds of one issued token: the issuance record and the
/// policy revision it names.
#[derive(Debug, PartialEq, sqlx::FromRow)]
pub(super) struct Record {
    pub(super) tenant_id: String,
    pub(super) grant_id: String,
    pub(super) mode: String,
    pub(super) sub: String,
    pub(super) act_sub: Option<String>,
    pub(super) audience: String,
    pub(super) selected_binding_id: String,
    pub(super) revision_grant_id: String,
    pub(super) effective_scopes: Vec<String>,
}

/// The running replica and its database.
pub(super) struct Exchange {
    db: TestDb,
    /// The owner's pool, for the records and the read-only SQL.
    pub(super) pool: PgPool,
    address: String,
    _server: Server,
    _files: PrivateDir,
}

/// A new P-256 issuer key: its PKCS#8 PEM and `SubjectPublicKeyInfo`.
fn issuer_key() -> (String, Vec<u8>) {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let der = pair.to_pkcs8v1().unwrap();
    let spki = pair.public_key().as_der().unwrap().as_ref().to_vec();
    // PEM wants standard base64; the JWS alphabet differs in two characters
    // and the padding.
    let mut body = b64url(der.as_ref()).replace('-', "+").replace('_', "/");
    while !body.len().is_multiple_of(4) {
        body.push('=');
    }
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    (pem, spki)
}

/// Registers `spki` as the active issuer key in the file `issuer.pem`.
async fn activate(pool: &PgPool, spki: &[u8]) {
    sqlx::query(
        "INSERT INTO issuer_key_version (kid, algorithm, public_key, signing_key_reference, \
             published_at, activate_after, signing_state, status, revision) \
         VALUES ('issuer-1', 'ES256', $1, 'issuer.pem', now() - interval '2 days', \
             now() - interval '1 day', 'standby', 'enabled', 1)",
    )
    .bind(spki)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE issuer_key_version SET signing_state = 'active', revision = 2")
        .execute(pool)
        .await
        .unwrap();
}

impl Exchange {
    /// A replica that issues, with both tenants of the module docs.
    pub(super) async fn start() -> Self {
        let mut db = TestDb::create().await;
        let pool = db.pool().await;
        let runtime_url = db.runtime_login_url().await;
        let runtime_role = db.runtime_role_name();
        let (exchange_login, login_pool) = db.create_login_role(&[], 1).await;
        let password = "0123456789abcdef";
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE {exchange_login} PASSWORD '{password}'"
        )))
        .execute(&login_pool)
        .await
        .unwrap();
        login_pool.close().await;
        persistence::apply_exchange_privileges(&pool, &exchange_login, &runtime_role)
            .await
            .unwrap();
        let database: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL").unwrap();
        let exchange_url = login_url(&admin_url, &database, &exchange_login, password);

        let files = PrivateDir::new();
        let (pem, spki) = issuer_key();
        let key_file = files.file("issuer.pem", &pem);
        activate(&pool, &spki).await;
        let socket = files.file("local.sock", "");
        fs::remove_file(&socket).unwrap();
        let tls = Fixture::load();
        let mut variables = listener_variables(&tls, &files, DEFAULT_BUNDLES);
        variables.extend([
            ("SKYOAUTH_DATABASE_URL", OsString::from(runtime_url)),
            (
                "SKYOAUTH_DATABASE_EXCHANGE_URL",
                OsString::from(exchange_url),
            ),
            (
                "SKYOAUTH_SIGNING_KEY_DIR",
                key_file.parent().unwrap().as_os_str().to_owned(),
            ),
            ("SKYOAUTH_ISSUER_URL", OsString::from(ISSUER)),
            ("SKYOAUTH_ADDR", OsString::from("127.0.0.1:0")),
            ("SKYOAUTH_LOCAL_SOCKET", socket.into_os_string()),
            ("RUST_LOG", OsString::from("info")),
            ("NO_COLOR", OsString::from("1")),
        ]);
        let (server, address, _) = tokio::task::spawn_blocking(move || launch(&variables, true))
            .await
            .unwrap();
        let address = address.expect("the public listener");
        // The start wrote the instance's policy row.
        let sinks = sqlx::query(
            "UPDATE instance_security_policy SET audit_sink_config_digest = sha256('sink')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(sinks.rows_affected(), 1);
        for side in [A, B] {
            seed(&pool, side).await;
        }
        Self {
            db,
            pool,
            address,
            _server: server,
            _files: files,
        }
    }

    /// Stops the replica and drops the database.
    pub(super) async fn finish(self) {
        let Self {
            db,
            pool,
            _server: server,
            ..
        } = self;
        drop(server);
        db.drop([pool]).await;
    }

    /// Posts `request` to the public listener.
    pub(super) async fn post(&self, request: &Request) -> Reply {
        let body = request.body();
        let message = format!(
            "POST /oauth/token HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\
             content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        self.send(&message).await
    }

    /// Gets `path` of the public listener.
    pub(super) async fn get(&self, path: &str) -> Reply {
        let message = format!("GET {path} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n");
        self.send(&message).await
    }

    /// Sends `message` on its own connection and reads the answer.
    async fn send(&self, message: &str) -> Reply {
        let mut stream = TcpStream::connect(&self.address).await.unwrap();
        stream.write_all(message.as_bytes()).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(GUARD, stream.read_to_string(&mut answer))
            .await
            .expect("an answer")
            .unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        Reply {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            head: head.to_ascii_lowercase(),
            body: serde_json::from_str(body).unwrap_or_else(|_| panic!("{answer}")),
        }
    }

    /// The number of issuance records.
    pub(super) async fn issued(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM issuance_record")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// The record of the token with `claims`: one row, of the token's `jti`
    /// and policy revision.
    pub(super) async fn record(&self, claims: &Value) -> Record {
        sqlx::query_as(
            "SELECT i.tenant_id, i.grant_id, i.mode, i.sub, i.act_sub, i.audience, \
                 p.selected_binding_id, p.grant_id AS revision_grant_id, \
                 ARRAY(SELECT jsonb_array_elements_text(p.effective_scopes::jsonb)) \
                     AS effective_scopes \
             FROM issuance_record i JOIN policy_revision p ON p.id = i.policy_revision_id \
             WHERE i.jti = $1 AND p.id = $2",
        )
        .bind(claims["jti"].as_str().unwrap())
        .bind(claims["skyoauth_policy_revision"].as_str().unwrap())
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn object(value: Value) -> JsonObject {
    let Value::Object(map) = value else {
        panic!("not an object")
    };
    map.into_iter().collect()
}

/// Binding `base` of workload `actor` of `side` for the subject `sub`.
pub(super) async fn create_binding(
    pool: &PgPool,
    side: Side,
    base: &str,
    actor: &str,
    sub: &str,
    status: Status,
) {
    registry::test_support::create_principal_binding(
        pool,
        &NewPrincipalBinding {
            id: side.id(base),
            tenant_id: side.tenant.into(),
            name: base.replace('_', "-"),
            trust_source_id: selector(side, "src"),
            profile: BindingProfile::GenericProduction,
            claim_match_policy: [("sub".to_string(), sub.to_string())].into(),
            workload_principal_id: side.id(actor),
            status,
        },
    )
    .await
    .unwrap();
}

/// Grant `base` of `side` on `rs_1`: `actor` to `target` (direct without
/// one), listing `bindings`, with `scopes` and `defaults`.
pub(super) async fn create_grant(
    pool: &PgPool,
    side: Side,
    base: &str,
    (actor, target): (&str, Option<&str>),
    bindings: &[&str],
    (scopes, defaults): (&[&str], Option<&[&str]>),
) {
    registry::test_support::create_service_grant(
        pool,
        &NewServiceGrant {
            id: selector(side, base),
            tenant_id: side.tenant.into(),
            name: base.replace('_', "-"),
            actor_principal_id: side.id(actor),
            target_service_id: target.map(|target| side.id(target)),
            mode: if target.is_some() {
                GrantMode::Delegation
            } else {
                GrantMode::Direct
            },
            scopes: strings(scopes),
            default_scopes: defaults.map(strings),
            resource_constraints: JsonObject::new(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: bindings.iter().map(|base| side.id(base)).collect(),
            resource_server_ids: vec![side.id("rs_1")],
        },
    )
    .await
    .unwrap();
}

/// The records of `side` described in the module docs.
async fn seed(pool: &PgPool, side: Side) {
    use registry::test_support as write;

    write::create_tenant(
        pool,
        &NewTenant {
            id: side.tenant.into(),
            name: "Example".into(),
            secret_namespace: side.id("ns"),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (base, kind, name) in [
        ("wld_a", PrincipalKind::Workload, "ci-a"),
        ("wld_b", PrincipalKind::Workload, "ci-b"),
        ("svc_1", PrincipalKind::Service, "deploy-api"),
        ("svc_2", PrincipalKind::Service, "audit-api"),
    ] {
        write::create_principal(
            pool,
            &NewPrincipal {
                id: side.id(base),
                tenant_id: side.tenant.into(),
                kind,
                name: name.into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for base in ["rs_1", "rs_2", "rs_3"] {
        write::create_resource_server(
            pool,
            &NewResourceServer {
                id: side.id(base),
                audience: audience(side, base),
                name: side.id(base),
                allowed_profiles: vec![Profile::Wif],
                scopes: strings(&["read", "write", "admin"]),
                // A WIF token needs the version 1 schema; no dimensions.
                constraint_versions: vec![json!({"version": 1, "dimensions": {}})],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for base in ["rs_1", "rs_2"] {
        write::create_audience_tenant_assignment(
            pool,
            &NewAudienceTenantAssignment {
                id: side.id(&format!("ata_{base}")),
                resource_server_id: side.id(base),
                tenant_id: side.tenant.into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read", "write"]),
                constraint_versions: vec![json!(1)],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (base, name) in [("svc_1", "deploy-api"), ("svc_2", "audit-api")] {
        write::create_service_identity(
            pool,
            &NewServiceIdentity {
                id: side.id(base),
                tenant_id: side.tenant.into(),
                name: name.into(),
                max_scopes: strings(&["read", "write"]),
                max_resource_constraints: JsonObject::new(),
                resource_server_ids: vec![side.id("rs_1")],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    write::create_trust_keyset(
        pool,
        &NewTrustKeyset {
            id: side.id("ks"),
            tenant_id: side.tenant.into(),
            name: "jobs".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    create_version(pool, side, "ksv_1", KEY, (None, None)).await;
    write::create_trust_source(
        pool,
        &NewTrustSource {
            id: selector(side, "src"),
            tenant_id: side.tenant.into(),
            name: "jobs".into(),
            kind: TrustSourceKind::UploadedJwks,
            exact_issuer: SOURCE_ISSUER.into(),
            discovery_url: None,
            jwks_keyset_id: Some(side.id("ks")),
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: strings(&[SOURCE_AUDIENCE]),
            algorithms: Some(strings(&["EdDSA"])),
            proof_bounds: object(json!({"max_lifetime_seconds": 900})),
            assertion_profile: AssertionProfile::ReusableJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    create_binding(pool, side, "bnd_a", "wld_a", JOB_A, Status::Enabled).await;
    create_binding(pool, side, "bnd_b", "wld_b", JOB_B, Status::Enabled).await;
    let both: &[&str] = &["read", "write"];
    let default: Option<&[&str]> = Some(&["read"]);
    for (base, actor, target, binding, defaults) in [
        ("grt_direct", "wld_a", None, "bnd_a", default),
        ("grt_svc1", "wld_a", Some("svc_1"), "bnd_a", default),
        ("grt_svc2", "wld_a", Some("svc_2"), "bnd_a", default),
        ("grt_b_svc1", "wld_b", Some("svc_1"), "bnd_b", default),
        ("grt_nodef", "wld_a", None, "bnd_a", None),
    ] {
        create_grant(
            pool,
            side,
            base,
            (actor, target),
            &[binding],
            (both, defaults),
        )
        .await;
    }
}

/// Sets the status of grant `base` of `side`, keeping its other fields, and
/// returns the grant's new revision.
pub(super) async fn set_grant_status(pool: &PgPool, side: Side, base: &str, status: Status) -> i64 {
    let id = selector(side, base);
    let now = registry::get_service_grant(pool, side.tenant, &id)
        .await
        .unwrap();
    let changes = changes(&now, status, now.activation_state);
    registry::test_support::update_service_grant(pool, side.tenant, &id, now.revision, &changes)
        .await
        .unwrap()
        .revision
}

/// An enabled version `base` of the keyset of `side` holding `key`, with the
/// window `(effective_at, expires_at)`; `None` for now's past and no end.
pub(super) async fn create_version(
    pool: &PgPool,
    side: Side,
    base: &str,
    key: (u8, &str),
    (effective_at, expires_at): (Option<SystemTime>, Option<SystemTime>),
) {
    registry::test_support::create_trust_keyset_version(
        pool,
        &NewTrustKeysetVersion {
            id: side.id(base),
            tenant_id: side.tenant.into(),
            keyset_id: side.id("ks"),
            public_jwks: object(json!({"keys": [jwk(key)]})),
            fingerprint: format!("sha256:{base}-{}", key.1),
            effective_at: effective_at
                .unwrap_or_else(|| UNIX_EPOCH + Duration::from_secs(unix_now() - 3600)),
            expires_at,
            status: Status::Enabled,
            provenance: object(json!({"uploaded_by": "adm_trust"})),
        },
    )
    .await
    .unwrap();
}
