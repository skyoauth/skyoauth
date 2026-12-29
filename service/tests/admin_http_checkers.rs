//! The checker routes of the admin router (S10a-4) on a real database,
//! driven with `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`): the page of one resource
//! server's checkers (the cursor, `next` and the 1 MiB page budget included,
//! disabled ones listed, another server's never) and the read of one (404
//! for one that does not exist or is another server's); the create (201), a
//! key another checker has (409 `conflict`); the update (200: a rotation, a
//! status change; there is no short disable), a stale `expected_revision`
//! (409 `stale_revision`); the signature algorithm policy, checked after the
//! path, the key and the revision (tasks A65); the tenant set's
//! addition and removal, one tenant at a time, with their refusals (404,
//! 409 `tenant_disabled`, 409 `conflict`, a full set included); the path's
//! resource server, checked after the caller's role and before the
//! library's refusals (404 for a missing one, and for a checker of another
//! server, writing nothing); the database's refusal of any stored value no
//! read decodes; the request checks (400) and the credential and role
//! checks (401, 403), each refusal writing nothing; and the audit chain
//! intact after the writes. The gate is on throughout (the seeded policy):
//! no checker write is gated (D3's open group), so every write applies.
//!
//! The operators, tenants, resource servers, assignments, checkers and
//! policy row are seeded with plain SQL; every other checker and set change
//! comes from the routes.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey},
    identity::canonical_public_identity,
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{ChainVerdict, verify_audit_chain},
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// An instance `security_admin` (`adm_sec1`).
const KEY_SEC1: &str = "spki-sha256:sec1";
/// An instance `auditor` (`adm_aud`).
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `client_admin` (`adm_client`).
const KEY_CLIENT: &str = "spki-sha256:client";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// The disabled credential of an instance `security_admin` (`adm_off`).
const KEY_OFF: &str = "spki-sha256:off";

const ANCHOR: &str = "deployment/operator-ca";

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Bytes that are canonical unpadded base64url but no key the server
/// accepts: the request layer takes them, the library refuses them.
const NOT_A_KEY: &str = "AAEC";

/// The server's clock: one hour after `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0 + 3_600_000_000)
    }
}

fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock))
        .with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of seed `[n; 32]`.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(&SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    der
}

/// The DER `SubjectPublicKeyInfo` of a P-256 key (the RFC 6979 A.2.5
/// public key, uncompressed).
fn p256_spki() -> Vec<u8> {
    const PREFIX: [u8; 27] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    const POINT: [u8; 64] = [
        0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
        0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2,
        0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56,
        0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94,
        0xd4, 0x46, 0x22, 0x99,
    ];
    [&PREFIX[..], &POINT[..]].concat()
}

/// The registered identity of `der`.
fn identity_of(der: &[u8]) -> String {
    canonical_public_identity(der).unwrap()
}

/// Unpadded base64url (RFC 4648 section 5), written out here so the test
/// does not share the decoder it checks.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from(block[0]) << 16 | u32::from(block[1]) << 8 | u32::from(block[2]);
        for index in 0..=chunk.len() {
            let sextet = (bits >> (18 - 6 * index)) & 0x3f;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

/// The checker list of the resource server `rs`.
fn list_uri(rs: &str) -> String {
    format!("/admin/v1/resource-servers/{rs}/checker-identities")
}

/// The checker `id` under the resource server `rs`.
fn item_uri(rs: &str, id: &str) -> String {
    format!("{}/{id}", list_uri(rs))
}

/// The tenant set of the checker `id` under `rs` (its additions).
fn tenants_uri(rs: &str, id: &str) -> String {
    format!("{}/tenants", item_uri(rs, id))
}

/// The tenant `tenant` of the set of the checker `id` under `rs` (its
/// removal).
fn tenant_uri(rs: &str, id: &str, tenant: &str) -> String {
    format!("{}/{tenant}", tenants_uri(rs, id))
}

/// The checker object `id`, as every route answers it.
fn checker(
    (id, rs, identity, algorithm): (&str, &str, &str, &str),
    (tenants, status, revision): (&[&str], &str, i64),
) -> Value {
    json!({
        "id": id, "resource_server_id": rs, "public_mtls_identity": identity,
        "key_algorithm": algorithm, "allowed_tenant_ids": tenants, "status": status,
        "revision": revision,
    })
}

/// A create body of the key `der`.
fn create_body(der: &[u8], status: &str) -> Value {
    json!({"public_key_der": base64url(der), "status": status})
}

/// An update body: `key` (`None` keeps the stored one), `status`,
/// `expected_revision`.
fn update_body(key: Option<&[u8]>, status: &str, expected_revision: i64) -> Value {
    json!({
        "public_key_der": key.map(base64url), "status": status,
        "expected_revision": expected_revision,
    })
}

/// A tenant addition body.
fn tenant_body(tenant: &str, expected_revision: i64) -> Value {
    json!({"tenant_id": tenant, "expected_revision": expected_revision})
}

/// A tenant removal body.
fn remove_body(expected_revision: i64) -> Value {
    json!({"expected_revision": expected_revision})
}

/// `body` with `name` set to `value`.
fn with(mut body: Value, name: &str, value: Value) -> Value {
    body[name] = value;
    body
}

/// `body` without `name`.
fn without(mut body: Value, name: &str) -> Value {
    body.as_object_mut().unwrap().remove(name);
    body
}

fn members(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// Inserts the enabled operator `admin` with the credential `crd_<admin>`
/// of `key` (`credential_status`) and the enabled binding `rb_<admin>` of
/// `role` (of `tenant`, or the instance's).
async fn insert_operator(
    pool: &PgPool,
    (admin, key, credential_status): (&str, &str, &str),
    (role, tenant): (&str, Option<&str>),
) {
    sqlx::query(
        "INSERT INTO admin_identity (id, status, created_at) \
         VALUES ($1, 'enabled', timestamptz 'epoch' + $2 * interval '1 microsecond')",
    )
    .bind(admin)
    .bind(i64::try_from(T0).unwrap())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
         VALUES ($1, $2, $3, 'ed25519', $4, $5)",
    )
    .bind(format!("crd_{admin}"))
    .bind(admin)
    .bind(key)
    .bind(ANCHOR)
    .bind(credential_status)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ($1, $2, $3, $4, 'enabled')",
    )
    .bind(format!("rb_{admin}"))
    .bind(admin)
    .bind(role)
    .bind(tenant)
    .execute(pool)
    .await
    .unwrap();
}

/// The statement [`insert_checker`] runs: the checker `$1` of the resource
/// server `$2` with the identity `$3`, the algorithm `$4` and the status
/// `$5`, at revision 1.
const INSERT_CHECKER: &str = "INSERT INTO resource_server_checker \
       (id, resource_server_id, public_mtls_identity, key_algorithm, status) \
     VALUES ($1, $2, $3, $4, $5)";

/// Inserts the checker `id` of the resource server `rs` with `identity`,
/// `algorithm` and `status` at revision 1, and `tenants` in its set.
async fn insert_checker(
    pool: &PgPool,
    (id, rs, identity, algorithm): (&str, &str, &str, &str),
    status: &str,
    tenants: &[&str],
) {
    sqlx::query(INSERT_CHECKER)
        .bind(id)
        .bind(rs)
        .bind(identity)
        .bind(algorithm)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
    for tenant in tenants {
        sqlx::query(
            "INSERT INTO resource_server_checker_tenant (checker_id, resource_server_id, \
             tenant_id) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(rs)
        .bind(tenant)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// Inserts the assignment `id` of `tenant` to `rs` (`status`).
async fn insert_assignment(pool: &PgPool, (id, rs, tenant): (&str, &str, &str), status: &str) {
    sqlx::query(
        "INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
         VALUES ($1, $2, $3, '[\"wif\"]', '[\"read\"]', '[]', $4)",
    )
    .bind(id)
    .bind(rs)
    .bind(tenant)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// Inserts `count` enabled tenants `<prefix><six digits><padding>`, each ID
/// `length` bytes, each assigned to every server of `servers`.
async fn bulk_tenants(pool: &PgPool, prefix: &str, count: i64, length: usize, servers: &[&str]) {
    let padding = i32::try_from(length - prefix.len() - 6).unwrap();
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status) \
         SELECT $1 || lpad(i::text, 6, '0') || repeat('x', $3), 'bulk' || $1 || i, \
           'ns_' || $1 || i, 'enabled' \
         FROM generate_series(1, $2) AS i",
    )
    .bind(prefix)
    .bind(count)
    .bind(padding)
    .execute(pool)
    .await
    .unwrap();
    for rs in servers {
        sqlx::query(
            "INSERT INTO audience_tenant_assignment \
               (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
                constraint_versions, status) \
             SELECT 'ata_' || $2 || '_' || md5(id), $2, id, '[\"wif\"]', '[\"read\"]', '[]', \
               'enabled' \
             FROM tenant WHERE starts_with(id, $1)",
        )
        .bind(prefix)
        .bind(rs)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// Adds the first `count` tenants of [`bulk_tenants`]' `prefix`, by ID, to
/// the set of the checker `id` of `rs`, past the service (no revision).
async fn bulk_set(pool: &PgPool, (id, rs): (&str, &str), prefix: &str, count: i64) {
    let added = sqlx::query(
        "INSERT INTO resource_server_checker_tenant (checker_id, resource_server_id, tenant_id) \
         SELECT $1, $2, id FROM tenant WHERE starts_with(id, $3) \
         ORDER BY id COLLATE \"C\" LIMIT $4",
    )
    .bind(id)
    .bind(rs)
    .bind(prefix)
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(added.rows_affected(), u64::try_from(count).unwrap());
}

/// The identity of the seeded `chk_a1` (`spki(1)`).
fn a1_identity() -> String {
    identity_of(&spki(1))
}

/// The seeded database (plain SQL): the policy row (the gate on, the
/// default signature algorithm policy); the tenants `ten_a` and `ten_b`
/// (enabled), `ten_off` (disabled) and `ten_c` (enabled); the resource
/// servers `rsrv_a`, `rsrv_b` (enabled) and `rsrv_off` (disabled, with no
/// checker); the assignments of `ten_a`, `ten_b` (a disabled one) and
/// `ten_off` to `rsrv_a`, and of `ten_a` and `ten_c` to `rsrv_b`; the
/// checkers of `rsrv_a`: `chk_Z` (P-256, an identity no key here has, no
/// tenant; byte-wise before the lowercase IDs), `chk_a1` (`spki(1)`,
/// `ten_a`), `chk_a2` (`spki(2)`, `ten_a` and `ten_off`) and `chk_c`
/// (`spki(3)`, disabled, no tenant), and of `rsrv_b`: `chk_b1` (`spki(4)`,
/// `ten_c`; byte-wise between `rsrv_a`'s), each at revision 1; and the
/// operators of the `KEY_*` constants, each with one credential and one
/// binding.
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO instance_security_policy \
           (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, true, false)",
    )
    .bind(INSTANCE_ID)
    .execute(&pool)
    .await
    .unwrap();
    for (id, status) in [
        ("ten_a", "enabled"),
        ("ten_b", "enabled"),
        ("ten_off", "disabled"),
        ("ten_c", "enabled"),
    ] {
        sqlx::query(
            "INSERT INTO tenant (id, name, secret_namespace, status) \
             VALUES ($1, $1, 'ns_' || $1, $2)",
        )
        .bind(id)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (id, status) in [
        ("rsrv_a", "enabled"),
        ("rsrv_b", "enabled"),
        ("rsrv_off", "disabled"),
    ] {
        sqlx::query(
            "INSERT INTO resource_server \
               (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
             VALUES ($1, 'https://' || $1 || '.example', $1, '[\"wif\"]', '[\"read\"]', \
               '[]', $2)",
        )
        .bind(id)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (row, status) in [
        (("ata_a_a", "rsrv_a", "ten_a"), "enabled"),
        (("ata_a_b", "rsrv_a", "ten_b"), "disabled"),
        (("ata_a_off", "rsrv_a", "ten_off"), "enabled"),
        (("ata_b_a", "rsrv_b", "ten_a"), "enabled"),
        (("ata_b_c", "rsrv_b", "ten_c"), "enabled"),
    ] {
        insert_assignment(&pool, row, status).await;
    }
    let identities = [
        a1_identity(),
        identity_of(&spki(2)),
        identity_of(&spki(3)),
        identity_of(&spki(4)),
    ];
    for (row, status, tenants) in [
        (
            ("chk_Z", "rsrv_a", "spki-sha256:Z", "p256"),
            "enabled",
            &[][..],
        ),
        (
            ("chk_a1", "rsrv_a", identities[0].as_str(), "ed25519"),
            "enabled",
            &["ten_a"][..],
        ),
        (
            ("chk_a2", "rsrv_a", identities[1].as_str(), "ed25519"),
            "enabled",
            &["ten_a", "ten_off"][..],
        ),
        (
            ("chk_b1", "rsrv_b", identities[3].as_str(), "ed25519"),
            "enabled",
            &["ten_c"][..],
        ),
        (
            ("chk_c", "rsrv_a", identities[2].as_str(), "ed25519"),
            "disabled",
            &[][..],
        ),
    ] {
        insert_checker(&pool, row, status, tenants).await;
    }
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", None),
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_client", KEY_CLIENT, on, "client_admin", Some("ten_a")),
        ("adm_off", KEY_OFF, "disabled", "security_admin", None),
    ] {
        insert_operator(&pool, (admin, key, credential_status), (role, tenant)).await;
    }
    (db, pool)
}

/// The seeded checkers of `rsrv_a`, by ID, as the routes answer them.
fn seeded_objects() -> [Value; 4] {
    [
        checker(
            ("chk_Z", "rsrv_a", "spki-sha256:Z", "p256"),
            (&[], "enabled", 1),
        ),
        checker(
            ("chk_a1", "rsrv_a", &a1_identity(), "ed25519"),
            (&["ten_a"], "enabled", 1),
        ),
        checker(
            ("chk_a2", "rsrv_a", &identity_of(&spki(2)), "ed25519"),
            (&["ten_a", "ten_off"], "enabled", 1),
        ),
        checker(
            ("chk_c", "rsrv_a", &identity_of(&spki(3)), "ed25519"),
            (&[], "disabled", 1),
        ),
    ]
}

/// The seeded checker of `rsrv_b`.
fn seeded_b1() -> Value {
    checker(
        ("chk_b1", "rsrv_b", &identity_of(&spki(4)), "ed25519"),
        (&["ten_c"], "enabled", 1),
    )
}

/// Sets the signature algorithm policy's Ed25519 key to `state`.
async fn set_ed25519(pool: &PgPool, state: AlgorithmState) {
    let policy = AlgorithmPolicy::default().with(PolicyKey::Ed25519, state);
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(policy.canonical())
        .execute(pool)
        .await
        .unwrap();
}

/// A response: its status, its body's length and its JSON body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    length: usize,
    body: Value,
}

/// `body` sent by `key` (no peer when `None`) to `method uri` with the
/// `Content-Type` `content_type`.
async fn send_typed(
    router: &Router,
    key: Option<&str>,
    (method, uri): (Method, &str),
    content_type: &str,
    body: &str,
) -> Answer {
    let mut request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body.to_owned()))
        .unwrap();
    if let Some(key) = key {
        request = with_admin_peer(request, key);
    }
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "no-store",
        "{uri}"
    );
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 << 20).await.unwrap();
    Answer {
        status,
        length: bytes.len(),
        body: serde_json::from_slice(&bytes).unwrap(),
    }
}

async fn send(router: &Router, key: Option<&str>, method: Method, uri: &str, body: &str) -> Answer {
    send_typed(router, key, (method, uri), "application/json", body).await
}

async fn get(router: &Router, key: &str, uri: &str) -> Answer {
    send(router, Some(key), Method::GET, uri, "").await
}

async fn post(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::POST, uri, &body.to_string()).await
}

async fn patch(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::PATCH, uri, &body.to_string()).await
}

async fn delete(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::DELETE, uri, &body.to_string()).await
}

#[track_caller]
fn assert_error(answer: &Answer, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(answer.body, json!({ "error": code }));
}

#[track_caller]
fn assert_status(answer: &Answer, status: StatusCode) {
    assert_eq!(answer.status, status, "{:?}", answer.body);
}

/// The object of an applied write's body, which must be exactly
/// `{"result":"applied","object":...}`.
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_status(answer, status);
    assert_eq!(members(&answer.body), names(&["result", "object"]));
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// Every row a checker route may write, as text: the events, the
/// operations, the checkers and their tenant sets.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' \
           || coalesce(new_revision::text, '-') \
         FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || kind || ':' || coalesce(consumed_at::text, '-') || ':' \
           || coalesce(revoked_at::text, '-') FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || resource_server_id || ':' || public_mtls_identity || ':' \
           || key_algorithm || ':' || status || ':' || revision \
         FROM resource_server_checker ORDER BY id",
        "SELECT checker_id || ':' || resource_server_id || ':' || tenant_id \
         FROM resource_server_checker_tenant ORDER BY checker_id, tenant_id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// An audit event's `(action, object_id, previous_revision,
/// new_revision)`.
type Event = (String, String, Option<i64>, Option<i64>);

fn event(action: &str, object_id: &str, previous: Option<i64>, new: i64) -> Event {
    (action.to_owned(), object_id.to_owned(), previous, Some(new))
}

/// Every audit event, in order.
async fn events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT action, object_id, previous_revision, new_revision FROM audit_event \
         ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

/// `GET uri` as `KEY_SEC1`: 200 and the bare object, whatever the query
/// (one is ignored).
async fn read_one(router: &Router, uri: &str) -> Value {
    let answer = get(router, KEY_SEC1, uri).await;
    assert_status(&answer, StatusCode::OK);
    for query in ["limit=x", "after=a%00b&x=1"] {
        let again = get(router, KEY_SEC1, &format!("{uri}?{query}")).await;
        assert_status(&again, StatusCode::OK);
        assert_eq!(again.body, answer.body, "{uri}?{query}");
    }
    answer.body
}

/// The page of `rs`'s checkers with `query`, read by `KEY_SEC1`: the IDs
/// it lists, its `next` and its body's length. Every element is of `rs`.
async fn page(router: &Router, rs: &str, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_SEC1, &format!("{}?{query}", list_uri(rs))).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(
        members(&answer.body),
        names(&["checker_identities", "next"])
    );
    let elements = answer.body["checker_identities"].as_array().unwrap();
    for element in elements {
        assert_eq!(element["resource_server_id"], rs, "{query}");
    }
    let ids = elements
        .iter()
        .map(|element| element["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// The page of one resource server's checkers by ID byte-wise, disabled
/// ones included and another server's never, the cursor `after` filtering
/// it (an ID of another server's checker between them included), its
/// `next` the last ID exactly when one of that server follows (a full last
/// page has `null`); the read of one checker (the list's element, whatever
/// the query; 404 for a missing one and for one of another server); a
/// missing resource server is 404 on both routes, never an empty page, and
/// one with no checker is an empty page; each an instance
/// `security_admin`'s only (403 otherwise, an instance `auditor` and a
/// tenant's roles included; 401 without a usable credential, before a
/// missing one's 404); a bad query is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_one_servers_checkers_and_the_single_read_answers_one() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let a = list_uri("rsrv_a");

    let objects = seeded_objects();
    let all = get(&router, KEY_SEC1, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(
        all.body,
        json!({"checker_identities": objects.clone(), "next": null})
    );
    let b = get(&router, KEY_SEC1, &list_uri("rsrv_b")).await;
    assert_eq!(
        b.body,
        json!({"checker_identities": [seeded_b1()], "next": null})
    );
    let off = get(&router, KEY_SEC1, &list_uri("rsrv_off")).await;
    assert_eq!(off.body, json!({"checker_identities": [], "next": null}));
    // The members in the contract's order, as written.
    let first = get(&router, KEY_SEC1, &format!("{a}?limit=1&after=chk_a1")).await;
    let expected = format!(
        concat!(
            r#"{{"checker_identities":[{{"id":"chk_a2","resource_server_id":"rsrv_a","#,
            r#""public_mtls_identity":"{}","key_algorithm":"ed25519","#,
            r#""allowed_tenant_ids":["ten_a","ten_off"],"status":"enabled","revision":1}}],"#,
            r#""next":"chk_a2"}}"#
        ),
        identity_of(&spki(2))
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(
        first.body,
        serde_json::from_str::<Value>(&expected).unwrap()
    );

    let (listed, next, _) = page(&router, "rsrv_a", "limit=2").await;
    assert_eq!((listed, next), (ids(&["chk_Z", "chk_a1"]), json!("chk_a1")));
    // The cursor filters: after `chk_a1`, then after `chk_a2` (past
    // `rsrv_b`'s `chk_b1`, which is never listed here).
    let (listed, next, _) = page(&router, "rsrv_a", "limit=2&after=chk_a1").await;
    assert_eq!((listed, next), (ids(&["chk_a2", "chk_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "after=chk_a2").await;
    assert_eq!((listed, next), (ids(&["chk_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1&after=chk_b1").await;
    assert_eq!((listed, next), (ids(&["chk_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "after=chk_c").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_b", "after=chk_a1").await;
    assert_eq!((listed, next), (ids(&["chk_b1"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_b", "after=chk_b1").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `after` need not be an ID that exists.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1&after=chk_a10").await;
    assert_eq!((listed, next), (ids(&["chk_a2"]), json!("chk_a2")));
    // A limit of 0 is 1, and one over the most is the most.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=0").await;
    assert_eq!((listed, next), (ids(&["chk_Z"]), json!("chk_Z")));
    let (listed, next, _) = page(&router, "rsrv_a", "limit=501").await;
    assert_eq!((listed.len(), next), (4, Value::Null));
    // U+FFFD sent as itself is a cursor like any other: byte-wise after
    // every seeded ID, so its page is empty.
    let (listed, next, _) = page(&router, "rsrv_a", "after=%EF%BF%BD").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, &item_uri("rsrv_a", id)).await, element);
    }
    assert_eq!(
        read_one(&router, &item_uri("rsrv_b", "chk_b1")).await,
        seeded_b1()
    );
    let missing = [
        list_uri("rsrv_none"),
        item_uri("rsrv_a", "chk_none"),
        item_uri("rsrv_a", "chk_b1"),
        item_uri("rsrv_b", "chk_a1"),
        item_uri("rsrv_off", "chk_a1"),
        item_uri("rsrv_none", "chk_a1"),
    ];
    for uri in &missing {
        assert_error(
            &get(&router, KEY_SEC1, uri).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
        let with_query = format!("{uri}?limit=1");
        assert_error(
            &get(&router, KEY_SEC1, &with_query).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
    }
    // The tenant set has no read of its own.
    for uri in [
        tenants_uri("rsrv_a", "chk_a1"),
        tenant_uri("rsrv_a", "chk_a1", "ten_a"),
    ] {
        assert_error(
            &get(&router, KEY_SEC1, &uri).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
    }

    let reads = [a.clone(), item_uri("rsrv_a", "chk_a1")];
    for uri in reads.iter().chain(&missing) {
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST, KEY_CLIENT] {
            let answer = get(&router, key, uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    for query in [
        "limit=x",
        "limit=-1",
        "after=a%00b",
        // Not UTF-8 once decoded: never read as the cursor U+FFFD.
        "after=%FF",
        "after=a%C3",
        "%FF=1",
        "x=1",
        "limit=1&limit=2",
    ] {
        let answer = get(&router, KEY_SEC1, &format!("{a}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for uri in [
        list_uri("rsrv%00a"),
        item_uri("rsrv%00a", "chk_a1"),
        item_uri("rsrv_a", "chk%00a1"),
    ] {
        let answer = get(&router, KEY_SEC1, &uri).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The bulk tenants' prefix.
const BULK: &str = "tbulk_";

/// The page is cut by its 1 MiB budget, not only by `limit`: with checkers
/// of about 400 KiB each (tenant sets of 1,619 IDs of 250 bytes, written
/// past the service's bound of 1,024), a page lists two, and `next` is the
/// second's ID; one of over 1 MiB is listed alone; the body of a page of
/// two is at most 1 MiB. (The big ones sort before the seeded ones, which
/// follow them on the last page.)
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    bulk_tenants(&pool, BULK, 4200, 250, &["rsrv_a"]).await;
    for (id, tenants) in [
        ("chk_1", 1619),
        ("chk_2", 1619),
        ("chk_3", 1619),
        ("chk_4", 4200),
        ("chk_5", 0),
    ] {
        let identity = format!("spki-sha256:{id}");
        insert_checker(&pool, (id, "rsrv_a", &identity, "ed25519"), "enabled", &[]).await;
        if tenants > 0 {
            bulk_set(&pool, (id, "rsrv_a"), BULK, tenants).await;
        }
    }
    let (listed, next, length) = page(&router, "rsrv_a", "").await;
    assert_eq!((listed, next), (ids(&["chk_1", "chk_2"]), json!("chk_2")));
    assert!(length <= 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "rsrv_a", "after=chk_2").await;
    assert_eq!((listed, next), (ids(&["chk_3"]), json!("chk_3")));
    let (listed, next, length) = page(&router, "rsrv_a", "after=chk_3").await;
    assert_eq!((listed, next), (ids(&["chk_4"]), json!("chk_4")));
    assert!(length > 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "rsrv_a", "after=chk_4").await;
    let last = ids(&["chk_5", "chk_Z", "chk_a1", "chk_a2", "chk_c"]);
    assert_eq!((listed, next), (last, Value::Null));
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1").await;
    assert_eq!((listed, next), (ids(&["chk_1"]), json!("chk_1")));
    // Another server's page is not cut by these.
    let (listed, next, _) = page(&router, "rsrv_b", "").await;
    assert_eq!((listed, next), (ids(&["chk_b1"]), Value::Null));
    // The single read of the largest answers it whole.
    let big = read_one(&router, &item_uri("rsrv_a", "chk_4")).await;
    assert_eq!(big["allowed_tenant_ids"].as_array().unwrap().len(), 4200);
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the checker `id`: its row as
/// PostgreSQL writes it as a JSON object, and its ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, resource_server_id, public_mtls_identity, key_algorithm, status, \
           revision, ARRAY(SELECT t.tenant_id FROM resource_server_checker_tenant t \
           WHERE t.checker_id = resource_server_checker.id \
           ORDER BY t.tenant_id COLLATE \"C\") AS allowed_tenant_ids \
           FROM resource_server_checker WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two checkers whose estimates total exactly 1 MiB are both fetched, their
/// page would be longer (the envelope and `next`), so one is listed, with
/// `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    // Each tenant of the set adds its 250-byte ID, two quotes and a comma
    // to the row's JSON (the first no comma).
    let tenant_length = 250;
    let element = i64::try_from(tenant_length + 3).unwrap();
    let identity = |length: usize| format!("spki-sha256:{}", "i".repeat(length));
    let first = 1000;
    let o1 = identity(first);
    insert_checker(
        &pool,
        ("chk_o1", "rsrv_off", &o1, "ed25519"),
        "enabled",
        &[],
    )
    .await;
    let empty = estimate(&pool, "chk_o1").await;
    // The most tenants that keep the row at most half of 1 MiB.
    let count = (524_288 - empty + 1) / element;
    bulk_tenants(&pool, BULK, count, tenant_length, &["rsrv_off"]).await;
    bulk_set(&pool, ("chk_o1", "rsrv_off"), BULK, count).await;
    let size = estimate(&pool, "chk_o1").await;
    assert_eq!(size, empty + count * element - 1);
    // The second row differs from the first only in the last character of
    // its ID and in its identity's length.
    let missing = usize::try_from(1_048_576 - 2 * size).unwrap();
    let o2 = identity(first + missing);
    insert_checker(
        &pool,
        ("chk_o2", "rsrv_off", &o2, "ed25519"),
        "enabled",
        &[],
    )
    .await;
    bulk_set(&pool, ("chk_o2", "rsrv_off"), BULK, count).await;
    let estimates = estimate(&pool, "chk_o1").await + estimate(&pool, "chk_o2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, &item_uri("rsrv_off", "chk_o1")).await,
        read_one(&router, &item_uri("rsrv_off", "chk_o2")).await,
    ];
    // As the page builder measures it: no row follows the two.
    let written = json!({"checker_identities": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "rsrv_off", "").await;
    assert_eq!((listed, next), (ids(&["chk_o1"]), json!("chk_o1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}

/// A create is applied at once (201), the gate on, with a generated ID, the
/// path's resource server, the identity and algorithm the server derives
/// from the key and an empty tenant set, audited as
/// `resource_server_checker.create` at revision 1, and is then the read's
/// and the list's; a disabled P-256 one too, on a disabled resource server.
/// A key another checker has (of this server or another, enabled or
/// disabled) is 409 `conflict`; a key the server does not accept is 400; a
/// missing resource server is 404 before both. Each refusal writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_applied_and_the_path_server_is_checked_first() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let b = list_uri("rsrv_b");

    let object = applied(
        &post(&router, KEY_SEC1, &b, &create_body(&spki(10), "enabled")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("chk_"), "{id}");
    let identity = identity_of(&spki(10));
    assert_eq!(
        object,
        checker((&id, "rsrv_b", &identity, "ed25519"), (&[], "enabled", 1))
    );
    assert_eq!(read_one(&router, &item_uri("rsrv_b", &id)).await, object);
    let listed = get(&router, KEY_SEC1, &b).await;
    let listed = listed.body["checker_identities"].as_array().unwrap();
    assert!(listed.contains(&object));
    // Of `rsrv_b` alone.
    assert_error(
        &get(&router, KEY_SEC1, &item_uri("rsrv_a", &id)).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_eq!(
        events(&pool).await,
        [event("resource_server_checker.create", &id, None, 1)]
    );

    // A disabled P-256 create, on a disabled resource server.
    let disabled = applied(
        &post(
            &router,
            KEY_SEC1,
            &list_uri("rsrv_off"),
            &create_body(&p256_spki(), "disabled"),
        )
        .await,
        StatusCode::CREATED,
    );
    let disabled_id = disabled["id"].as_str().unwrap();
    assert_eq!(
        disabled,
        checker(
            (disabled_id, "rsrv_off", &identity_of(&p256_spki()), "p256"),
            (&[], "disabled", 1)
        )
    );
    assert_ne!(disabled["id"], object["id"]);

    let before = snapshot(&pool).await;
    // Taken keys: the new one, a seeded one of `rsrv_a`, a disabled one.
    for (uri, key) in [
        (&b, spki(10)),
        (&list_uri("rsrv_a"), spki(10)),
        (&b, spki(1)),
        (&b, spki(3)),
        (&list_uri("rsrv_off"), p256_spki()),
    ] {
        for status in ["enabled", "disabled"] {
            let answer = post(&router, KEY_SEC1, uri, &create_body(&key, status)).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
    }
    // Keys the server does not accept: bytes of no key, a key one byte
    // short, one with a byte more.
    let mut short = spki(11);
    short.pop();
    let mut long = spki(11);
    long.push(0);
    for key in [NOT_A_KEY.to_owned(), base64url(&short), base64url(&long)] {
        let body = json!({"public_key_der": key, "status": "enabled"});
        let answer = post(&router, KEY_SEC1, &b, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // A missing resource server is 404 whatever the body: a key another
    // checker has, a new one, a key the server does not accept.
    let none = list_uri("rsrv_none");
    for body in [
        create_body(&spki(1), "enabled"),
        create_body(&spki(12), "enabled"),
        create_body(&spki(12), "disabled"),
        json!({"public_key_der": NOT_A_KEY, "status": "enabled"}),
    ] {
        let answer = post(&router, KEY_SEC1, &none, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    // A body the request layer refuses is 400 first, before any object is
    // read.
    let answer = post(&router, KEY_SEC1, &none, &json!({})).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The update writes the status and, with a key, the identity and algorithm
/// it derives (200, revision + 1, the tenant set unchanged):
/// `resource_server_checker.update` for a rotation, `.disable` or
/// `.enable` when only the status changes (a `null` key, or the key of the
/// stored identity), `.update` when nothing does. A key another checker has
/// is 409 `conflict`, a stale revision 409 `stale_revision`; a missing
/// resource server, a missing checker and a checker of another server are
/// 404, before the key, the revision and the policy, and write nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_rotates_the_key_or_changes_the_status() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a1 = item_uri("rsrv_a", "chk_a1");

    // A rotation, enabled.
    let object = applied(
        &patch(
            &router,
            KEY_SEC1,
            &a1,
            &update_body(Some(&spki(11)), "enabled", 1),
        )
        .await,
        StatusCode::OK,
    );
    let rotated = identity_of(&spki(11));
    let at = |status: &str, revision: i64| {
        checker(
            ("chk_a1", "rsrv_a", &rotated, "ed25519"),
            (&["ten_a"], status, revision),
        )
    };
    assert_eq!(object, at("enabled", 2));
    assert_eq!(read_one(&router, &a1).await, at("enabled", 2));
    // The disable and the enable without a key, then with the stored key.
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(None, "disabled", 2)).await,
        StatusCode::OK,
    );
    assert_eq!(object, at("disabled", 3));
    let object = applied(
        &patch(
            &router,
            KEY_SEC1,
            &a1,
            &update_body(Some(&spki(11)), "enabled", 3),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(object, at("enabled", 4));
    // Nothing changed: still a write, an update.
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(None, "enabled", 4)).await,
        StatusCode::OK,
    );
    assert_eq!(object, at("enabled", 5));
    // A rotation to a P-256 key rewrites the algorithm too; a disabled
    // checker rotates and stays disabled.
    let c = item_uri("rsrv_a", "chk_c");
    let object = applied(
        &patch(
            &router,
            KEY_SEC1,
            &c,
            &update_body(Some(&p256_spki()), "disabled", 1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        object,
        checker(
            ("chk_c", "rsrv_a", &identity_of(&p256_spki()), "p256"),
            (&[], "disabled", 2)
        )
    );
    assert_eq!(
        events(&pool).await,
        [
            event("resource_server_checker.update", "chk_a1", Some(1), 2),
            event("resource_server_checker.disable", "chk_a1", Some(2), 3),
            event("resource_server_checker.enable", "chk_a1", Some(3), 4),
            event("resource_server_checker.update", "chk_a1", Some(4), 5),
            event("resource_server_checker.update", "chk_c", Some(1), 2),
        ]
    );

    let before = snapshot(&pool).await;
    // A key another checker has: of this server, of another, the stored
    // P-256 one; a stale revision, either way.
    for key in [spki(2), spki(4), p256_spki()] {
        let answer = patch(
            &router,
            KEY_SEC1,
            &a1,
            &update_body(Some(&key), "enabled", 5),
        )
        .await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    for revision in [4, 6, 1] {
        for key in [None, Some(&spki(12)[..])] {
            let answer = patch(
                &router,
                KEY_SEC1,
                &a1,
                &update_body(key, "enabled", revision),
            )
            .await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
    }
    // A missing resource server, a missing checker and a checker of another
    // server are 404 whatever the body's key, revision and status.
    for uri in [
        item_uri("rsrv_none", "chk_a1"),
        item_uri("rsrv_a", "chk_none"),
        item_uri("rsrv_a", "chk_b1"),
        item_uri("rsrv_b", "chk_a1"),
        item_uri("rsrv_off", "chk_a1"),
    ] {
        for body in [
            update_body(None, "disabled", 5),
            update_body(None, "enabled", 1),
            update_body(Some(&spki(12)), "enabled", 9),
            update_body(Some(&spki(2)), "enabled", 5),
            json!({"public_key_der": NOT_A_KEY, "status": "enabled", "expected_revision": 5}),
        ] {
            let answer = patch(&router, KEY_SEC1, &uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Under a policy that refuses Ed25519, the checker writes refuse a new
/// use of an Ed25519 key (a create, a rotation to another identity, a
/// re-enable of a stored one) with 400 `invalid_request`, and every check
/// the writes make first keeps its own answer (tasks A65): the role
/// (403), then the path's resource server and checker (404), then the
/// key's form (400), then the revision (409 `stale_revision`), then the
/// policy (400). A disable and a P-256 rotation still apply; nothing a
/// refusal answers is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_policy_is_checked_after_the_role_the_path_the_key_and_the_revision() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_ed25519(&pool, AlgorithmState::Refused).await;
    let a = list_uri("rsrv_a");
    let a1 = item_uri("rsrv_a", "chk_a1");
    let c = item_uri("rsrv_a", "chk_c");
    let missing = item_uri("rsrv_a", "chk_none");
    let refused = spki(20);
    let not_a_key = |status: &str, revision: i64| {
        json!({
            "public_key_der": NOT_A_KEY,
            "status": status,
            "expected_revision": revision,
        })
    };
    let before = snapshot(&pool).await;

    // The create: the role, the path, the key, the policy.
    for body in [
        create_body(&refused, "enabled"),
        json!({"public_key_der": NOT_A_KEY, "status": "enabled"}),
    ] {
        for uri in [&a, &list_uri("rsrv_none")] {
            let answer = post(&router, KEY_AUD, uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
        let answer = post(&router, KEY_SEC1, &list_uri("rsrv_none"), &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        let answer = post(&router, KEY_SEC1, &a, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let answer = post(&router, KEY_SEC1, &a, &create_body(&refused, "disabled")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");

    // The rotation: the role, the path, the key, the revision, the policy.
    for uri in [&a1, &missing] {
        for body in [
            update_body(Some(&refused), "enabled", 1),
            not_a_key("enabled", 9),
        ] {
            let answer = patch(&router, KEY_AUD, uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    for body in [
        update_body(Some(&refused), "enabled", 9),
        update_body(Some(&refused), "enabled", 1),
        not_a_key("enabled", 1),
    ] {
        let answer = patch(&router, KEY_SEC1, &missing, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    for revision in [1, 9] {
        let answer = patch(&router, KEY_SEC1, &a1, &not_a_key("enabled", revision)).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for status in ["enabled", "disabled"] {
        let body = update_body(Some(&refused), status, 9);
        let answer = patch(&router, KEY_SEC1, &a1, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let body = update_body(Some(&refused), status, 1);
        let answer = patch(&router, KEY_SEC1, &a1, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // The re-enable of a disabled Ed25519 checker, with no key or its own.
    for key in [None, Some(&spki(3)[..])] {
        let answer = patch(&router, KEY_SEC1, &c, &update_body(key, "enabled", 9)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let answer = patch(&router, KEY_SEC1, &c, &update_body(key, "enabled", 1)).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // No new use: a disable, and keeping a checker disabled, apply.
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(None, "disabled", 1)).await,
        StatusCode::OK,
    );
    assert_eq!(object["status"], "disabled");
    // Its re-enable is a new use, refused, after the revision.
    let answer = patch(&router, KEY_SEC1, &a1, &update_body(None, "enabled", 1)).await;
    assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    let answer = patch(&router, KEY_SEC1, &a1, &update_body(None, "enabled", 2)).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    // The control: a rotation to an allowed key applies, enabled.
    let object = applied(
        &patch(
            &router,
            KEY_SEC1,
            &a1,
            &update_body(Some(&p256_spki()), "enabled", 2),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        object,
        checker(
            ("chk_a1", "rsrv_a", &identity_of(&p256_spki()), "p256"),
            (&["ten_a"], "enabled", 3)
        )
    );
    assert_eq!(
        events(&pool).await,
        [
            event("resource_server_checker.disable", "chk_a1", Some(1), 2),
            event("resource_server_checker.update", "chk_a1", Some(2), 3),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The tenant set is written one tenant at a time, each change 200 with the
/// checker at the next revision and `resource_server_checker.update`: an
/// addition of an enabled tenant with an assignment of the server (a
/// disabled assignment too), a removal (in a disabled tenant too). An
/// addition of a missing tenant is 404, of a disabled one 409
/// `tenant_disabled`, of one without an assignment of the server or
/// already in the set 409 `conflict`; a removal of a tenant not in the set,
/// or missing, is 404; a moved revision is 409 `stale_revision` (after the
/// tenant's checks on an addition). Each refusal writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenant_is_added_and_removed_one_at_a_time() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a1 = tenants_uri("rsrv_a", "chk_a1");
    let a1_object = |tenants: &[&str], revision: i64| {
        checker(
            ("chk_a1", "rsrv_a", &a1_identity(), "ed25519"),
            (tenants, "enabled", revision),
        )
    };

    // `ten_b`'s assignment of `rsrv_a` is disabled.
    let object = applied(
        &post(&router, KEY_SEC1, &a1, &tenant_body("ten_b", 1)).await,
        StatusCode::OK,
    );
    assert_eq!(object, a1_object(&["ten_a", "ten_b"], 2));
    assert_eq!(
        read_one(&router, &item_uri("rsrv_a", "chk_a1")).await,
        object
    );

    let before = snapshot(&pool).await;
    for (tenant, revision, status, code) in [
        ("ten_none", 2, StatusCode::NOT_FOUND, "not_found"),
        ("ten_none", 9, StatusCode::NOT_FOUND, "not_found"),
        ("ten_off", 2, StatusCode::CONFLICT, "tenant_disabled"),
        ("ten_off", 9, StatusCode::CONFLICT, "tenant_disabled"),
        ("ten_c", 2, StatusCode::CONFLICT, "conflict"),
        ("ten_a", 2, StatusCode::CONFLICT, "conflict"),
        ("ten_b", 2, StatusCode::CONFLICT, "conflict"),
        ("ten_c", 9, StatusCode::CONFLICT, "stale_revision"),
        ("ten_c", 1, StatusCode::CONFLICT, "stale_revision"),
        ("ten_a", 1, StatusCode::CONFLICT, "stale_revision"),
    ] {
        let answer = post(&router, KEY_SEC1, &a1, &tenant_body(tenant, revision)).await;
        assert_error(&answer, status, code);
    }
    assert_eq!(snapshot(&pool).await, before);

    // The removal of a disabled tenant, then of `ten_b`.
    let a2 = item_uri("rsrv_a", "chk_a2");
    let object = applied(
        &delete(
            &router,
            KEY_SEC1,
            &format!("{a2}/tenants/ten_off"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        object,
        checker(
            ("chk_a2", "rsrv_a", &identity_of(&spki(2)), "ed25519"),
            (&["ten_a"], "enabled", 2)
        )
    );
    let ten_b = tenant_uri("rsrv_a", "chk_a1", "ten_b");
    let object = applied(
        &delete(&router, KEY_SEC1, &ten_b, &remove_body(2)).await,
        StatusCode::OK,
    );
    assert_eq!(object, a1_object(&["ten_a"], 3));

    let before = snapshot(&pool).await;
    for (tenant, revision, status, code) in [
        ("ten_b", 3, StatusCode::NOT_FOUND, "not_found"),
        ("ten_c", 3, StatusCode::NOT_FOUND, "not_found"),
        ("ten_none", 3, StatusCode::NOT_FOUND, "not_found"),
        ("ten_off", 3, StatusCode::NOT_FOUND, "not_found"),
        // The removal just applied, repeated: the revision is checked
        // before membership, but after the tenant's existence.
        ("ten_b", 2, StatusCode::CONFLICT, "stale_revision"),
        ("ten_none", 2, StatusCode::NOT_FOUND, "not_found"),
        ("ten_a", 2, StatusCode::CONFLICT, "stale_revision"),
        ("ten_a", 9, StatusCode::CONFLICT, "stale_revision"),
    ] {
        let uri = tenant_uri("rsrv_a", "chk_a1", tenant);
        let answer = delete(&router, KEY_SEC1, &uri, &remove_body(revision)).await;
        assert_error(&answer, status, code);
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        events(&pool).await,
        [
            event("resource_server_checker.update", "chk_a1", Some(1), 2),
            event("resource_server_checker.update", "chk_a2", Some(1), 2),
            event("resource_server_checker.update", "chk_a1", Some(2), 3),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A tenant set change under a missing resource server, of a missing
/// checker or of another server's checker is 404 whatever its tenant (a
/// missing one, a disabled one, one without an assignment, one already in
/// the set) and its revision: the path is checked after the role and
/// before the library's tenant and revision checks. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenant_change_under_a_missing_server_or_checker_is_404() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let paths = [
        ("rsrv_none", "chk_a1"),
        ("rsrv_a", "chk_none"),
        ("rsrv_a", "chk_b1"),
        ("rsrv_b", "chk_a1"),
        ("rsrv_off", "chk_a1"),
    ];
    for (rs, id) in paths {
        for tenant in ["ten_off", "ten_none", "ten_a", "ten_b", "ten_c"] {
            for revision in [1, 9] {
                let uri = tenants_uri(rs, id);
                let answer = post(&router, KEY_SEC1, &uri, &tenant_body(tenant, revision)).await;
                assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
                let uri = tenant_uri(rs, id, tenant);
                let answer = delete(&router, KEY_SEC1, &uri, &remove_body(revision)).await;
                assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
            }
        }
    }
    // The role is checked first.
    let uri = tenants_uri("rsrv_none", "chk_a1");
    let answer = post(&router, KEY_AUD, &uri, &tenant_body("ten_off", 1)).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A set at the service's bound (1,024 tenants, written with SQL) refuses
/// an addition with 409 `conflict`, before the tenant is checked (a
/// missing or disabled one too) but after the revision (a stale one is 409
/// `stale_revision`); a removal applies, and then an addition. A set past
/// the bound (written with SQL alone) is read whole and still shrinks.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_full_tenant_set_refuses_an_addition_and_still_shrinks() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    bulk_tenants(&pool, BULK, 1100, 20, &["rsrv_a"]).await;
    bulk_set(&pool, ("chk_Z", "rsrv_a"), BULK, 1024).await;
    let z = tenants_uri("rsrv_a", "chk_Z");
    let before = snapshot(&pool).await;
    for tenant in [
        "ten_a",
        "ten_none",
        "ten_off",
        "ten_c",
        "tbulk_001100xxxxxxxx",
    ] {
        let answer = post(&router, KEY_SEC1, &z, &tenant_body(tenant, 1)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    let answer = post(&router, KEY_SEC1, &z, &tenant_body("ten_a", 9)).await;
    assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    assert_eq!(snapshot(&pool).await, before);

    let first = "tbulk_000001xxxxxxxx";
    let removed = applied(
        &delete(
            &router,
            KEY_SEC1,
            &tenant_uri("rsrv_a", "chk_Z", first),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        removed["allowed_tenant_ids"].as_array().unwrap().len(),
        1023
    );
    let added = applied(
        &post(&router, KEY_SEC1, &z, &tenant_body("ten_a", 2)).await,
        StatusCode::OK,
    );
    let tenants = added["allowed_tenant_ids"].as_array().unwrap();
    assert_eq!(tenants.len(), 1024);
    assert_eq!(tenants.last().unwrap(), "ten_a");
    assert_eq!(added["revision"], 3);

    // Past the bound: 1,100 tenants, written with SQL.
    bulk_set(&pool, ("chk_a2", "rsrv_a"), BULK, 1100).await;
    let a2 = item_uri("rsrv_a", "chk_a2");
    let read = read_one(&router, &a2).await;
    assert_eq!(read["allowed_tenant_ids"].as_array().unwrap().len(), 1102);
    let answer = post(
        &router,
        KEY_SEC1,
        &tenants_uri("rsrv_a", "chk_a2"),
        &tenant_body("ten_b", 1),
    )
    .await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    let shrunk = applied(
        &delete(
            &router,
            KEY_SEC1,
            &format!("{a2}/tenants/{first}"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(shrunk["allowed_tenant_ids"].as_array().unwrap().len(), 1101);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A checker whose resource server is not there, written past the foreign
/// key (a replica-mode session or a restore can leave one), is 404 on the
/// single read, the update and the tenant set's writes under that server's
/// path, and nothing is written: the check joins the server.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_checker_of_a_missing_server_is_404() {
    let (db, pool) = seeded().await;
    sqlx::query(
        "ALTER TABLE resource_server_checker \
         DROP CONSTRAINT resource_server_checker_resource_server_id_fkey",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(INSERT_CHECKER)
        .bind("chk_orphan")
        .bind("rsrv_gone")
        .bind("spki-sha256:orphan")
        .bind("ed25519")
        .bind("disabled")
        .execute(&pool)
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let uri = item_uri("rsrv_gone", "chk_orphan");
    assert_error(
        &get(&router, KEY_SEC1, &uri).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_error(
        &get(&router, KEY_SEC1, &list_uri("rsrv_gone")).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    for body in [
        update_body(None, "disabled", 1),
        update_body(None, "enabled", 1),
        update_body(Some(&spki(30)), "enabled", 1),
    ] {
        let answer = patch(&router, KEY_SEC1, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let tenants = tenants_uri("rsrv_gone", "chk_orphan");
    let answer = post(&router, KEY_SEC1, &tenants, &tenant_body("ten_a", 1)).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let tenant = tenant_uri("rsrv_gone", "chk_orphan", "ten_a");
    let answer = delete(&router, KEY_SEC1, &tenant, &remove_body(1)).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let answer = post(
        &router,
        KEY_SEC1,
        &list_uri("rsrv_gone"),
        &create_body(&spki(31), "enabled"),
    )
    .await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// `result` is the refusal of a `CHECK` (23514).
fn assert_check_violation(
    result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>,
    column: &str,
    value: &str,
) {
    let error = result.expect_err(value);
    let code = error.as_database_error().and_then(|error| error.code());
    assert_eq!(code.as_deref(), Some("23514"), "{column} {value}: {error}");
}

/// No stored checker is one the library update cannot read: the database
/// refuses, on insert and on update alike, any `key_algorithm` or `status`
/// but the names the strict read decodes (`0003`), and a tenant set is text
/// rows, so even raw SQL stores only what the read decodes, and an update
/// never fails on the stored row. Each column's control (the same insert
/// and update statement with a value of the domain) applies, and the routes
/// then read and update the row.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn raw_sql_stores_no_checker_value_the_update_cannot_read() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    for (at, column, update, refused, control) in [
        (
            0,
            "key_algorithm",
            "UPDATE resource_server_checker SET key_algorithm = $1, revision = revision + 1 \
             WHERE id = 'chk_a1'",
            ["rsa", "ED25519", "", "p384", "ed25519 "],
            "p256",
        ),
        (
            1,
            "status",
            "UPDATE resource_server_checker SET status = $1, revision = revision + 1 \
             WHERE id = 'chk_a1'",
            ["paused", "Enabled", "", "retired", "disabled "],
            "disabled",
        ),
    ] {
        let before = snapshot(&pool).await;
        let insert = |value: &'static str| {
            let mut values = ["ed25519", "enabled"];
            values[at] = value;
            sqlx::query(INSERT_CHECKER)
                .bind(format!("chk_raw{at}"))
                .bind("rsrv_a")
                .bind(format!("spki-sha256:raw{at}"))
                .bind(values[0])
                .bind(values[1])
                .execute(&pool)
        };
        for value in refused {
            assert_check_violation(insert(value).await, column, value);
            let updated = sqlx::query(update).bind(value).execute(&pool).await;
            assert_check_violation(updated, column, value);
        }
        assert_eq!(snapshot(&pool).await, before, "{column}");
        let inserted = insert(control).await;
        assert_eq!(inserted.unwrap().rows_affected(), 1, "{column} {control}");
        let updated = sqlx::query(update).bind(control).execute(&pool).await;
        assert_eq!(updated.unwrap().rows_affected(), 1, "{column} {control}");
    }
    // The controls' rows read and update through the routes.
    let a1 = item_uri("rsrv_a", "chk_a1");
    let read = read_one(&router, &a1).await;
    assert_eq!(
        (&read["key_algorithm"], &read["status"], &read["revision"]),
        (&json!("p256"), &json!("disabled"), &json!(3))
    );
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(None, "disabled", 3)).await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 4);
    for at in 0..2 {
        let uri = item_uri("rsrv_a", &format!("chk_raw{at}"));
        let read = read_one(&router, &uri).await;
        assert_eq!(read["revision"], 1);
    }
    db.drop([pool]).await;
}

/// Every refusal writes nothing: the request checks (an unknown, read-only,
/// immutable or repeated member, `resource_server_id`, the identity, the
/// algorithm, the tenant set on an update and `acknowledge_widening`
/// included, the short disable of other objects, a missing member, a wrong
/// type, a key that is not canonical unpadded base64url, a NUL, another
/// content type, a query, a body over 64 KiB, a NUL in the path: 400), and
/// the credential and the role on every write (401, 403; a missing
/// resource server or checker, another server's checker, a taken key, a
/// key the server does not accept, a stale revision and a missing or
/// disabled tenant are 403 for a caller without the role, never 400, 404 or
/// 409).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let list = list_uri("rsrv_b");
    let a1 = item_uri("rsrv_a", "chk_a1");
    let a1_tenants = tenants_uri("rsrv_a", "chk_a1");
    let a1_ten_a = tenant_uri("rsrv_a", "chk_a1", "ten_a");
    let key = base64url(&spki(40));
    let create = create_body(&spki(40), "enabled");
    let field = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        field("id", json!("chk_x")),
        field("revision", json!(1)),
        field("expected_revision", json!(1)),
        field("resource_server_id", json!("rsrv_b")),
        field("public_mtls_identity", json!("spki-sha256:x")),
        field("key_algorithm", json!("ed25519")),
        field("allowed_tenant_ids", json!([])),
        field("acknowledge_widening", json!(true)),
        field("public_key_der", json!(null)),
        field("public_key_der", json!(5)),
        field("public_key_der", json!(format!("{key}="))),
        field(
            "public_key_der",
            json!(key.replace('-', "+").replace('_', "/")),
        ),
        field("public_key_der", json!(format!("{key}\u{0}"))),
        field("public_key_der", json!("A")),
        field("public_key_der", json!("")),
        field("status", json!("paused")),
        field("status", json!("Enabled")),
        field("status", json!(null)),
        json!([create.clone()]),
        json!("x"),
        json!({}),
    ];
    for name in ["public_key_der", "status"] {
        bad_creates.push(without(create.clone(), name));
    }
    let update = update_body(Some(&spki(41)), "enabled", 1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("resource_server_id", json!("rsrv_a")),
        changed("id", json!("chk_a1")),
        changed("public_mtls_identity", json!("spki-sha256:x")),
        changed("key_algorithm", json!("p256")),
        changed("allowed_tenant_ids", json!(["ten_a"])),
        changed("revision", json!(1)),
        changed("acknowledge_widening", json!(true)),
        changed("expected_revision", json!("1")),
        changed("expected_revision", json!(null)),
        changed("expected_revision", json!(1.5)),
        changed("public_key_der", json!("A")),
        changed("public_key_der", json!([1, 2])),
        changed("status", json!("paused")),
        // The short disable of API-157 is not a checker's.
        json!({"status": "disabled", "expected_revision": 1}),
        json!({"expected_revision": 1}),
        json!({}),
        json!([update.clone()]),
    ];
    for name in ["public_key_der", "status", "expected_revision"] {
        bad_patches.push(without(update.clone(), name));
    }
    let tenant = tenant_body("ten_b", 1);
    let member = |name: &str, value: Value| with(tenant.clone(), name, value);
    let mut bad_additions = vec![
        member("tenant_id", json!(null)),
        member("tenant_id", json!(["ten_b"])),
        member("tenant_id", json!("ten\u{0}b")),
        member("expected_revision", json!("1")),
        member("checker_id", json!("chk_a1")),
        member("resource_server_id", json!("rsrv_a")),
        member("acknowledge_widening", json!(true)),
        member("allowed_tenant_ids", json!(["ten_b"])),
        json!({"tenant_ids": ["ten_b"], "expected_revision": 1}),
        json!([tenant.clone()]),
        json!({}),
    ];
    for name in ["tenant_id", "expected_revision"] {
        bad_additions.push(without(tenant.clone(), name));
    }
    let bad_removals = [
        json!({}),
        json!({"expected_revision": null}),
        json!({"expected_revision": "1"}),
        json!({"expected_revision": 1, "tenant_id": "ten_a"}),
        json!({"expected_revision": 1, "acknowledge_widening": false}),
        json!([{"expected_revision": 1}]),
    ];
    let before = snapshot(&pool).await;
    for (method, uri, bodies) in [
        (Method::POST, &list, &bad_creates[..]),
        (Method::PATCH, &a1, &bad_patches[..]),
        (Method::POST, &a1_tenants, &bad_additions[..]),
        (Method::DELETE, &a1_ten_a, &bad_removals[..]),
    ] {
        for body in bodies {
            let answer = send(
                &router,
                Some(KEY_SEC1),
                method.clone(),
                uri,
                &body.to_string(),
            )
            .await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
    // The removal's body is required: an empty one is 400 too.
    let removal = remove_body(1).to_string();
    let answer = send(&router, Some(KEY_SEC1), Method::DELETE, &a1_ten_a, "").await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    // A repeated member, a body over its bound, another content type, a
    // query, a NUL in the path.
    let repeated_create = create
        .to_string()
        .replacen('{', r#"{"status":"disabled","#, 1);
    let repeated_patch = update
        .to_string()
        .replacen('{', r#"{"expected_revision":1,"#, 1);
    let repeated_addition = tenant
        .to_string()
        .replacen('{', r#"{"tenant_id":"ten_a","#, 1);
    let repeated_removal = r#"{"expected_revision":1,"expected_revision":1}"#.to_owned();
    let oversized = field("public_key_der", json!("A".repeat(64 * 1024))).to_string();
    for (method, uri, body) in [
        (Method::POST, list.clone(), repeated_create),
        (Method::PATCH, a1.clone(), repeated_patch),
        (Method::POST, a1_tenants.clone(), repeated_addition),
        (Method::DELETE, a1_ten_a.clone(), repeated_removal),
        (Method::POST, list.clone(), oversized),
    ] {
        let answer = send(&router, Some(KEY_SEC1), method, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let valid = [
        (Method::POST, list.clone(), create.to_string()),
        (Method::PATCH, a1.clone(), update.to_string()),
        (Method::POST, a1_tenants.clone(), tenant.to_string()),
        (Method::DELETE, a1_ten_a.clone(), removal.clone()),
    ];
    for (method, uri, body) in &valid {
        for content_type in ["text/plain", "application/merge-patch+json"] {
            let request = (method.clone(), uri.as_str());
            let answer = send_typed(&router, Some(KEY_SEC1), request, content_type, body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        let with_query = format!("{uri}?x=1");
        let answer = send(&router, Some(KEY_SEC1), method.clone(), &with_query, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (method, uri, body) in [
        (Method::POST, list_uri("rsrv%00b"), create.to_string()),
        (
            Method::PATCH,
            item_uri("rsrv%00a", "chk_a1"),
            update.to_string(),
        ),
        (
            Method::PATCH,
            item_uri("rsrv_a", "chk%00a1"),
            update.to_string(),
        ),
        (
            Method::POST,
            tenants_uri("rsrv_a", "chk%00a1"),
            tenant.to_string(),
        ),
        (
            Method::DELETE,
            tenant_uri("rsrv_a", "chk_a1", "ten%00a"),
            removal.clone(),
        ),
        (
            Method::DELETE,
            tenant_uri("rsrv%00a", "chk_a1", "ten_a"),
            removal.clone(),
        ),
    ] {
        let answer = send(&router, Some(KEY_SEC1), method, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // The credential and the role, on every write; a missing resource
    // server or checker, another server's checker, a taken key, a key the
    // server does not accept, a stale revision and a missing or disabled
    // tenant are the role's 403 too.
    let not_a_key = json!({"public_key_der": NOT_A_KEY, "status": "enabled"});
    let writes = [
        (Method::POST, list.clone(), create.clone()),
        (Method::POST, list.clone(), not_a_key.clone()),
        (Method::POST, list.clone(), create_body(&spki(1), "enabled")),
        (Method::POST, list_uri("rsrv_none"), create.clone()),
        (Method::PATCH, a1.clone(), update.clone()),
        (Method::PATCH, a1.clone(), update_body(None, "disabled", 9)),
        (
            Method::PATCH,
            a1.clone(),
            update_body(Some(&spki(2)), "enabled", 1),
        ),
        (
            Method::PATCH,
            item_uri("rsrv_b", "chk_a1"),
            update_body(None, "disabled", 1),
        ),
        (
            Method::PATCH,
            item_uri("rsrv_a", "chk_none"),
            update_body(None, "disabled", 1),
        ),
        (Method::POST, a1_tenants.clone(), tenant.clone()),
        (Method::POST, a1_tenants.clone(), tenant_body("ten_off", 1)),
        (Method::POST, a1_tenants.clone(), tenant_body("ten_none", 1)),
        (Method::POST, a1_tenants.clone(), tenant_body("ten_b", 9)),
        (
            Method::POST,
            tenants_uri("rsrv_none", "chk_a1"),
            tenant_body("ten_off", 1),
        ),
        (Method::DELETE, a1_ten_a.clone(), remove_body(1)),
        (Method::DELETE, a1_ten_a.clone(), remove_body(9)),
        (
            Method::DELETE,
            tenant_uri("rsrv_a", "chk_a1", "ten_none"),
            remove_body(1),
        ),
        (
            Method::DELETE,
            tenant_uri("rsrv_b", "chk_a1", "ten_a"),
            remove_body(1),
        ),
    ];
    for (method, uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST, KEY_CLIENT] {
            let answer = send(&router, Some(key), method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
