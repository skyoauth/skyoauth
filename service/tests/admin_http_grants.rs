//! The service grant routes of the admin router (S10a-9) on a real
//! database, driven with `tower::ServiceExt::oneshot` through the tests'
//! fake acceptor (`admin_http::test_support::with_admin_peer`): the page of
//! a tenant's grants (`next` and the 1 MiB page budget included, disabled
//! ones listed, another tenant's never) and the read of one (404 for one of
//! another tenant and a missing one, the same bytes); the gated create,
//! full replace, delete and list additions (201 or 200 applied with the
//! toggle off or for a single actor who also holds instance
//! `security_admin`, 202 pending otherwise, 422 without the
//! acknowledgement, the approve of each pending kind on the tenant's path);
//! the dormant impersonation create, applied at once; the disable, the
//! short one and a disable-only full replace, and the two removals, applied
//! directly whatever the gate, in a disabled tenant too; the library's
//! refusals in their order where two meet; the checks the database applies
//! to the caller's values, refused before the gate with the gate on as
//! off, so nothing is queued that no approve could apply (the name's check
//! character by character against the database's); the path's tenant and
//! grant, joined to the grant's actor and target, checked after the
//! caller's role and before the library's refusals (404, writing nothing,
//! the list agreeing, a page of one included); a stored
//! `resource_constraints` no read can render (`null` on the reads, the
//! short disable and the removals, 500 on the strict writes) and a stored
//! `valid_until` no read can decode (500 everywhere, the page that fetches
//! it included); the size bound on the grant a write answers (400 at one
//! byte over, queued or applied alike) and never on a fail-safe write of
//! a stored grant over it; the request checks (400) and the credential and
//! role checks (401, 403; every route is the tenant's `trust_admin`'s
//! alone), each refusal writing nothing; and the audit chain intact after
//! the writes.
//!
//! The operators, tenants, principals, services, keysets, trust sources,
//! bindings, resource servers, assignments, grants and policy row are
//! seeded with plain SQL; the grants of the size bound through the
//! registry's test support.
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
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    ids::test_support::SequentialIds,
    operation::{Clock, MAX_OPERATION_BYTES, OPERATION_ANSWER_MARGIN},
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, ChainVerdict, GrantMode, JsonObject, NewServiceGrant,
            ServiceGrantChanges, Status, verify_audit_chain,
        },
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// The largest grant a write may answer: the operation size bound.
const LIMIT: usize = MAX_OPERATION_BYTES - OPERATION_ANSWER_MARGIN;

/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `trust_admin` who also holds instance `security_admin`
/// (`adm_both`).
const KEY_BOTH: &str = "spki-sha256:both";
/// `ten_a`'s `client_admin` (`adm_client`).
const KEY_CLIENT: &str = "spki-sha256:client";
/// `ten_a`'s `auditor` (`adm_tenant_aud`).
const KEY_TENANT_AUD: &str = "spki-sha256:tenant-aud";
/// An instance `security_admin` (`adm_sec1`): the approver.
const KEY_SEC1: &str = "spki-sha256:sec1";
/// An instance `auditor` (`adm_aud`).
const KEY_AUD: &str = "spki-sha256:aud";
/// The disabled tenant `ten_b`'s `trust_admin` (`adm_b`).
const KEY_B: &str = "spki-sha256:b";
/// `ten_c`'s `trust_admin` (`adm_c`).
const KEY_C: &str = "spki-sha256:c";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// The disabled credential of a `trust_admin` of `ten_a` (`adm_off`).
const KEY_OFF: &str = "spki-sha256:off";

/// Every usable credential without `ten_a`'s `trust_admin`.
const NOT_TRUST_A: [&str; 6] = [KEY_CLIENT, KEY_TENANT_AUD, KEY_SEC1, KEY_AUD, KEY_B, KEY_C];

const ANCHOR: &str = "deployment/operator-ca";

/// The tenant operation path of `ten_a`.
const OP_A: &str = "/admin/v1/tenants/ten_a/operations";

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

fn list_uri(tenant: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/grants")
}

fn item_uri(tenant: &str, id: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/grants/{id}")
}

fn bindings_uri(tenant: &str, id: &str) -> String {
    format!("{}/bindings", item_uri(tenant, id))
}

fn binding_uri(tenant: &str, id: &str, binding: &str) -> String {
    format!("{}/{binding}", bindings_uri(tenant, id))
}

fn audiences_uri(tenant: &str, id: &str) -> String {
    format!("{}/audiences", item_uri(tenant, id))
}

fn audience_uri(tenant: &str, id: &str, server: &str) -> String {
    format!("{}/{server}", audiences_uri(tenant, id))
}

fn approve_uri(id: &str) -> String {
    format!("{OP_A}/{id}/approve")
}

/// The seeded grant `grt_a` of `ten_a`: direct, enabled, of `wld_a`.
fn grt_a() -> Value {
    json!({
        "id": "grt_a", "tenant_id": "ten_a", "name": "deploy", "actor_principal_id": "wld_a",
        "target_service_id": null, "mode": "direct", "scopes": ["read", "write"],
        "default_scopes": ["read"], "resource_constraints": {"v": ["1"]}, "max_ttl": 300,
        "valid_until": T0, "status": "enabled", "activation_state": "not_required",
        "allowed_binding_ids": ["bnd_a1"], "resource_server_ids": ["rs_1"], "revision": 1,
    })
}

/// The seeded grant `grt_d` of `ten_a`: a disabled delegation of `wld_a`
/// to `svc_a`.
fn grt_d() -> Value {
    json!({
        "id": "grt_d", "tenant_id": "ten_a", "name": "delegate", "actor_principal_id": "wld_a",
        "target_service_id": "svc_a", "mode": "delegation", "scopes": ["read"],
        "default_scopes": null, "resource_constraints": {}, "max_ttl": 60,
        "valid_until": null, "status": "disabled", "activation_state": "not_required",
        "allowed_binding_ids": ["bnd_a1", "bnd_a2"], "resource_server_ids": [], "revision": 1,
    })
}

/// The seeded grant `grt_i` of `ten_a`: a dormant impersonation of `wld_b`
/// as `svc_a`.
fn grt_i() -> Value {
    json!({
        "id": "grt_i", "tenant_id": "ten_a", "name": "imp", "actor_principal_id": "wld_b",
        "target_service_id": "svc_a", "mode": "impersonation", "scopes": ["read"],
        "default_scopes": null, "resource_constraints": {}, "max_ttl": 60,
        "valid_until": null, "status": "disabled", "activation_state": "requires_reapproval",
        "allowed_binding_ids": ["bnd_b1"], "resource_server_ids": [], "revision": 1,
    })
}

/// The seeded grants of `ten_a` as the routes answer them, by ID.
fn seeded_objects() -> Vec<Value> {
    vec![grt_a(), grt_d(), grt_i()]
}

/// A create body: a direct, enabled grant of `ten_a`'s `wld_a` with
/// `bnd_a1` and `rs_1`, acknowledged.
fn create_body(name: &str) -> Value {
    json!({
        "name": name, "actor_principal_id": "wld_a", "target_service_id": null,
        "mode": "direct", "scopes": ["read"], "default_scopes": null,
        "resource_constraints": {}, "max_ttl": 60, "valid_until": null, "status": "enabled",
        "activation_state": "not_required", "allowed_binding_ids": ["bnd_a1"],
        "resource_server_ids": ["rs_1"], "acknowledge_widening": true,
    })
}

/// A dormant impersonation create of `wld_a` as `svc_a`, without the
/// acknowledgement.
fn dormant_body(name: &str) -> Value {
    json!({
        "name": name, "actor_principal_id": "wld_a", "target_service_id": "svc_a",
        "mode": "impersonation", "scopes": ["read"], "default_scopes": null,
        "resource_constraints": {}, "max_ttl": 60, "valid_until": null, "status": "disabled",
        "activation_state": "requires_reapproval", "allowed_binding_ids": ["bnd_a1"],
        "resource_server_ids": [],
    })
}

/// The full replace of the object `object` (its eight mutable members) at
/// `expected_revision`, acknowledged.
fn replace_of(object: &Value, expected_revision: i64) -> Value {
    let mut body = json!({"expected_revision": expected_revision, "acknowledge_widening": true});
    for member in [
        "name",
        "scopes",
        "default_scopes",
        "resource_constraints",
        "max_ttl",
        "valid_until",
        "status",
        "activation_state",
    ] {
        body[member] = object[member].clone();
    }
    body
}

/// The short disable at `expected_revision`.
fn short_disable(expected_revision: i64) -> Value {
    json!({ "status": "disabled", "expected_revision": expected_revision })
}

/// A delete body at `expected_revision`, acknowledged.
fn delete_body(expected_revision: i64) -> Value {
    json!({ "expected_revision": expected_revision, "acknowledge_widening": true })
}

/// A removal body at `expected_revision`.
fn remove_body(expected_revision: i64) -> Value {
    json!({ "expected_revision": expected_revision })
}

/// A binding addition at `expected_revision`, acknowledged.
fn add_binding_body(binding: &str, expected_revision: i64) -> Value {
    json!({
        "binding_id": binding, "expected_revision": expected_revision,
        "acknowledge_widening": true,
    })
}

/// An audience addition at `expected_revision`, acknowledged.
fn add_audience_body(server: &str, expected_revision: i64) -> Value {
    json!({
        "resource_server_id": server, "expected_revision": expected_revision,
        "acknowledge_widening": true,
    })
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

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn object(value: Value) -> JsonObject {
    let Value::Object(object) = value else {
        panic!("not an object")
    };
    object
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

/// The seeded database (plain SQL): the policy row (the gate on, no single
/// actor); the tenants `ten_a` and `ten_c` (enabled) and `ten_b`
/// (disabled); in `ten_a` the workload principals `wld_a` and `wld_b`, the
/// service `svc_a` (its principal and its identity), the service principal
/// `svc_lone` without an identity, the human principal `hum_a`, the keyset
/// `ks_a` and its source `tsrc_a`, the bindings `bnd_a1` and `bnd_a2` of
/// `wld_a` and `bnd_b1` of `wld_b`; the resource servers `rs_1`, `rs_2`,
/// `rs_off` and `rs_none`, the first two assigned to `ten_a` (enabled),
/// `rs_off` too (disabled), `rs_none` not; the grants `grt_a`, `grt_d` and
/// `grt_i` ([`seeded_objects`]); in `ten_b` `wld_bb`, `ks_b`, `tsrc_bb`,
/// `bnd_bb` and the enabled direct grant `grt_bb` (`old`); in `ten_c`
/// `wld_c`, `ks_c`, `tsrc_c`, `bnd_c` and the grant `grt_c` (the name of
/// `grt_a`); and the operators of the `KEY_*` constants, each with one
/// credential and one binding (`adm_both` two).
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
    sqlx::raw_sql(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
           ('ten_a', 'ten_a', 'ns_a', 'enabled'), ('ten_b', 'ten_b', 'ns_b', 'disabled'), \
           ('ten_c', 'ten_c', 'ns_c', 'enabled'); \
         INSERT INTO principal (id, tenant_id, kind, name, status) VALUES \
           ('wld_a', 'ten_a', 'workload', 'wld_a', 'enabled'), \
           ('wld_b', 'ten_a', 'workload', 'wld_b', 'enabled'), \
           ('svc_a', 'ten_a', 'service', 'svc_a', 'enabled'), \
           ('svc_lone', 'ten_a', 'service', 'svc_lone', 'enabled'), \
           ('hum_a', 'ten_a', 'human', 'hum_a', 'enabled'), \
           ('wld_bb', 'ten_b', 'workload', 'wld_bb', 'enabled'), \
           ('wld_c', 'ten_c', 'workload', 'wld_c', 'enabled'), \
           ('svc_c', 'ten_c', 'service', 'svc_c', 'enabled'); \
         INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) VALUES \
           ('svc_a', 'ten_a', 'svc_a', '[\"read\"]', '{}', 'enabled'), \
           ('svc_c', 'ten_c', 'svc_c', '[\"read\"]', '{}', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
           ('ks_a', 'ten_a', 'ks_a', 'enabled'), ('ks_b', 'ten_b', 'ks_b', 'enabled'), \
           ('ks_c', 'ten_c', 'ks_c', 'enabled'); \
         INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
           audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) VALUES \
           ('tsrc_a', 'ten_a', 'tsrc_a', 'uploaded_jwks', 'https://issuer.example', 'ks_a', \
             '[\"a\"]', '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled'), \
           ('tsrc_bb', 'ten_b', 'tsrc_bb', 'uploaded_jwks', 'https://issuer.example', 'ks_b', \
             '[\"a\"]', '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled'), \
           ('tsrc_c', 'ten_c', 'tsrc_c', 'uploaded_jwks', 'https://issuer.example', 'ks_c', \
             '[\"a\"]', '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled'); \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) VALUES \
           ('bnd_a1', 'ten_a', 'a1', 'tsrc_a', 'generic_production', '{\"sub\":\"a1\"}', \
             'wld_a', 'enabled'), \
           ('bnd_a2', 'ten_a', 'a2', 'tsrc_a', 'generic_production', '{\"sub\":\"a2\"}', \
             'wld_a', 'enabled'), \
           ('bnd_b1', 'ten_a', 'b1', 'tsrc_a', 'generic_production', '{\"sub\":\"b1\"}', \
             'wld_b', 'enabled'), \
           ('bnd_bb', 'ten_b', 'bb', 'tsrc_bb', 'generic_production', '{\"sub\":\"bb\"}', \
             'wld_bb', 'enabled'), \
           ('bnd_c', 'ten_c', 'c', 'tsrc_c', 'generic_production', '{\"sub\":\"c\"}', \
             'wld_c', 'enabled'); \
         INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) VALUES \
           ('rs_1', 'https://api-1.example', 'api-1', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'), \
           ('rs_2', 'https://api-2.example', 'api-2', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'), \
           ('rs_off', 'https://api-off.example', 'api-off', '[\"wif\"]', '[\"read\"]', '[]', \
             'enabled'), \
           ('rs_none', 'https://api-none.example', 'api-none', '[\"wif\"]', '[\"read\"]', '[]', \
             'enabled'); \
         INSERT INTO audience_tenant_assignment (id, resource_server_id, tenant_id, \
           allowed_profiles, allowed_scopes, constraint_versions, status) VALUES \
           ('ata_1', 'rs_1', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'), \
           ('ata_2', 'rs_2', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'), \
           ('ata_off', 'rs_off', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'disabled'); \
         INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, \
           target_service_id, mode, scopes, default_scopes, resource_constraints, max_ttl, \
           valid_until, status, activation_state) VALUES \
           ('grt_a', 'ten_a', 'deploy', 'wld_a', NULL, 'direct', '[\"read\",\"write\"]', \
             '[\"read\"]', '{\"v\":[\"1\"]}', 300, \
             timestamptz 'epoch' + 1790000000123456 * interval '1 microsecond', \
             'enabled', 'not_required'), \
           ('grt_d', 'ten_a', 'delegate', 'wld_a', 'svc_a', 'delegation', '[\"read\"]', NULL, \
             '{}', 60, NULL, 'disabled', 'not_required'), \
           ('grt_i', 'ten_a', 'imp', 'wld_b', 'svc_a', 'impersonation', '[\"read\"]', NULL, \
             '{}', 60, NULL, 'disabled', 'requires_reapproval'), \
           ('grt_bb', 'ten_b', 'old', 'wld_bb', NULL, 'direct', '[\"read\"]', NULL, '{}', 60, \
             NULL, 'enabled', 'not_required'), \
           ('grt_c', 'ten_c', 'deploy', 'wld_c', NULL, 'direct', '[\"read\"]', NULL, '{}', 60, \
             NULL, 'enabled', 'not_required'); \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
           VALUES ('grt_a', 'bnd_a1', 'ten_a', 'wld_a'), ('grt_d', 'bnd_a1', 'ten_a', 'wld_a'), \
           ('grt_d', 'bnd_a2', 'ten_a', 'wld_a'), ('grt_i', 'bnd_b1', 'ten_a', 'wld_b'), \
           ('grt_bb', 'bnd_bb', 'ten_b', 'wld_bb'), ('grt_c', 'bnd_c', 'ten_c', 'wld_c'); \
         INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
           VALUES ('grt_a', 'ten_a', 'rs_1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_both", KEY_BOTH, on, "trust_admin", Some("ten_a")),
        ("adm_client", KEY_CLIENT, on, "client_admin", Some("ten_a")),
        (
            "adm_tenant_aud",
            KEY_TENANT_AUD,
            on,
            "auditor",
            Some("ten_a"),
        ),
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", None),
        ("adm_b", KEY_B, on, "trust_admin", Some("ten_b")),
        ("adm_c", KEY_C, on, "trust_admin", Some("ten_c")),
        ("adm_off", KEY_OFF, "disabled", "trust_admin", Some("ten_a")),
    ] {
        insert_operator(&pool, (admin, key, credential_status), (role, tenant)).await;
    }
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ('rb_adm_both_sec', 'adm_both', 'security_admin', NULL, 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
}

/// The policy row set to the two flags: the operator-owned
/// `widening_second_approver` advances the revision, the mirrored
/// `single_actor_mode` keeps it (the row's trigger), so one statement each,
/// and only when the value changes.
async fn set_policy(pool: &PgPool, widening_second_approver: bool, single_actor_mode: bool) {
    sqlx::query(
        "UPDATE instance_security_policy \
         SET widening_second_approver = $1, revision = revision + 1 \
         WHERE widening_second_approver <> $1",
    )
    .bind(widening_second_approver)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE instance_security_policy SET single_actor_mode = $1 \
         WHERE single_actor_mode <> $1",
    )
    .bind(single_actor_mode)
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

/// The object of an applied write's body, which must be `status` and
/// exactly `{"result":"applied","object":...}`.
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_status(answer, status);
    assert_eq!(members(&answer.body), names(&["result", "object"]));
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// The ID and the approve body of a pending operation (202) of `kind` in
/// `ten_a`, requested by `actor` at `expected_revision`, and its plan.
#[track_caller]
fn pending_operation(
    answer: &Answer,
    (kind, actor, expected_revision): (&str, &str, i64),
) -> (String, Value, Value) {
    assert_status(answer, StatusCode::ACCEPTED);
    assert_eq!(members(&answer.body), names(&["result", "operation"]));
    assert_eq!(answer.body["result"], "pending");
    let operation = &answer.body["operation"];
    assert_eq!(operation["tenant_id"], "ten_a");
    let id = operation["id"].as_str().unwrap();
    assert!(id.starts_with("oper_"), "{id}");
    assert_eq!(operation["kind"], kind);
    assert_eq!(operation["actor_id"], actor);
    assert_eq!(operation["expected_revision"], expected_revision);
    assert_eq!(operation["outcome"], "pending");
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    (id.to_owned(), echo, plan)
}

/// The approve of the pending operation `id` by `KEY_SEC1`: 200 with the
/// applied grant, which it returns.
async fn approve(router: &Router, id: &str, echo: &Value) -> Value {
    let approved = post(router, KEY_SEC1, &approve_uri(id), echo).await;
    assert_status(&approved, StatusCode::OK);
    assert_eq!(
        members(&approved.body),
        names(&["result", "operation_id", "object"])
    );
    assert_eq!(approved.body["result"], "applied");
    assert_eq!(approved.body["operation_id"], id);
    approved.body["object"].clone()
}

/// The statements of [`snapshot`] that read the events and the
/// operations.
const LOG_ROWS: [&str; 2] = [
    "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
       || coalesce(previous_revision::text, '-') || ':' \
       || coalesce(new_revision::text, '-') FROM audit_event ORDER BY sequence",
    "SELECT id || ':' || kind || ':' || outcome FROM administrative_operation ORDER BY id",
];

/// Every row a grant route may write, as text: the events, the
/// operations, the grants (their constraints by digest) and their two
/// lists.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = rows_of(pool, &LOG_ROWS).await;
    rows.extend(grant_rows(pool).await);
    rows
}

/// The rows `statements` read, each statement before its rows.
async fn rows_of(pool: &PgPool, statements: &[&'static str]) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in statements {
        let found: Vec<String> = sqlx::query_scalar(*statement)
            .fetch_all(pool)
            .await
            .unwrap();
        rows.push((*statement).to_owned());
        rows.extend(found);
    }
    rows
}

/// The grants (their constraints by digest) and their two lists, as text.
async fn grant_rows(pool: &PgPool) -> Vec<String> {
    rows_of(
        pool,
        &[
            "SELECT id || ':' || tenant_id || ':' || name || ':' || actor_principal_id || ':' \
           || coalesce(target_service_id, '-') || ':' || mode || ':' || scopes::text || ':' \
           || coalesce(default_scopes::text, '-') || ':' || md5(resource_constraints::text) \
           || ':' || max_ttl || ':' || coalesce(valid_until::text, '-') || ':' || status \
           || ':' || activation_state || ':' || revision FROM service_grant ORDER BY id",
            "SELECT grant_id || ':' || binding_id FROM service_grant_binding \
           ORDER BY grant_id, binding_id",
            "SELECT grant_id || ':' || resource_server_id FROM service_grant_resource_server \
           ORDER BY grant_id, resource_server_id",
        ],
    )
    .await
}

/// An audit event's `(action, object_id, outcome, previous_revision,
/// new_revision)`.
type Event = (String, String, String, Option<i64>, Option<i64>);

fn event(
    action: &str,
    object_id: &str,
    outcome: &str,
    (previous, new): (Option<i64>, Option<i64>),
) -> Event {
    (
        action.to_owned(),
        object_id.to_owned(),
        outcome.to_owned(),
        previous,
        new,
    )
}

/// The last audit event, which must be of `ten_a`.
async fn last_event(pool: &PgPool) -> Event {
    let (tenant, action, object, outcome, previous, new): (
        Option<String>,
        String,
        String,
        String,
        Option<i64>,
        Option<i64>,
    ) = sqlx::query_as(
        "SELECT tenant_id, action, object_id, outcome, previous_revision, new_revision \
         FROM audit_event ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(tenant.as_deref(), Some("ten_a"));
    (action, object, outcome, previous, new)
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

/// `GET uri` as `key`: 200 and the bare object, whatever the query (one
/// is ignored).
async fn read_as(router: &Router, key: &str, uri: &str) -> Value {
    let answer = get(router, key, uri).await;
    assert_status(&answer, StatusCode::OK);
    for query in ["limit=x", "after=a%00b&x=1"] {
        let again = get(router, key, &format!("{uri}?{query}")).await;
        assert_status(&again, StatusCode::OK);
        assert_eq!(again.body, answer.body, "{uri}?{query}");
    }
    answer.body
}

async fn read_one(router: &Router, id: &str) -> Value {
    read_as(router, KEY_TRUST, &item_uri("ten_a", id)).await
}

/// The page of `ten_a`'s grants with `query`, read by `KEY_TRUST`: the IDs
/// it lists, its `next` and its body's length.
async fn page(router: &Router, query: &str) -> (Vec<String>, Value, usize) {
    let uri = if query.is_empty() {
        list_uri("ten_a")
    } else {
        format!("{}?{query}", list_uri("ten_a"))
    };
    let answer = get(router, KEY_TRUST, &uri).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["grants", "next"]));
    let ids = answer.body["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|grant| grant["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

/// The open operations of `ten_a` that `KEY_TRUST` reads on the tenant's
/// operation list (its own), each `(kind, plan)`.
async fn open_operations(router: &Router) -> Vec<(String, Value)> {
    let answer = get(router, KEY_TRUST, OP_A).await;
    assert_status(&answer, StatusCode::OK);
    answer.body["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|operation| {
            let plan = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
            (operation["kind"].as_str().unwrap().to_owned(), plan)
        })
        .collect()
}

/// The page by ID byte-wise, disabled ones included, another tenant's
/// never; its `next` the last ID exactly when one follows; each element
/// the single read's object, the members in the contract's order. The list
/// is the tenant's `trust_admin`'s only (403 otherwise; 401 without a
/// usable credential); a disabled tenant's `trust_admin` lists its grants;
/// a tenant that does not exist is 403 (no binding names it); a bad query
/// is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_a_tenants_grants() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let a = list_uri("ten_a");

    let objects = seeded_objects();
    let all = get(&router, KEY_TRUST, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(all.body, json!({"grants": objects.clone(), "next": null}));
    // The members in the contract's order, as written.
    let first = get(&router, KEY_TRUST, &format!("{a}?limit=1")).await;
    let expected = concat!(
        r#"{"grants":[{"id":"grt_a","tenant_id":"ten_a","name":"deploy","#,
        r#""actor_principal_id":"wld_a","target_service_id":null,"mode":"direct","#,
        r#""scopes":["read","write"],"default_scopes":["read"],"#,
        r#""resource_constraints":{"v":["1"]},"max_ttl":300,"valid_until":1790000000123456,"#,
        r#""status":"enabled","activation_state":"not_required","#,
        r#""allowed_binding_ids":["bnd_a1"],"resource_server_ids":["rs_1"],"revision":1}],"#,
        r#""next":"grt_a"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["grt_a", "grt_d"]), json!("grt_d")));
    let (listed, next, _) = page(&router, "limit=2&after=grt_d").await;
    assert_eq!((listed, next), (ids(&["grt_i"]), Value::Null));
    let (listed, next, _) = page(&router, "limit=3").await;
    assert_eq!((listed.len(), next), (3, Value::Null));
    let (listed, next, _) = page(&router, "after=grt_i").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    let (listed, next, _) = page(&router, "limit=1&after=grt_b").await;
    assert_eq!((listed, next), (ids(&["grt_d"]), json!("grt_d")));
    let (listed, next, _) = page(&router, "limit=0").await;
    assert_eq!((listed, next), (ids(&["grt_a"]), json!("grt_a")));
    let (listed, next, _) = page(&router, "limit=501").await;
    assert_eq!((listed.len(), next), (3, Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, id).await, element);
    }
    let b = get(&router, KEY_B, &list_uri("ten_b")).await;
    assert_status(&b, StatusCode::OK);
    let listed: Vec<&str> = (b.body["grants"].as_array().unwrap().iter())
        .map(|grant| grant["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["grt_bb"]);
    let c = get(&router, KEY_C, &list_uri("ten_c")).await;
    assert_eq!(c.body["grants"][0]["id"], "grt_c");
    assert_eq!(c.body["grants"].as_array().unwrap().len(), 1);

    for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
        let answer = send(&router, key, Method::GET, &a, "").await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    for key in NOT_TRUST_A {
        let answer = get(&router, key, &a).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    let answer = get(&router, KEY_TRUST, &list_uri("ten_none")).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    for query in [
        "limit=x",
        "limit=-1",
        "after=a%00b",
        "after=%FF",
        "%FF=1",
        "x=1",
        "limit=1&limit=2",
    ] {
        let answer = get(&router, KEY_TRUST, &format!("{a}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let answer = get(&router, KEY_TRUST, &list_uri("ten%00a")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The single read answers the grant; one of another tenant and a missing
/// one are each 404, the same bytes, to the tenant's `trust_admin`; every
/// other caller is 403 for each, 401 without a usable credential; a NUL in
/// the path is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_single_read_answers_one_grant_and_404_otherwise() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    assert_eq!(read_one(&router, "grt_i").await, grt_i());
    let bb = read_as(&router, KEY_B, &item_uri("ten_b", "grt_bb")).await;
    assert_eq!(bb["name"], "old");
    let mut bodies = BTreeSet::new();
    for id in ["grt_c", "grt_bb", "grt_none", "wld_a", "bnd_a1"] {
        let answer = get(&router, KEY_TRUST, &item_uri("ten_a", id)).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        bodies.insert(answer.length);
    }
    assert_eq!(bodies.len(), 1);
    for id in ["grt_a", "grt_none", "grt_c"] {
        let uri = item_uri("ten_a", id);
        for key in NOT_TRUST_A {
            let answer = get(&router, key, &uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, &uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
    }
    for uri in [item_uri("ten_a", "grt%00a"), item_uri("ten%00a", "grt_a")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The create applies at once when the gate allows it: 201 with the grant
/// at revision 1, its ID generated, as its read answers it,
/// `service_grant.create` with outcome `success_single_actor` (under
/// `single_actor_mode`, a `trust_admin` who also holds instance
/// `security_admin`) or `success_widening` (the toggle off); under
/// `single_actor_mode` a requester without `security_admin` is pending. A
/// dormant impersonation create applies at once with the gate on and
/// without the acknowledgement (outcome `success`). A name another grant of
/// the tenant holds is 409 `conflict` (another tenant's is free). Without
/// the acknowledgement it is 422, whatever the gate.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_applies_when_the_gate_allows_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");

    let dormant = applied(
        &post(&router, KEY_TRUST, &a, &dormant_body("dormant")).await,
        StatusCode::CREATED,
    );
    let dormant_id = dormant["id"].as_str().unwrap().to_owned();
    assert!(dormant_id.starts_with("grnt_"), "{dormant_id}");
    let expected = with(
        with(
            with(dormant_body("dormant"), "id", json!(dormant_id)),
            "tenant_id",
            json!("ten_a"),
        ),
        "revision",
        json!(1),
    );
    assert_eq!(dormant, expected);
    assert_eq!(read_one(&router, &dormant_id).await, dormant);
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.create",
            &dormant_id,
            "success",
            (None, Some(1))
        )
    );

    set_policy(&pool, true, true).await;
    let object = applied(
        &post(&router, KEY_BOTH, &a, &create_body("one")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    let expected = with(
        with(
            with(
                without(create_body("one"), "acknowledge_widening"),
                "id",
                json!(id),
            ),
            "tenant_id",
            json!("ten_a"),
        ),
        "revision",
        json!(1),
    );
    assert_eq!(object, expected);
    assert_eq!(read_one(&router, &id).await, object);
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.create",
            &id,
            "success_single_actor",
            (None, Some(1))
        )
    );
    let pending = post(&router, KEY_TRUST, &a, &create_body("two")).await;
    pending_operation(&pending, ("service_grant_create", "adm_trust", 0));

    set_policy(&pool, false, false).await;
    let body = with(
        with(create_body("two"), "status", json!("disabled")),
        "valid_until",
        json!(T0 + 1),
    );
    let object = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    let two = object["id"].as_str().unwrap().to_owned();
    assert_eq!(
        (&object["status"], &object["valid_until"]),
        (&json!("disabled"), &json!(T0 + 1))
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.create",
            &two,
            "success_widening",
            (None, Some(1))
        )
    );
    let (listed, _, _) = page(&router, "").await;
    let mut expected_ids = ids(&["grt_a", "grt_d", "grt_i"]);
    expected_ids.extend([dormant_id, id, two]);
    expected_ids.sort();
    assert_eq!(listed, expected_ids);

    let before = snapshot(&pool).await;
    for name in ["one", "deploy"] {
        let answer = post(&router, KEY_TRUST, &a, &create_body(name)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    for body in [
        without(create_body("three"), "acknowledge_widening"),
        with(create_body("three"), "acknowledge_widening", json!(false)),
        with(
            without(create_body("three"), "acknowledge_widening"),
            "status",
            json!("disabled"),
        ),
    ] {
        let answer = post(&router, KEY_TRUST, &a, &body).await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    let body = json!({
        "name": "one", "actor_principal_id": "wld_c", "target_service_id": null,
        "mode": "direct", "scopes": ["read"], "default_scopes": null,
        "resource_constraints": {}, "max_ttl": 60, "valid_until": null, "status": "enabled",
        "activation_state": "not_required", "allowed_binding_ids": ["bnd_c"],
        "resource_server_ids": [], "acknowledge_widening": true,
    });
    let object = applied(
        &post(&router, KEY_C, &list_uri("ten_c"), &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(object["tenant_id"], "ten_c");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// On a database a restore damaged (written past the foreign keys), a
/// create that could leave no usable grant is 409 and writes nothing, gate
/// on or off, a dormant one included: a target identity whose service
/// principal is missing, or is of another kind, would be a grant no read or
/// write serves; an assignment whose resource server is missing would queue
/// a plan no approve can read.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_on_a_damaged_reference_writes_nothing() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE service_identity DROP CONSTRAINT service_identity_id_fkey; \
         ALTER TABLE audience_tenant_assignment \
           DROP CONSTRAINT audience_tenant_assignment_resource_server_id_fkey; \
         INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) VALUES \
           ('svc_ghost', 'ten_a', 'svc_ghost', '[\"read\"]', '{}', 'enabled'), \
           ('wld_b', 'ten_a', 'wrong_kind', '[\"read\"]', '{}', 'enabled'); \
         INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
           VALUES ('asg_ghost', 'rs_ghost', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', \
            'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let router = router(&pool);
    let a = list_uri("ten_a");
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for target in ["svc_ghost", "wld_b"] {
            let delegation = with(
                with(create_body("damaged"), "mode", json!("delegation")),
                "target_service_id",
                json!(target),
            );
            let dormant = with(dormant_body("damaged"), "target_service_id", json!(target));
            for body in [delegation, dormant] {
                let answer = post(&router, KEY_TRUST, &a, &body).await;
                assert_error(&answer, StatusCode::CONFLICT, "conflict");
                assert_eq!(snapshot(&pool).await, before, "{gate} {target}");
            }
        }
    }
    let body = with(
        create_body("damaged"),
        "resource_server_ids",
        json!(["rs_1", "rs_ghost"]),
    );
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let answer = post(&router, KEY_TRUST, &a, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
        assert_eq!(snapshot(&pool).await, before, "{gate}");
    }
    db.drop([pool]).await;
}

/// A create naming the resource server `rs_deep`, whose stored
/// `constraint_versions` no strict reader decodes (nested 200 levels deep,
/// written outside the service), behind the enabled assignment `ata_deep`,
/// applies (201): the applied create counts its audiences' servers by ID
/// and reads no column of them. So with the gate off, and for a dormant
/// create with the gate on, which applies at once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_naming_an_undecodable_resource_server_applies() {
    let (db, pool) = seeded().await;
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    sqlx::query(
        "INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
         VALUES ('rs_deep', 'https://api-deep.example', 'api-deep', '[\"wif\"]', \
           '[\"read\"]', $1::jsonb, 'enabled')",
    )
    .bind(&deep)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(
        "INSERT INTO audience_tenant_assignment (id, resource_server_id, tenant_id, \
           allowed_profiles, allowed_scopes, constraint_versions, status) VALUES \
           ('ata_deep', 'rs_deep', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let router = router(&pool);
    let a = list_uri("ten_a");
    let servers = json!(["rs_1", "rs_deep"]);

    set_policy(&pool, false, false).await;
    let body = with(create_body("deep"), "resource_server_ids", servers.clone());
    let object = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(object["resource_server_ids"], servers);

    set_policy(&pool, true, false).await;
    let body = with(
        dormant_body("dormant"),
        "resource_server_ids",
        servers.clone(),
    );
    let object = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(object["resource_server_ids"], servers);
    assert_eq!(object["status"], "disabled");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// On a database a restore damaged, an audience addition onto an enabled
/// assignment whose resource server is gone (`asg_ghost` of `rs_ghost`) is
/// 409 `conflict`, as the assignment's foreign key, and writes nothing:
/// applied at once (gate off, and the one actor under `single_actor_mode`)
/// and pending (gate on) alike, so nothing is queued that no approve can
/// read. The removal of such an audience, written past the foreign keys
/// too, still applies (200).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_audience_addition_onto_a_lost_resource_server_writes_nothing() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE audience_tenant_assignment \
           DROP CONSTRAINT audience_tenant_assignment_resource_server_id_fkey; \
         INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
           VALUES ('asg_ghost', 'rs_ghost', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', \
            'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let router = router(&pool);
    let uri = audiences_uri("ten_a", "grt_a");
    let before = snapshot(&pool).await;
    for (gate, single, key) in [
        (true, false, KEY_TRUST),
        (false, false, KEY_TRUST),
        (true, true, KEY_BOTH),
    ] {
        set_policy(&pool, gate, single).await;
        let answer = post(&router, key, &uri, &add_audience_body("rs_ghost", 1)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
        assert_eq!(snapshot(&pool).await, before, "{gate} {single}");
    }

    // An addition queued while the server was there is refused at its
    // approve once the server is gone, the operation still pending.
    sqlx::raw_sql(
        "INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
           VALUES ('rs_ghost', 'https://ghost.example', 'ghost', '[\"wif\"]', '[\"read\"]', \
            '[]', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_policy(&pool, true, false).await;
    let queued = post(&router, KEY_TRUST, &uri, &add_audience_body("rs_ghost", 1)).await;
    let (id, echo, _) = pending_operation(&queued, ("service_grant_audience_add", "adm_trust", 1));
    sqlx::raw_sql(
        "ALTER TABLE resource_server DISABLE TRIGGER USER; \
         DELETE FROM resource_server WHERE id = 'rs_ghost'; \
         ALTER TABLE resource_server ENABLE TRIGGER USER",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let answer = post(&router, KEY_SEC1, &approve_uri(&id), &echo).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    assert_eq!(snapshot(&pool).await, before, "approve");

    // The removal of the lost server's audience (its row is the
    // assignment's, which is there) applies at once, gate on.
    sqlx::raw_sql(
        "INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
           VALUES ('grt_a', 'ten_a', 'rs_ghost')",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_policy(&pool, true, false).await;
    let answer = delete(
        &router,
        KEY_TRUST,
        &audience_uri("ten_a", "grt_a", "rs_ghost"),
        &remove_body(1),
    )
    .await;
    let object = applied(&answer, StatusCode::OK);
    assert_eq!(object["resource_server_ids"], json!(["rs_1"]));
    assert_eq!(object["revision"], 2);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Under the gate a create, a widening update, a delete and the two list
/// additions are each a pending operation (202) of the path's tenant, with
/// nothing written to the grants; the requester reads them on the tenant's
/// operation path; an instance `security_admin` approves each there, which
/// applies it and answers the grant as the direct write would.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_gated_writes_are_pending_until_approved() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");

    let grants_before = grant_rows(&pool).await;
    let pending = post(&router, KEY_TRUST, &a, &create_body("gated")).await;
    assert_eq!(grant_rows(&pool).await, grants_before);
    let (id, echo, plan) = pending_operation(&pending, ("service_grant_create", "adm_trust", 0));
    let grant_id = plan["grant_id"].as_str().unwrap().to_owned();
    assert!(grant_id.starts_with("grnt_"), "{grant_id}");
    assert_eq!(plan["name"], "gated");
    assert_eq!(plan["allowed_binding_ids"], json!(["bnd_a1"]));
    let read = get(&router, KEY_TRUST, &format!("{OP_A}/{id}")).await;
    assert_eq!(read.body, pending.body["operation"]);
    assert_eq!(
        open_operations(&router).await,
        vec![("service_grant_create".to_owned(), plan.clone())]
    );
    let object = approve(&router, &id, &echo).await;
    assert_eq!(object["id"], grant_id.as_str());
    assert_eq!(object["name"], "gated");
    assert_eq!(object["revision"], 1);
    assert_eq!(read_one(&router, &grant_id).await, object);

    // A widening update, then the two additions and a delete, each pending
    // at the stored revision with no grant row written.
    let uri = item_uri("ten_a", "grt_a");
    let body = with(replace_of(&grt_a(), 1), "max_ttl", json!(120));
    let before = grant_rows(&pool).await;
    let pending = patch(&router, KEY_TRUST, &uri, &body).await;
    let (update, update_echo, plan) =
        pending_operation(&pending, ("service_grant_update", "adm_trust", 1));
    assert_eq!(plan["grant_id"], "grt_a");
    let pending = post(
        &router,
        KEY_TRUST,
        &bindings_uri("ten_a", "grt_d"),
        &add_binding_body("bnd_a2", 1),
    )
    .await;
    // `bnd_a2` is listed already: 409, nothing queued.
    assert_error(&pending, StatusCode::CONFLICT, "conflict");
    let pending = post(
        &router,
        KEY_TRUST,
        &audiences_uri("ten_a", "grt_a"),
        &add_audience_body("rs_2", 1),
    )
    .await;
    let (audience, audience_echo, plan) =
        pending_operation(&pending, ("service_grant_audience_add", "adm_trust", 1));
    assert_eq!(
        (&plan["grant_id"], &plan["resource_server_id"]),
        (&json!("grt_a"), &json!("rs_2"))
    );
    let pending = delete(
        &router,
        KEY_TRUST,
        &item_uri("ten_a", "grt_d"),
        &delete_body(1),
    )
    .await;
    let (removal, removal_echo, plan) =
        pending_operation(&pending, ("service_grant_delete", "adm_trust", 1));
    assert_eq!(plan["grant_id"], "grt_d");
    assert_eq!(grant_rows(&pool).await, before);
    assert_eq!(read_one(&router, "grt_a").await, grt_a());

    let object = approve(&router, &update, &update_echo).await;
    assert_eq!(
        (&object["max_ttl"], &object["revision"]),
        (&json!(120), &json!(2))
    );
    // The audience addition expected revision 1: the update moved it.
    let answer = post(&router, KEY_SEC1, &approve_uri(&audience), &audience_echo).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    let pending = post(
        &router,
        KEY_TRUST,
        &audiences_uri("ten_a", "grt_a"),
        &add_audience_body("rs_2", 2),
    )
    .await;
    let (audience, audience_echo, _) =
        pending_operation(&pending, ("service_grant_audience_add", "adm_trust", 2));
    let object = approve(&router, &audience, &audience_echo).await;
    assert_eq!(object["resource_server_ids"], json!(["rs_1", "rs_2"]));
    assert_eq!(object["revision"], 3);
    let pending = post(
        &router,
        KEY_TRUST,
        &bindings_uri("ten_a", "grt_a"),
        &add_binding_body("bnd_a2", 3),
    )
    .await;
    let (binding, binding_echo, plan) =
        pending_operation(&pending, ("service_grant_binding_add", "adm_trust", 3));
    assert_eq!(plan["binding_id"], "bnd_a2");
    let object = approve(&router, &binding, &binding_echo).await;
    assert_eq!(object["allowed_binding_ids"], json!(["bnd_a1", "bnd_a2"]));
    assert_eq!(object["revision"], 4);
    assert_eq!(read_one(&router, "grt_a").await, object);

    let object = approve(&router, &removal, &removal_echo).await;
    assert_eq!(object, grt_d());
    let answer = get(&router, KEY_TRUST, &item_uri("ten_a", "grt_d")).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A create's references are the library's checks, after the path's tenant
/// and the gate: an actor of another tenant, of another kind or missing; a
/// target that is not a service of the tenant (another tenant's, a service
/// principal without its identity, missing); a binding missing, of another
/// actor or of another tenant; an audience not assigned to the tenant or
/// whose assignment is disabled: each 409 `conflict`, applied at once and
/// pending alike (read at the request, no operation queued). No binding is
/// 409 after the tenant's status. The tenant's status (409
/// `tenant_disabled`) comes before the references, the acknowledgement
/// (422) before the tenant's status. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_refused_in_the_librarys_order() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let before = snapshot(&pool).await;
    let base = create_body("refs");
    let delegation = |target: &str| {
        with(
            with(base.clone(), "mode", json!("delegation")),
            "target_service_id",
            json!(target),
        )
    };
    let refused_refs = [
        with(base.clone(), "actor_principal_id", json!("wld_c")),
        with(base.clone(), "actor_principal_id", json!("svc_a")),
        with(base.clone(), "actor_principal_id", json!("hum_a")),
        with(base.clone(), "actor_principal_id", json!("wld_none")),
        delegation("svc_c"),
        delegation("svc_lone"),
        delegation("svc_none"),
        delegation("wld_a"),
        with(base.clone(), "allowed_binding_ids", json!(["bnd_b1"])),
        with(
            base.clone(),
            "allowed_binding_ids",
            json!(["bnd_a1", "bnd_c"]),
        ),
        with(base.clone(), "allowed_binding_ids", json!(["bnd_none"])),
        with(base.clone(), "resource_server_ids", json!(["rs_none"])),
        with(base.clone(), "resource_server_ids", json!(["rs_off"])),
        with(base.clone(), "resource_server_ids", json!(["rs_1", "rs_x"])),
    ];
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for body in &refused_refs {
            let answer = post(&router, KEY_TRUST, &a, body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
            // The acknowledgement comes first.
            let unacknowledged = without(body.clone(), "acknowledge_widening");
            let answer = post(&router, KEY_TRUST, &a, &unacknowledged).await;
            assert_error(
                &answer,
                StatusCode::UNPROCESSABLE_ENTITY,
                "widening_not_acknowledged",
            );
        }
        let empty = with(base.clone(), "allowed_binding_ids", json!([]));
        let answer = post(&router, KEY_TRUST, &a, &empty).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
        // The disabled tenant: its own `trust_admin`, its own references
        // or none at all.
        let b = json!({
            "name": "new", "actor_principal_id": "wld_bb", "target_service_id": null,
            "mode": "direct", "scopes": ["read"], "default_scopes": null,
            "resource_constraints": {}, "max_ttl": 60, "valid_until": null,
            "status": "disabled", "activation_state": "not_required",
            "allowed_binding_ids": ["bnd_bb"], "resource_server_ids": [],
            "acknowledge_widening": true,
        });
        for body in [
            b.clone(),
            with(b.clone(), "actor_principal_id", json!("wld_none")),
            with(b.clone(), "allowed_binding_ids", json!([])),
            with(b.clone(), "resource_server_ids", json!(["rs_1"])),
        ] {
            let answer = post(&router, KEY_B, &list_uri("ten_b"), &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        }
        let answer = post(
            &router,
            KEY_B,
            &list_uri("ten_b"),
            &without(b.clone(), "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        // A dormant create in the disabled tenant is refused for it too.
        let dormant = json!({
            "name": "d", "actor_principal_id": "wld_bb", "target_service_id": "svc_none",
            "mode": "impersonation", "scopes": ["read"], "default_scopes": null,
            "resource_constraints": {}, "max_ttl": 60, "valid_until": null,
            "status": "disabled", "activation_state": "requires_reapproval",
            "allowed_binding_ids": ["bnd_bb"], "resource_server_ids": [],
        });
        let answer = post(&router, KEY_B, &list_uri("ten_b"), &dormant).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        assert_eq!(snapshot(&pool).await, before);
    }
    // The policy row's revision is the only change.
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The checks the database applies to the caller's values are refused
/// before the gate, so the same with the gate on as off, before the
/// acknowledgement and the tenant's status, and never queued: on a create
/// (400 `invalid_request`: a bad name, a scope or default scope that is
/// not a `scope-token`, `max_ttl` outside 1 to 300, the activation state
/// another mode needs, an enabled impersonation grant, default scopes
/// empty or not among the scopes, a target for a `direct` grant or none
/// for a delegation, an ID over 255 bytes; more than 1,024 bindings or
/// audiences; 409 `conflict` for a binding or an audience named twice) and
/// on a widening update (the ones an update can fail). A value at the
/// bound, and a name with a space outside ASCII, are pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_bad_value_is_refused_before_the_gate() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let base = create_body("values");
    let long = "n".repeat(2049);
    let long_id = "x".repeat(256);
    let many: Vec<String> = (0..1025).map(|n| format!("bnd_{n}")).collect();
    let mut bad_creates: Vec<(Value, StatusCode, &str)> = Vec::new();
    for name in [
        "", "a b", "a\tb", "a\nb", "a\u{b}b", "a\u{1}b", "a\u{7f}", "a\u{85}b", "a\u{9f}", &long,
    ] {
        bad_creates.push((
            with(base.clone(), "name", json!(name)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ));
    }
    let invalid = (StatusCode::BAD_REQUEST, "invalid_request");
    for (member, value) in [
        ("scopes", json!(["read write"])),
        ("scopes", json!([""])),
        ("scopes", json!(["a\\b"])),
        ("scopes", json!(["a\"b"])),
        ("default_scopes", json!(["re\u{e9}d"])),
        ("default_scopes", json!([])),
        ("default_scopes", json!(["write"])),
        ("max_ttl", json!(0)),
        ("max_ttl", json!(301)),
        ("max_ttl", json!(-1)),
        ("activation_state", json!("requires_reapproval")),
        ("target_service_id", json!("svc_a")),
        ("actor_principal_id", json!(long_id)),
        ("allowed_binding_ids", json!([long_id])),
        ("resource_server_ids", json!([long_id])),
        ("allowed_binding_ids", json!(many)),
        ("resource_server_ids", json!(many)),
        ("resource_constraints", json!({"v": "1"})),
        ("resource_constraints", json!({"v": ["1"], "w": [1]})),
    ] {
        bad_creates.push((with(base.clone(), member, value), invalid.0, invalid.1));
    }
    let delegation = with(base.clone(), "mode", json!("delegation"));
    bad_creates.push((delegation.clone(), invalid.0, invalid.1));
    bad_creates.push((
        with(delegation, "target_service_id", json!(long_id)),
        invalid.0,
        invalid.1,
    ));
    let dormant = dormant_body("live");
    bad_creates.push((
        with(dormant.clone(), "status", json!("enabled")),
        invalid.0,
        invalid.1,
    ));
    bad_creates.push((
        with(dormant.clone(), "activation_state", json!("not_required")),
        invalid.0,
        invalid.1,
    ));
    for (member, twice) in [
        ("allowed_binding_ids", json!(["bnd_a1", "bnd_a2", "bnd_a1"])),
        ("resource_server_ids", json!(["rs_2", "rs_1", "rs_2"])),
    ] {
        bad_creates.push((
            with(base.clone(), member, twice),
            StatusCode::CONFLICT,
            "conflict",
        ));
    }
    let uri = item_uri("ten_a", "grt_a");
    let replace = replace_of(&grt_a(), 1);
    let mut bad_updates = Vec::new();
    for name in ["", "a b", "a\u{85}b", &long] {
        bad_updates.push(with(replace.clone(), "name", json!(name)));
    }
    for (member, value) in [
        ("scopes", json!(["read", "a b"])),
        ("default_scopes", json!([])),
        ("default_scopes", json!(["admin"])),
        ("max_ttl", json!(0)),
        ("max_ttl", json!(301)),
        ("activation_state", json!("requires_reapproval")),
        ("resource_constraints", json!({"v": 1})),
    ] {
        bad_updates.push(with(replace.clone(), member, value));
    }
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for (body, status, code) in &bad_creates {
            for acknowledged in [true, false] {
                let body = if acknowledged {
                    body.clone()
                } else {
                    without(body.clone(), "acknowledge_widening")
                };
                let answer = post(&router, KEY_TRUST, &a, &body).await;
                assert_error(&answer, *status, code);
                // In the disabled tenant too: before its status.
                let b = if body["actor_principal_id"] == "wld_a" {
                    with(body.clone(), "actor_principal_id", json!("wld_bb"))
                } else {
                    body.clone()
                };
                let answer = post(&router, KEY_B, &list_uri("ten_b"), &b).await;
                assert_error(&answer, *status, code);
            }
        }
        for body in &bad_updates {
            for body in [body.clone(), without(body.clone(), "acknowledge_widening")] {
                let answer = patch(&router, KEY_TRUST, &uri, &body).await;
                assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    // A referenced ID of 255 bytes that names nothing is 409, gate on or off.
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        let id = "x".repeat(255);
        for (member, value) in [
            ("actor_principal_id", json!(id)),
            ("allowed_binding_ids", json!([id])),
            ("resource_server_ids", json!([id])),
        ] {
            let answer = post(&router, KEY_TRUST, &a, &with(base.clone(), member, value)).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    for (member, value) in [
        ("name", json!("n".repeat(2048))),
        ("name", json!("a\u{a0}b")),
        ("max_ttl", json!(1)),
        ("max_ttl", json!(300)),
        ("scopes", json!(["!#[]^~"])),
        ("default_scopes", json!(["read"])),
    ] {
        let answer = post(
            &router,
            KEY_TRUST,
            &a,
            &with(base.clone(), member, value.clone()),
        )
        .await;
        assert_status(&answer, StatusCode::ACCEPTED);
        // The stored default scopes are `["read"]`: not among other scopes.
        let replace = with(replace.clone(), "default_scopes", Value::Null);
        let answer = patch(&router, KEY_TRUST, &uri, &with(replace, member, value)).await;
        assert_status(&answer, StatusCode::ACCEPTED);
    }
    db.drop([pool]).await;
}

/// The name check agrees with the database's, character by character over
/// U+0001 to U+00A0: an unacknowledged create is 400 exactly when
/// `[[:space:][:cntrl:]]` under `"C"` matches the character, and 422
/// otherwise. The name check precedes the acknowledgement, so the answer
/// is the service's check, never the insert's, and nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_name_check_agrees_with_the_database() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let mut refused_count = 0;
    for code in 1..=0xa0_u32 {
        let c = char::from_u32(code).unwrap();
        let name = format!("a{c}{code}");
        let refused: bool =
            sqlx::query_scalar("SELECT ($1::text COLLATE \"C\") ~ '[[:space:][:cntrl:]]'")
                .bind(&name)
                .fetch_one(&pool)
                .await
                .unwrap();
        let body = without(create_body(&name), "acknowledge_widening");
        let answer = post(&router, KEY_TRUST, &list_uri("ten_a"), &body).await;
        let expected = if refused {
            refused_count += 1;
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        assert_eq!(answer.status, expected, "U+{code:04X}");
    }
    // U+0001 to U+0020, U+007F to U+009F.
    assert_eq!(refused_count, 32 + 33);
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The update: a disable-only full replace (`"disabled"`, the other
/// members as stored) and the short disable apply at once without the
/// acknowledgement whatever the gate (200, `service_grant.disable`, or
/// `.update` when already disabled, outcome `success`); any other update,
/// an enable included, is widening: 422 without the acknowledgement, 200
/// applied with the toggle off (`service_grant.enable` when only the
/// status changes, else `.update`, outcome `success_widening`). A stale
/// revision is 409 `stale_revision`; a name the tenant's grants hold 409
/// `conflict`; an impersonation grant 409 `conflict` on every update, the
/// short disable included; the actor, the target, the mode and the lists
/// are not members (400). A grant stored with a constraint value no write
/// takes (seeded through the registry's writer) still takes the
/// disable-only full replace, its constraints compared as `jsonb`, and its
/// enable is 400.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_and_the_short_disable_writes_the_status_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let uri = item_uri("ten_a", "grt_a");

    // The gate on: the disable-only full replace, unacknowledged, with the
    // constraints and `valid_until` as stored. (The constraints as `1.0`
    // against a stored `1`, `jsonb` equality, are at the end: a number is
    // now on a grant stored before the constraint value check only.)
    let body = with(
        without(replace_of(&grt_a(), 1), "acknowledge_widening"),
        "status",
        json!("disabled"),
    );
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &body).await,
        StatusCode::OK,
    );
    let expected = with(
        with(grt_a(), "status", json!("disabled")),
        "revision",
        json!(2),
    );
    assert_eq!(object, expected);
    assert_eq!(read_one(&router, "grt_a").await, expected);
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.disable",
            "grt_a",
            "success",
            (Some(1), Some(2))
        )
    );
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &short_disable(2)).await,
        StatusCode::OK,
    );
    assert_eq!(object, with(expected.clone(), "revision", json!(3)));
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.disable",
            "grt_a",
            "success",
            (Some(2), Some(3))
        )
    );
    // A disable-only replace of a disabled grant changes nothing: `.update`.
    let echo = without(replace_of(&expected, 3), "acknowledge_widening");
    applied(
        &patch(&router, KEY_TRUST, &uri, &echo).await,
        StatusCode::OK,
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.update",
            "grt_a",
            "success",
            (Some(3), Some(4))
        )
    );
    // A `valid_until` a microsecond later is widening.
    let before = snapshot(&pool).await;
    for body in [
        with(replace_of(&expected, 4), "status", json!("enabled")),
        with(replace_of(&expected, 4), "valid_until", json!(T0 + 1)),
        with(replace_of(&expected, 4), "valid_until", Value::Null),
    ] {
        let answer = patch(
            &router,
            KEY_TRUST,
            &uri,
            &without(body, "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    set_policy(&pool, false, false).await;
    let enable = with(replace_of(&expected, 4), "status", json!("enabled"));
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &enable).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("enabled"), &json!(5))
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.enable",
            "grt_a",
            "success_widening",
            (Some(4), Some(5))
        )
    );
    let wider = with(
        with(
            replace_of(&object, 5),
            "scopes",
            json!(["read", "write", "admin"]),
        ),
        "name",
        json!("deploy-x"),
    );
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &wider).await,
        StatusCode::OK,
    );
    assert_eq!(object["scopes"], json!(["read", "write", "admin"]));
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.update",
            "grt_a",
            "success_widening",
            (Some(5), Some(6))
        )
    );
    let before = snapshot(&pool).await;
    for body in [
        replace_of(&object, 5),
        short_disable(5),
        with(replace_of(&object, 9), "status", json!("disabled")),
    ] {
        let answer = patch(&router, KEY_TRUST, &uri, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    let taken = with(replace_of(&object, 6), "name", json!("delegate"));
    let answer = patch(&router, KEY_TRUST, &uri, &taken).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    for (member, value) in [
        ("actor_principal_id", json!("wld_a")),
        ("target_service_id", Value::Null),
        ("mode", json!("direct")),
        ("allowed_binding_ids", json!(["bnd_a1"])),
        ("resource_server_ids", json!(["rs_1"])),
    ] {
        let body = with(replace_of(&object, 6), member, value);
        let answer = patch(&router, KEY_TRUST, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // An impersonation grant: every update 409, gate on or off.
    let imp = item_uri("ten_a", "grt_i");
    for gate in [false, true] {
        set_policy(&pool, gate, false).await;
        for body in [
            replace_of(&grt_i(), 1),
            without(replace_of(&grt_i(), 1), "acknowledge_widening"),
            with(replace_of(&grt_i(), 1), "name", json!("imp-2")),
            short_disable(1),
        ] {
            let answer = patch(&router, KEY_TRUST, &imp, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // A grant stored before the constraint value check, its `v` the number
    // `1` (the registry's writer does not check it): with the gate on, the
    // disable-only full replace, unacknowledged, with the constraints as
    // `1.0` (`jsonb` equality), applies, and the update writes the body's
    // members, so the grant now holds `1.0`; an enable of it is 400
    // `invalid_request`, writing nothing.
    let stored = registry::test_support::update_service_grant(
        &pool,
        "ten_a",
        "grt_a",
        6,
        &ServiceGrantChanges {
            name: "deploy-x".into(),
            scopes: strings(&["read", "write", "admin"]),
            default_scopes: Some(strings(&["read"])),
            resource_constraints: crate::object(json!({"v": 1})),
            max_ttl: 300,
            valid_until: Some(UNIX_EPOCH + Duration::from_micros(T0)),
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
        },
    )
    .await
    .unwrap();
    assert_eq!(stored.revision, 7);
    let legacy = read_one(&router, "grt_a").await;
    assert_eq!(legacy["resource_constraints"], json!({"v": 1}));
    let body = with(
        with(
            without(replace_of(&legacy, 7), "acknowledge_widening"),
            "status",
            json!("disabled"),
        ),
        "resource_constraints",
        json!({"v": 1.0}),
    );
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &body).await,
        StatusCode::OK,
    );
    let expected = with(
        with(
            with(legacy, "status", json!("disabled")),
            "resource_constraints",
            json!({"v": 1.0}),
        ),
        "revision",
        json!(8),
    );
    assert_eq!(object, expected);
    assert_eq!(read_one(&router, "grt_a").await, expected);
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.disable",
            "grt_a",
            "success",
            (Some(7), Some(8))
        )
    );
    let before = snapshot(&pool).await;
    let enable = with(replace_of(&expected, 8), "status", json!("enabled"));
    let answer = patch(&router, KEY_TRUST, &uri, &enable).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A disabled tenant refuses every grant write but the disables and the
/// removals: the short disable, a disable-only full replace and the two
/// removals apply (200), even with the gate on; a widening update, a
/// delete and the additions are 409 `tenant_disabled`, after the
/// acknowledgement (422) and a stale revision (409 `stale_revision`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_refuses_every_grant_write_but_the_narrowing_ones() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    sqlx::raw_sql(
        "INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) VALUES \
           ('bnd_bb2', 'ten_b', 'bb2', 'tsrc_bb', 'generic_production', '{\"sub\":\"bb2\"}', \
             'wld_bb', 'enabled'); \
         INSERT INTO audience_tenant_assignment (id, resource_server_id, tenant_id, \
           allowed_profiles, allowed_scopes, constraint_versions, status) VALUES \
           ('ata_b1', 'rs_1', 'ten_b', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'); \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
           VALUES ('grt_bb', 'bnd_bb2', 'ten_b', 'wld_bb'); \
         INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
           VALUES ('grt_bb', 'ten_b', 'rs_1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let uri = item_uri("ten_b", "grt_bb");
    let stored = read_as(&router, KEY_B, &uri).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        let widening = with(replace_of(&stored, 1), "max_ttl", json!(30));
        let answer = patch(&router, KEY_B, &uri, &widening).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        let answer = patch(
            &router,
            KEY_B,
            &uri,
            &with(widening.clone(), "expected_revision", json!(9)),
        )
        .await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let answer = patch(
            &router,
            KEY_B,
            &uri,
            &without(widening, "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        for (uri, body) in [
            (
                bindings_uri("ten_b", "grt_bb"),
                json!({"binding_id": "bnd_none", "expected_revision": 1, "acknowledge_widening": true}),
            ),
            (
                audiences_uri("ten_b", "grt_bb"),
                add_audience_body("rs_none", 1),
            ),
        ] {
            let answer = post(&router, KEY_B, &uri, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
            let answer = post(&router, KEY_B, &uri, &without(body, "acknowledge_widening")).await;
            assert_error(
                &answer,
                StatusCode::UNPROCESSABLE_ENTITY,
                "widening_not_acknowledged",
            );
        }
        let answer = patch(&router, KEY_B, &uri, &short_disable(9)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    let object = applied(
        &patch(&router, KEY_B, &uri, &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(2))
    );
    let echo = without(replace_of(&object, 2), "acknowledge_widening");
    let object = applied(&patch(&router, KEY_B, &uri, &echo).await, StatusCode::OK);
    assert_eq!(object["revision"], 3);
    let object = applied(
        &delete(
            &router,
            KEY_B,
            &binding_uri("ten_b", "grt_bb", "bnd_bb2"),
            &remove_body(3),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["allowed_binding_ids"], &object["revision"]),
        (&json!(["bnd_bb"]), &json!(4))
    );
    let object = applied(
        &delete(
            &router,
            KEY_B,
            &audience_uri("ten_b", "grt_bb", "rs_1"),
            &remove_body(4),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["resource_server_ids"], &object["revision"]),
        (&json!([]), &json!(5))
    );
    // The disabled grant's delete: the acknowledgement first, then the
    // tenant's status.
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let answer = delete(
            &router,
            KEY_B,
            &uri,
            &without(delete_body(5), "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        let answer = delete(&router, KEY_B, &uri, &delete_body(5)).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The list sets: an addition is widening (422 without the
/// acknowledgement, pending under the gate, 200 applied with the toggle
/// off at the grant's next revision, `service_grant.update`, outcome
/// `success_widening`); its refusals are the same with the gate on and off
/// (an ID over 255 bytes 400; listed already, a binding missing or of
/// another actor, an audience not assigned or whose assignment is disabled,
/// 409 `conflict`; a stale revision 409 `stale_revision`). A removal
/// applies at once whatever the gate (200, `service_grant.update`, outcome
/// `success`), takes no acknowledgement (400), and refuses a member not
/// listed (404) and the grant's last binding (409 `conflict` at the
/// commit); a grant may have no audience left. An impersonation grant's
/// sets never change (409 `conflict`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_sets_grow_gated_and_shrink_at_once() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let refused_adds = [
        (
            bindings_uri("ten_a", "grt_a"),
            add_binding_body(&"x".repeat(256), 1),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            audiences_uri("ten_a", "grt_a"),
            add_audience_body(&"x".repeat(256), 1),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            bindings_uri("ten_a", "grt_a"),
            add_binding_body("bnd_a1", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            bindings_uri("ten_a", "grt_a"),
            add_binding_body("bnd_b1", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            bindings_uri("ten_a", "grt_a"),
            add_binding_body("bnd_c", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            bindings_uri("ten_a", "grt_a"),
            add_binding_body("bnd_none", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            audiences_uri("ten_a", "grt_a"),
            add_audience_body("rs_1", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            audiences_uri("ten_a", "grt_a"),
            add_audience_body("rs_none", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            audiences_uri("ten_a", "grt_a"),
            add_audience_body("rs_off", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            audiences_uri("ten_a", "grt_a"),
            add_audience_body("rs_2", 2),
            StatusCode::CONFLICT,
            "stale_revision",
        ),
        (
            bindings_uri("ten_a", "grt_i"),
            add_binding_body("bnd_b1", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            audiences_uri("ten_a", "grt_i"),
            add_audience_body("rs_1", 1),
            StatusCode::CONFLICT,
            "conflict",
        ),
    ];
    let refused_removals = [
        (
            binding_uri("ten_a", "grt_a", "bnd_a1"),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            binding_uri("ten_a", "grt_a", "bnd_a2"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            audience_uri("ten_a", "grt_a", "rs_2"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            binding_uri("ten_a", "grt_i", "bnd_b1"),
            StatusCode::CONFLICT,
            "conflict",
        ),
    ];
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for (uri, body, status, code) in &refused_adds {
            let answer = post(&router, KEY_TRUST, uri, body).await;
            assert_error(&answer, *status, code);
        }
        for (uri, status, code) in &refused_removals {
            let answer = delete(&router, KEY_TRUST, uri, &remove_body(1)).await;
            assert_error(&answer, *status, code);
        }
        for uri in [
            binding_uri("ten_a", "grt_d", "bnd_a2"),
            audience_uri("ten_a", "grt_a", "rs_1"),
        ] {
            let body = with(remove_body(1), "acknowledge_widening", json!(true));
            let answer = delete(&router, KEY_TRUST, &uri, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
            let answer = delete(&router, KEY_TRUST, &uri, &remove_body(2)).await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
        let unacknowledged = json!({"binding_id": "bnd_a2", "expected_revision": 1});
        let answer = post(
            &router,
            KEY_TRUST,
            &bindings_uri("ten_a", "grt_a"),
            &unacknowledged,
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    let answer = post(
        &router,
        KEY_TRUST,
        &bindings_uri("ten_a", "grt_a"),
        &add_binding_body("bnd_a2", 1),
    )
    .await;
    pending_operation(&answer, ("service_grant_binding_add", "adm_trust", 1));
    // Removals apply at once under the gate.
    let object = applied(
        &delete(
            &router,
            KEY_TRUST,
            &binding_uri("ten_a", "grt_d", "bnd_a2"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        object,
        with(
            with(grt_d(), "allowed_binding_ids", json!(["bnd_a1"])),
            "revision",
            json!(2)
        )
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.update",
            "grt_d",
            "success",
            (Some(1), Some(2))
        )
    );
    let object = applied(
        &delete(
            &router,
            KEY_TRUST,
            &audience_uri("ten_a", "grt_a", "rs_1"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        object,
        with(
            with(grt_a(), "resource_server_ids", json!([])),
            "revision",
            json!(2)
        )
    );

    set_policy(&pool, false, false).await;
    let object = applied(
        &post(
            &router,
            KEY_TRUST,
            &bindings_uri("ten_a", "grt_a"),
            &add_binding_body("bnd_a2", 2),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["allowed_binding_ids"], &object["revision"]),
        (&json!(["bnd_a1", "bnd_a2"]), &json!(3))
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.update",
            "grt_a",
            "success_widening",
            (Some(2), Some(3))
        )
    );
    let object = applied(
        &post(
            &router,
            KEY_TRUST,
            &audiences_uri("ten_a", "grt_a"),
            &add_audience_body("rs_2", 3),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["resource_server_ids"], &object["revision"]),
        (&json!(["rs_2"]), &json!(4))
    );
    assert_eq!(read_one(&router, "grt_a").await, object);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The delete of a disabled grant applies with the toggle off: 200 with
/// the grant as it was at the expected revision, `service_grant.delete`
/// with no new revision, the grant and its list rows gone. An enabled grant
/// and an impersonation grant are 409 `conflict` before the
/// acknowledgement; a stale revision 409 `stale_revision`. Nothing is
/// written by a refusal.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_delete_removes_a_disabled_grant() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for id in ["grt_a", "grt_i"] {
            for body in [
                delete_body(1),
                without(delete_body(1), "acknowledge_widening"),
            ] {
                let answer = delete(&router, KEY_TRUST, &item_uri("ten_a", id), &body).await;
                assert_error(&answer, StatusCode::CONFLICT, "conflict");
            }
        }
        let uri = item_uri("ten_a", "grt_d");
        let answer = delete(&router, KEY_TRUST, &uri, &delete_body(2)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let answer = delete(
            &router,
            KEY_TRUST,
            &uri,
            &without(delete_body(1), "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    let object = applied(
        &delete(
            &router,
            KEY_TRUST,
            &item_uri("ten_a", "grt_d"),
            &delete_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(object, grt_d());
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.delete",
            "grt_d",
            "success_widening",
            (Some(1), None)
        )
    );
    let answer = get(&router, KEY_TRUST, &item_uri("ten_a", "grt_d")).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let answer = delete(
        &router,
        KEY_TRUST,
        &item_uri("ten_a", "grt_d"),
        &delete_body(1),
    )
    .await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM service_grant_binding WHERE grant_id = 'grt_d'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rows, 0);
    let (listed, _, _) = page(&router, "").await;
    assert_eq!(listed, ids(&["grt_a", "grt_i"]));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every request refusal (400), credential refusal (401) and role refusal
/// (403) writes nothing, whatever the body; a grant of another tenant or a
/// missing one under `ten_a`'s path is 403 to every caller but `ten_a`'s
/// `trust_admin` (the role first). No other method is a route.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = item_uri("ten_a", "grt_a");
    let collection = list_uri("ten_a");
    let update = replace_of(&grt_a(), 1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("id", json!("grt_a")),
        changed("tenant_id", json!("ten_a")),
        changed("revision", json!(1)),
        changed("acknowledge_widening", json!("true")),
        changed("expected_revision", json!("1")),
        changed("expected_revision", json!(null)),
        changed("name", json!(null)),
        changed("name", json!("a\u{0}b")),
        changed("scopes", json!(["a\u{0}"])),
        changed("resource_constraints", json!({"k": ["\u{0}"]})),
        changed("max_ttl", json!(1.5)),
        changed("valid_until", json!(i64::MAX)),
        changed("status", json!("paused")),
        changed("activation_state", json!("required")),
        with(short_disable(1), "status", json!("enabled")),
        with(short_disable(1), "acknowledge_widening", json!(false)),
        json!({"status": "disabled"}),
        json!({"expected_revision": 1}),
        json!({}),
        json!([short_disable(1)]),
        json!("x"),
    ];
    for name in [
        "name",
        "scopes",
        "default_scopes",
        "resource_constraints",
        "max_ttl",
        "valid_until",
        "status",
        "activation_state",
        "expected_revision",
    ] {
        bad_patches.push(without(update.clone(), name));
    }
    let before = snapshot(&pool).await;
    for body in &bad_patches {
        let answer = patch(&router, KEY_TRUST, &a, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let repeated = r#"{"status":"disabled","status":"disabled","expected_revision":1}"#;
    let oversized = changed("name", json!("n".repeat(64 * 1024))).to_string();
    for body in [repeated.to_owned(), oversized] {
        let answer = send(&router, Some(KEY_TRUST), Method::PATCH, &a, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (uri, body) in [
        (a.clone(), json!({})),
        (
            a.clone(),
            json!({"expected_revision": 1, "status": "disabled"}),
        ),
        (
            a.clone(),
            json!({"expected_revision": 1, "acknowledge_widening": 1}),
        ),
        (
            bindings_uri("ten_a", "grt_a"),
            json!({"binding_id": "bnd_a2", "expected_revision": 1, "x": 1}),
        ),
        (
            bindings_uri("ten_a", "grt_a"),
            json!({"expected_revision": 1}),
        ),
        (
            audiences_uri("ten_a", "grt_a"),
            json!({"resource_server_id": 1, "expected_revision": 1}),
        ),
        (
            binding_uri("ten_a", "grt_d", "bnd_a2"),
            json!({"expected_revision": 1, "acknowledge_widening": true}),
        ),
        (audience_uri("ten_a", "grt_a", "rs_1"), json!({})),
    ] {
        let method = if uri.ends_with("/bindings") || uri.ends_with("/audiences") {
            Method::POST
        } else {
            Method::DELETE
        };
        let answer = send(&router, Some(KEY_TRUST), method, &uri, &body.to_string()).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let body = short_disable(1).to_string();
    for content_type in ["text/plain", "application/merge-patch+json"] {
        let request = (Method::PATCH, a.as_str());
        let answer = send_typed(&router, Some(KEY_TRUST), request, content_type, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for uri in [
        format!("{a}?x=1"),
        format!("{a}?"),
        item_uri("ten_a", "grt%00a"),
        item_uri("ten%00a", "grt_a"),
    ] {
        let answer = send(&router, Some(KEY_TRUST), Method::PATCH, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for uri in [
        binding_uri("ten_a", "grt_d", "bnd%00a2"),
        audience_uri("ten_a", "grt_a", "rs%001"),
        format!("{}?x=1", binding_uri("ten_a", "grt_d", "bnd_a2")),
    ] {
        let body = remove_body(1).to_string();
        let answer = send(&router, Some(KEY_TRUST), Method::DELETE, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let create = create_body("runner");
    let changed = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        changed("id", json!("grnt_x")),
        changed("tenant_id", json!("ten_a")),
        changed("revision", json!(1)),
        changed("expected_revision", json!(1)),
        changed("name", json!(null)),
        changed("mode", json!("Direct")),
        changed("valid_until", json!(i64::MIN)),
        changed("allowed_binding_ids", json!("bnd_a1")),
        json!({}),
        json!([create.clone()]),
        json!("x"),
    ];
    for name in [
        "name",
        "actor_principal_id",
        "target_service_id",
        "mode",
        "scopes",
        "default_scopes",
        "resource_constraints",
        "max_ttl",
        "valid_until",
        "status",
        "activation_state",
        "allowed_binding_ids",
        "resource_server_ids",
    ] {
        bad_creates.push(without(create.clone(), name));
    }
    for body in &bad_creates {
        let answer = post(&router, KEY_TRUST, &collection, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // The credential and the role, on every write.
    let writes = [
        (Method::PATCH, a.clone(), update.clone()),
        (Method::PATCH, a.clone(), short_disable(1)),
        (Method::PATCH, a.clone(), short_disable(9)),
        (Method::DELETE, item_uri("ten_a", "grt_d"), delete_body(1)),
        (Method::PATCH, item_uri("ten_a", "grt_c"), short_disable(1)),
        (
            Method::DELETE,
            item_uri("ten_a", "grt_none"),
            delete_body(1),
        ),
        (
            Method::PATCH,
            item_uri("ten_none", "grt_a"),
            short_disable(1),
        ),
        (Method::POST, collection.clone(), create.clone()),
        (Method::POST, list_uri("ten_none"), create.clone()),
        (
            Method::POST,
            bindings_uri("ten_a", "grt_a"),
            add_binding_body("bnd_a2", 1),
        ),
        (
            Method::DELETE,
            binding_uri("ten_a", "grt_d", "bnd_a2"),
            remove_body(1),
        ),
        (
            Method::POST,
            audiences_uri("ten_a", "grt_a"),
            add_audience_body("rs_2", 1),
        ),
        (
            Method::DELETE,
            audience_uri("ten_a", "grt_a", "rs_1"),
            remove_body(1),
        ),
    ];
    for (method, uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in NOT_TRUST_A {
            let answer = send(&router, Some(key), method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // No other method is a route: 404 with a peer.
    for (method, uri) in [
        (Method::PUT, collection.clone()),
        (Method::DELETE, collection.clone()),
        (Method::PATCH, collection.clone()),
        (Method::PUT, a.clone()),
        (Method::POST, a.clone()),
        (Method::GET, bindings_uri("ten_a", "grt_a")),
        (Method::PATCH, bindings_uri("ten_a", "grt_a")),
        (Method::GET, binding_uri("ten_a", "grt_a", "bnd_a1")),
        (Method::POST, binding_uri("ten_a", "grt_a", "bnd_a1")),
        (Method::GET, audiences_uri("ten_a", "grt_a")),
        (Method::PUT, audience_uri("ten_a", "grt_a", "rs_1")),
    ] {
        let answer = send(&router, Some(KEY_TRUST), method, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A grant whose tenant is not there, written past the foreign keys with
/// a `trust_admin` binding on that tenant, is 404 on the list, the single
/// read and every write, whatever its revision and whatever the body the
/// library would refuse; the create under that tenant's path is 404 too;
/// nothing is written: the checks join the tenant.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_of_a_missing_tenant_is_404() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE principal DROP CONSTRAINT principal_tenant_id_fkey; \
         ALTER TABLE trust_keyset DROP CONSTRAINT trust_keyset_tenant_id_fkey; \
         ALTER TABLE trust_source DROP CONSTRAINT trust_source_tenant_id_fkey; \
         ALTER TABLE principal_binding DROP CONSTRAINT principal_binding_tenant_id_fkey; \
         ALTER TABLE service_grant DROP CONSTRAINT service_grant_tenant_id_fkey; \
         ALTER TABLE admin_role_binding DROP CONSTRAINT admin_role_binding_tenant_id_fkey; \
         INSERT INTO principal (id, tenant_id, kind, name, status) \
           VALUES ('wld_gone', 'ten_gone', 'workload', 'orphan', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) \
           VALUES ('ks_gone', 'ten_gone', 'orphan', 'enabled'); \
         INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
           audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) \
           VALUES ('tsrc_gone', 'ten_gone', 'orphan', 'uploaded_jwks', 'https://i.example', \
           'ks_gone', '[\"a\"]', '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled'); \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) \
           VALUES ('bnd_gone', 'ten_gone', 'orphan', 'tsrc_gone', 'generic_production', \
           '{\"sub\":\"o\"}', 'wld_gone', 'enabled'); \
         INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, \
           target_service_id, mode, scopes, resource_constraints, max_ttl, status, \
           activation_state) VALUES ('grt_orphan', 'ten_gone', 'orphan', 'wld_gone', NULL, \
           'direct', '[\"read\"]', '{}', 60, 'disabled', 'not_required'); \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
           VALUES ('grt_orphan', 'bnd_gone', 'ten_gone', 'wld_gone'); \
         INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
           VALUES ('rb_gone', 'adm_trust', 'trust_admin', 'ten_gone', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let uri = item_uri("ten_gone", "grt_orphan");
    for uri in [uri.clone(), list_uri("ten_gone")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let stored = with(
        with(
            with(grt_d(), "id", json!("grt_orphan")),
            "name",
            json!("orphan"),
        ),
        "tenant_id",
        json!("ten_gone"),
    );
    for revision in [1, 9] {
        let update = with(replace_of(&stored, revision), "max_ttl", json!(0));
        for body in [
            update.clone(),
            without(update, "acknowledge_widening"),
            short_disable(revision),
        ] {
            let answer = patch(&router, KEY_TRUST, &uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
        for (method, uri, body) in [
            (Method::DELETE, uri.clone(), delete_body(revision)),
            (
                Method::DELETE,
                uri.clone(),
                without(delete_body(revision), "acknowledge_widening"),
            ),
            (
                Method::POST,
                bindings_uri("ten_gone", "grt_orphan"),
                add_binding_body(&"x".repeat(256), revision),
            ),
            (
                Method::DELETE,
                binding_uri("ten_gone", "grt_orphan", "bnd_gone"),
                remove_body(revision),
            ),
            (
                Method::POST,
                audiences_uri("ten_gone", "grt_orphan"),
                add_audience_body("rs_1", revision),
            ),
            (
                Method::DELETE,
                audience_uri("ten_gone", "grt_orphan", "rs_1"),
                remove_body(revision),
            ),
        ] {
            let answer = send(&router, Some(KEY_TRUST), method, &uri, &body.to_string()).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    let create = with(
        with(
            create_body("fresh"),
            "actor_principal_id",
            json!("wld_gone"),
        ),
        "allowed_binding_ids",
        json!(["bnd_gone"]),
    );
    for body in [
        create.clone(),
        with(create.clone(), "max_ttl", json!(0)),
        without(create, "acknowledge_widening"),
    ] {
        let answer = post(&router, KEY_TRUST, &list_uri("ten_gone"), &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A grant of `ten_a` whose actor is not there, is of another tenant or of
/// another kind, or whose target is not there, is a service identity
/// without its service principal, or of another tenant (each written past
/// its foreign key) is 404 on the single read and every write, whatever its
/// revision, and the list leaves it out by the same condition, a page of
/// one included (`grt_0` sorts before every listed grant); nothing is
/// written: the checks join the parents.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_without_its_actor_or_target_is_404() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE service_grant \
           DROP CONSTRAINT service_grant_actor_principal_id_fkey, \
           DROP CONSTRAINT service_grant_target_service_id_fkey; \
         ALTER TABLE service_grant_binding \
           DROP CONSTRAINT service_grant_binding_binding_id_fkey; \
         ALTER TABLE service_identity DROP CONSTRAINT service_identity_id_fkey; \
         INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) \
           VALUES ('svc_ghost', 'ten_a', 'svc_ghost', '[]', '{}', 'enabled'); \
         INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, \
           target_service_id, mode, scopes, resource_constraints, max_ttl, status, \
           activation_state) VALUES \
           ('grt_0', 'ten_a', 'first', 'wld_none', NULL, 'direct', '[\"read\"]', '{}', 60, \
             'disabled', 'not_required'), \
           ('grt_noact', 'ten_a', 'noact', 'wld_none', NULL, 'direct', '[\"read\"]', '{}', 60, \
             'disabled', 'not_required'), \
           ('grt_otheract', 'ten_a', 'otheract', 'wld_c', NULL, 'direct', '[\"read\"]', '{}', \
             60, 'disabled', 'not_required'), \
           ('grt_svcact', 'ten_a', 'svcact', 'svc_a', NULL, 'direct', '[\"read\"]', '{}', 60, \
             'disabled', 'not_required'), \
           ('grt_notgt', 'ten_a', 'notgt', 'wld_a', 'svc_none', 'delegation', '[\"read\"]', \
             '{}', 60, 'disabled', 'not_required'), \
           ('grt_ghost', 'ten_a', 'ghost', 'wld_a', 'svc_ghost', 'delegation', '[\"read\"]', \
             '{}', 60, 'disabled', 'not_required'), \
           ('grt_othertgt', 'ten_a', 'othertgt', 'wld_a', 'svc_c', 'delegation', \
             '[\"read\"]', '{}', 60, 'disabled', 'not_required'); \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
           VALUES ('grt_0', 'bnd_a1', 'ten_a', 'wld_none'), \
           ('grt_noact', 'bnd_a1', 'ten_a', 'wld_none'), \
           ('grt_otheract', 'bnd_a1', 'ten_a', 'wld_c'), \
           ('grt_svcact', 'bnd_a1', 'ten_a', 'svc_a'), \
           ('grt_notgt', 'bnd_a1', 'ten_a', 'wld_a'), \
           ('grt_ghost', 'bnd_a1', 'ten_a', 'wld_a'), \
           ('grt_othertgt', 'bnd_a1', 'ten_a', 'wld_a')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let (listed, next, _) = page(&router, "").await;
    assert_eq!(
        (listed, next),
        (ids(&["grt_a", "grt_d", "grt_i"]), Value::Null)
    );
    // `grt_0` sorts before every listed one: the probe leaves it out too,
    // or a page of one would hold nothing.
    let (listed, next, _) = page(&router, "limit=1").await;
    assert_eq!((listed, next), (ids(&["grt_a"]), json!("grt_a")));
    let (listed, next, _) = page(&router, "limit=1&after=grt_i").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    for id in [
        "grt_0",
        "grt_noact",
        "grt_otheract",
        "grt_svcact",
        "grt_notgt",
        "grt_ghost",
        "grt_othertgt",
    ] {
        let uri = item_uri("ten_a", id);
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        for revision in [1, 9] {
            for body in [
                with(replace_of(&grt_d(), revision), "name", json!("x")),
                short_disable(revision),
            ] {
                let answer = patch(&router, KEY_TRUST, &uri, &body).await;
                assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
            }
            for (method, uri, body) in [
                (Method::DELETE, uri.clone(), delete_body(revision)),
                (
                    Method::POST,
                    bindings_uri("ten_a", id),
                    add_binding_body("bnd_a2", revision),
                ),
                (
                    Method::DELETE,
                    binding_uri("ten_a", id, "bnd_a1"),
                    remove_body(revision),
                ),
                (
                    Method::POST,
                    audiences_uri("ten_a", id),
                    add_audience_body("rs_1", revision),
                ),
                (
                    Method::DELETE,
                    audience_uri("ten_a", id, "rs_1"),
                    remove_body(revision),
                ),
            ] {
                let answer = send(&router, Some(KEY_TRUST), method, &uri, &body.to_string()).await;
                assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
            }
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A stored `resource_constraints` no read can render (nested past
/// `serde_json`'s recursion limit, which no write of the service stores)
/// is answered `null` by the single read, the list, the short disable and
/// the two removals, which apply; a full replace, an addition and a delete
/// read the grant strictly: 500 `server_error`, nothing written. A stored
/// `valid_until` no read can decode (`infinity`, written past the range
/// check) is 500 on the single read and every write, and fails the list
/// page whose fetch selects it; a page that ends before it is answered,
/// though its probe reads one more.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_stored_member_is_null_or_500() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, \
           target_service_id, mode, scopes, resource_constraints, max_ttl, status, \
           activation_state) VALUES ('grt_deep', 'ten_a', 'deep', 'wld_a', NULL, 'direct', \
           '[\"read\"]', (repeat('{\"a\":', 200) || '1' || repeat('}', 200))::jsonb, 60, \
           'disabled', 'not_required'); \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
           VALUES ('grt_deep', 'bnd_a1', 'ten_a', 'wld_a'), \
           ('grt_deep', 'bnd_a2', 'ten_a', 'wld_a'); \
         INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
           VALUES ('grt_deep', 'ten_a', 'rs_1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let router = router(&pool);
    let uri = item_uri("ten_a", "grt_deep");
    let read = read_one(&router, "grt_deep").await;
    assert_eq!(read["resource_constraints"], Value::Null);
    let (listed, _, _) = page(&router, "").await;
    assert!(listed.contains(&"grt_deep".to_owned()));
    let all = get(&router, KEY_TRUST, &list_uri("ten_a")).await;
    let deep = (all.body["grants"].as_array().unwrap().iter())
        .find(|grant| grant["id"] == "grt_deep")
        .unwrap()
        .clone();
    assert_eq!(deep, read);
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for revision in [1, 9] {
            let replace = with(
                with(
                    with(
                        replace_of(&read, revision),
                        "resource_constraints",
                        json!({}),
                    ),
                    "status",
                    json!("disabled"),
                ),
                "name",
                json!("deep"),
            );
            let answer = patch(&router, KEY_TRUST, &uri, &replace).await;
            assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
            for (method, uri, body) in [
                (Method::DELETE, uri.clone(), delete_body(revision)),
                (
                    Method::POST,
                    audiences_uri("ten_a", "grt_deep"),
                    add_audience_body("rs_2", revision),
                ),
            ] {
                let answer = send(&router, Some(KEY_TRUST), method, &uri, &body.to_string()).await;
                assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["resource_constraints"], &object["revision"]),
        (&Value::Null, &json!(2))
    );
    let object = applied(
        &delete(
            &router,
            KEY_TRUST,
            &binding_uri("ten_a", "grt_deep", "bnd_a2"),
            &remove_body(2),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["resource_constraints"], &object["revision"]),
        (&Value::Null, &json!(3))
    );
    let object = applied(
        &delete(
            &router,
            KEY_TRUST,
            &audience_uri("ten_a", "grt_deep", "rs_1"),
            &remove_body(3),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["resource_server_ids"], &object["revision"]),
        (&json!([]), &json!(4))
    );

    // A `valid_until` no read decodes.
    sqlx::raw_sql(
        "ALTER TABLE service_grant DROP CONSTRAINT service_grant_valid_until_range_check; \
         INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, \
           target_service_id, mode, scopes, resource_constraints, max_ttl, valid_until, \
           status, activation_state) VALUES ('grt_e', 'ten_a', 'forever', 'wld_a', NULL, \
           'direct', '[\"read\"]', '{}', 60, 'infinity', 'disabled', 'not_required'); \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
           VALUES ('grt_e', 'bnd_a1', 'ten_a', 'wld_a'), ('grt_e', 'bnd_a2', 'ten_a', 'wld_a'); \
         INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
           VALUES ('grt_e', 'ten_a', 'rs_1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let uri = item_uri("ten_a", "grt_e");
    let answer = get(&router, KEY_TRUST, &uri).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    let answer = get(&router, KEY_TRUST, &list_uri("ten_a")).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    // The page reads the rows its fetch selects, not the one its probe
    // finds after them: a page that ends just before `grt_e` is answered,
    // one that holds it fails.
    let (listed, next, _) = page(&router, "limit=1&after=grt_d").await;
    assert_eq!((listed, next), (ids(&["grt_deep"]), json!("grt_deep")));
    let (listed, next, _) = page(&router, "limit=3").await;
    assert_eq!(
        (listed, next),
        (ids(&["grt_a", "grt_d", "grt_deep"]), json!("grt_deep"))
    );
    for query in ["limit=1&after=grt_deep", "limit=4", "after=grt_d"] {
        let uri = format!("{}?{query}", list_uri("ten_a"));
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for (method, uri, body) in [
            (Method::PATCH, uri.clone(), short_disable(1)),
            (
                Method::PATCH,
                uri.clone(),
                with(replace_of(&grt_d(), 1), "name", json!("forever")),
            ),
            (Method::DELETE, uri.clone(), delete_body(1)),
            (
                Method::DELETE,
                binding_uri("ten_a", "grt_e", "bnd_a2"),
                remove_body(1),
            ),
            (
                Method::DELETE,
                audience_uri("ten_a", "grt_e", "rs_1"),
                remove_body(1),
            ),
            (
                Method::POST,
                audiences_uri("ten_a", "grt_e"),
                add_audience_body("rs_2", 1),
            ),
        ] {
            let answer = send(&router, Some(KEY_TRUST), method, &uri, &body.to_string()).await;
            assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    db.drop([pool]).await;
}

/// `count` bindings of `wld_a` in `ten_a`, `bnd_` and 251 digits (255
/// bytes, the column's bound), and `count` resource servers, `rs_` and 252
/// digits, each assigned to `ten_a`: the IDs of each, in order.
async fn long_members(pool: &PgPool, count: i32) -> (Vec<String>, Vec<String>) {
    sqlx::query(
        "INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) \
         SELECT 'bnd_' || lpad(i::text, 251, '0'), 'ten_a', 'long-' || i, 'tsrc_a', \
           'generic_production', jsonb_build_object('sub', 'l' || i), 'wld_a', 'enabled' \
         FROM generate_series(1, $1) AS i",
    )
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
         SELECT 'rs_' || lpad(i::text, 252, '0'), 'https://long-' || i || '.example', \
           'long-' || i, '[\"wif\"]', '[\"read\"]', '[]', 'enabled' \
         FROM generate_series(1, $1) AS i",
    )
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audience_tenant_assignment (id, resource_server_id, tenant_id, \
           allowed_profiles, allowed_scopes, constraint_versions, status) \
         SELECT 'ata_long_' || i, 'rs_' || lpad(i::text, 252, '0'), 'ten_a', '[\"wif\"]', \
           '[\"read\"]', '[]', 'enabled' \
         FROM generate_series(1, $1) AS i",
    )
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
    let count = usize::try_from(count).unwrap();
    (
        (1..=count).map(|i| format!("bnd_{i:0>251}")).collect(),
        (1..=count).map(|i| format!("rs_{i:0>252}")).collect(),
    )
}

/// The grant `id` of `wld_a` in `ten_a`, created through the registry's
/// test support (unbounded): direct, enabled, named `name`, with these
/// lists and `resource_constraints` `{"pad": [""]}`.
async fn library_grant(
    pool: &PgPool,
    (id, name): (&str, &str),
    bindings: Vec<String>,
    servers: Vec<String>,
) {
    registry::test_support::create_service_grant(
        pool,
        &NewServiceGrant {
            id: id.into(),
            tenant_id: "ten_a".into(),
            name: name.into(),
            actor_principal_id: "wld_a".into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["read"]),
            default_scopes: None,
            resource_constraints: object(json!({"pad": [""]})),
            max_ttl: 60,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: bindings,
            resource_server_ids: servers,
        },
    )
    .await
    .unwrap();
}

/// Pads the grant `id` (`resource_constraints` `{"pad": [...]}`), through the
/// registry's test support at its revision 1, so that its single read is
/// `length` bytes at revision 2.
async fn pad_to(pool: &PgPool, router: &Router, (id, name): (&str, &str), length: usize) {
    let answer = get(router, KEY_TRUST, &item_uri("ten_a", id)).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(answer.body["revision"], 1);
    let pad = "x".repeat(length - answer.length);
    registry::test_support::update_service_grant(
        pool,
        "ten_a",
        id,
        1,
        &ServiceGrantChanges {
            name: name.into(),
            scopes: strings(&["read"]),
            default_scopes: None,
            resource_constraints: object(json!({ "pad": [pad] })),
            max_ttl: 60,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
        },
    )
    .await
    .unwrap();
    let answer = get(router, KEY_TRUST, &item_uri("ten_a", id)).await;
    assert_eq!(
        (answer.length, &answer.body["revision"]),
        (length, &json!(2))
    );
}

/// The bound on the grant a write answers (tasks, item 14): a list
/// addition or a widening update that would answer a grant over it is 400
/// `invalid_request`, nothing written, with the gate on (the approve's
/// answer, measured before queuing) and off (the write's own answer,
/// measured after it and taken back) alike; at the bound it applies. A
/// create cannot reach the bound over HTTP (its body is at most 64 KiB, its
/// lists included); the library's tests cover it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_write_whose_answer_passes_the_bound_is_refused() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let (long_bindings, long_servers) = long_members(&pool, 2000).await;

    // The additions: `grt_h` ten bytes under the bound.
    library_grant(&pool, ("grt_h", "h"), ids(&["bnd_a1"]), ids(&["rs_1"])).await;
    pad_to(&pool, &router, ("grt_h", "h"), LIMIT - 10).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for (uri, body) in [
            (
                bindings_uri("ten_a", "grt_h"),
                add_binding_body(&long_bindings[0], 2),
            ),
            (
                audiences_uri("ten_a", "grt_h"),
                add_audience_body(&long_servers[0], 2),
            ),
        ] {
            let answer = post(&router, KEY_TRUST, &uri, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, false, false).await;
    // `,"rs_2"`: seven bytes more, three under the bound.
    let object = applied(
        &post(
            &router,
            KEY_TRUST,
            &audiences_uri("ten_a", "grt_h"),
            &add_audience_body("rs_2", 2),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 3);
    assert_eq!(
        read_as(&router, KEY_TRUST, &item_uri("ten_a", "grt_h")).await,
        object
    );
    // `,"bnd_a2"`: nine bytes more, six over.
    let before = snapshot(&pool).await;
    for (widening, single_actor, key) in [
        (false, false, KEY_TRUST),
        (true, true, KEY_BOTH),
        (true, false, KEY_TRUST),
    ] {
        set_policy(&pool, widening, single_actor).await;
        let answer = post(
            &router,
            key,
            &bindings_uri("ten_a", "grt_h"),
            &add_binding_body("bnd_a2", 3),
        )
        .await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // The update: `grt_g`, its lists 2,000 long members each, one byte
    // under the bound.
    library_grant(&pool, ("grt_g", "g"), long_bindings, long_servers).await;
    pad_to(&pool, &router, ("grt_g", "g"), LIMIT - 1).await;
    let uri = item_uri("ten_a", "grt_g");
    let stored = read_as(&router, KEY_TRUST, &uri).await;
    set_policy(&pool, false, false).await;
    // One byte more: at the bound, applied.
    let object = applied(
        &patch(
            &router,
            KEY_TRUST,
            &uri,
            &with(replace_of(&stored, 2), "name", json!("gg")),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 3);
    let answer = get(&router, KEY_TRUST, &uri).await;
    assert_eq!(answer.length, LIMIT);
    // One more: over it, refused, queued or applied alike.
    let before = snapshot(&pool).await;
    for (widening, single_actor, key) in [
        (false, false, KEY_TRUST),
        (true, true, KEY_BOTH),
        (true, false, KEY_TRUST),
    ] {
        set_policy(&pool, widening, single_actor).await;
        let body = with(replace_of(&object, 3), "name", json!("ggg"));
        let answer = patch(&router, key, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    // The disable-only replace is the fail-safe write: one byte longer
    // (`"disabled"`), over the bound, applied all the same.
    set_policy(&pool, true, false).await;
    let disable = with(
        without(replace_of(&object, 3), "acknowledge_widening"),
        "status",
        json!("disabled"),
    );
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    let object = applied(&answer, StatusCode::OK);
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(4))
    );
    let answer = get(&router, KEY_TRUST, &uri).await;
    assert_eq!(answer.length, LIMIT + 1);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A stored grant over the bound (written through the registry's test
/// support, past the service's list bound) is answered as stored by the
/// single read and the list, and its fail-safe writes are never refused
/// for its size, with the gate on: the disable-only replace, the short
/// disable, the two removals; its delete applies with the toggle off and
/// answers the grant as it was. A widening update is refused (400) and an
/// addition is refused for the full set (409 `conflict`) first. A delete
/// queued under the gate would carry the whole grant in its operation,
/// whose own bound refuses it (400): the short disable is the incident
/// path.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_fail_safe_writes_of_an_oversized_grant_apply() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let (long_bindings, long_servers) = long_members(&pool, 2100).await;
    library_grant(
        &pool,
        ("grt_o", "o"),
        long_bindings.clone(),
        long_servers.clone(),
    )
    .await;
    let uri = item_uri("ten_a", "grt_o");
    let read = get(&router, KEY_TRUST, &uri).await;
    assert_status(&read, StatusCode::OK);
    assert!(read.length > LIMIT, "{}", read.length);
    let stored = read.body;
    let all = get(
        &router,
        KEY_TRUST,
        &format!("{}?after=grt_i", list_uri("ten_a")),
    )
    .await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(all.body, json!({"grants": [stored.clone()], "next": null}));

    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        let answer = patch(
            &router,
            KEY_TRUST,
            &uri,
            &with(replace_of(&stored, 1), "max_ttl", json!(30)),
        )
        .await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        for (uri, body) in [
            (
                bindings_uri("ten_a", "grt_o"),
                add_binding_body("bnd_a2", 1),
            ),
            (
                audiences_uri("ten_a", "grt_o"),
                add_audience_body("rs_2", 1),
            ),
        ] {
            let answer = post(&router, KEY_TRUST, &uri, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    let disable = with(
        without(replace_of(&stored, 1), "acknowledge_widening"),
        "status",
        json!("disabled"),
    );
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    assert!(answer.length > LIMIT, "{}", answer.length);
    let object = applied(&answer, StatusCode::OK);
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(2))
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.disable",
            "grt_o",
            "success",
            (Some(2 - 1), Some(2))
        )
    );
    let answer = patch(&router, KEY_TRUST, &uri, &short_disable(2)).await;
    assert!(answer.length > LIMIT, "{}", answer.length);
    assert_eq!(applied(&answer, StatusCode::OK)["revision"], 3);
    let answer = delete(
        &router,
        KEY_TRUST,
        &binding_uri("ten_a", "grt_o", &long_bindings[0]),
        &remove_body(3),
    )
    .await;
    assert!(answer.length > LIMIT, "{}", answer.length);
    assert_eq!(applied(&answer, StatusCode::OK)["revision"], 4);
    let answer = delete(
        &router,
        KEY_TRUST,
        &audience_uri("ten_a", "grt_o", &long_servers[0]),
        &remove_body(4),
    )
    .await;
    assert!(answer.length > LIMIT, "{}", answer.length);
    let object = applied(&answer, StatusCode::OK);
    assert_eq!(object["revision"], 5);
    // Queued, the delete's operation would carry the whole grant.
    let before = snapshot(&pool).await;
    let answer = delete(&router, KEY_TRUST, &uri, &delete_body(5)).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    set_policy(&pool, false, false).await;
    let answer = delete(&router, KEY_TRUST, &uri, &delete_body(5)).await;
    assert!(answer.length > LIMIT, "{}", answer.length);
    assert_eq!(applied(&answer, StatusCode::OK), object);
    assert_eq!(
        last_event(&pool).await,
        event(
            "service_grant.delete",
            "grt_o",
            "success_widening",
            (Some(5), None)
        )
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Inserts `count` grants `grt_p<six digits>` of `wld_a` in `ten_a`, each
/// with `bnd_a1` and a constraint of `length` bytes, all `"` (two bytes
/// each as written).
async fn bulk_grants(pool: &PgPool, count: i64, length: i32) {
    sqlx::query(
        "WITH g AS (INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, \
           target_service_id, mode, scopes, resource_constraints, max_ttl, status, \
           activation_state) \
         SELECT 'grt_p' || lpad(i::text, 6, '0'), 'ten_a', 'bulk-' || i, 'wld_a', NULL, \
           'direct', '[\"read\"]', jsonb_build_object('pad', repeat('\"', $2)), 60, \
           'enabled', 'not_required' \
         FROM generate_series(1, $1) AS i RETURNING id) \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, \
           actor_principal_id) SELECT id, 'bnd_a1', 'ten_a', 'wld_a' FROM g",
    )
    .bind(count)
    .bind(length)
    .execute(pool)
    .await
    .unwrap();
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with 400
/// grants of a 4,000-byte constraint (about 8 KiB written), a page of
/// `limit=500` lists fewer than 400, `next` its last ID, its body at most
/// 1 MiB; the pages that follow list the rest, each at most 1 MiB.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    bulk_grants(&pool, 400, 4000).await;
    let (first, next, length) = page(&router, "limit=500&after=grt_i").await;
    assert!(first.len() > 100 && first.len() < 400, "{}", first.len());
    assert_eq!(next, json!(first.last().unwrap()));
    assert!(length <= 1_048_576, "{length}");
    let mut all = first;
    let mut after = next.as_str().unwrap().to_owned();
    loop {
        let (listed, next, length) = page(&router, &format!("limit=500&after={after}")).await;
        assert!(length <= 1_048_576, "{length}");
        all.extend(listed);
        match next {
            Value::Null => break,
            next => after = next.as_str().unwrap().to_owned(),
        }
    }
    let expected: Vec<String> = (1..=400).map(|i| format!("grt_p{i:06}")).collect();
    assert_eq!(all, expected);
    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["grt_a", "grt_d"]), json!("grt_d")));
    db.drop([pool]).await;
}
