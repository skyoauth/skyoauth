//! A48 over the real admin listener: the second-approver gate's refusals
//! of an approve, a cancel and a reject over real mutual TLS, through the
//! service's serve entry point (`admin_http::AdminListener`, S7b-4), where
//! [`super::a48`] drives the operation library and the router in process.
//! The gated write is the instance's `widening_second_approver` toggle
//! ([`super::a22_tls_writes`]' `toggle`, 202 `pending`), the one gated
//! write an instance `security_admin` has on a freshly bootstrapped
//! instance; the tenant paths are probed on `a49_wire`'s seeded `op_a1`.
//!
//! **The fixture** ([`stage`]), one fresh database per test: the instance
//! bootstrapped as [`super::a22_tls_writes`] bootstraps it (`adm_first`,
//! key `key(1)`, which no test presents); the tenant `ten_a`; four
//! operators, each the identity of a fixture leaf (`tls_fixture::enroll`):
//! the instance `security_admin`s [`REQUESTER`] (`adm_client_ed25519`, who
//! requests every toggle) and [`APPROVER`] (`adm_client_ca2_ed25519`,
//! under the other CA), the instance `auditor` [`AUDITOR`], and
//! `adm_trust_a` ([`TRUST_A`]), `ten_a`'s `trust_admin` and an instance
//! `security_admin` too, so its approve of its own `op_a1` fails on
//! self-approval alone; and `op_a1` (`ten_a`'s pending
//! `trust_source_create` by `adm_trust_a`, `a49_wire`'s `seed_op`, whose
//! plan is no real one). The admin listener of `security::tls_fixture`
//! serves that database on `127.0.0.1:0` from its own pool, at the wire
//! tests' clock (an hour after bootstrap), or, for the expiry, at a clock
//! the test gives ([`Stage::restart`]: the listener stopped and another
//! started on the same database).
//!
//! **What is asserted** is the wire answer only, status and catalogue code
//! (`security::wire_fixture`'s `assert_wire_error`: status, `Content-Type`,
//! `Cache-Control`, body bytes), the codes of `admin_http::error`'s
//! `from_approval`; after every refusal the whole ledger (every table and
//! the audit chain's head, `security::ledger`) is as before, and the
//! operation is read back over TLS (its `outcome`). The client is the
//! blocking client of `harness::admin_tls`; the listener is stopped and its
//! task joined at the end of each test (no sleep, no wall clock: the expiry
//! is the injected clock's).
//!
//! **Not covered.** The registry's reasons are not distinguishable on the
//! wire: one 403 `forbidden` is the approver without the role, the
//! requester approving or rejecting its own operation and another
//! operator's cancel alike, and one 409 `not_approvable` is a consumed,
//! revoked or expired operation (and, for the expiry, the approve's three
//! checks, `prepare_approval`'s read, its own clock sample and the
//! `consumed_before_expiry` constraint); these tests pin the answer, not
//! which check gave it ([`super::a48`] pins the reasons). Tenant gated
//! flows with real plans (a keyset version or trust source create approved
//! on a tenant's path) are not driven here: `op_a1`'s plan is no real one,
//! so only refusals that come before the plan is read are probed on it.
//!
//! **A48 partial: no claim.** Registered (by the test session) on A48's
//! planned M1a stage, these count for nothing until it says otherwise.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use rustls::ClientConfig;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{
        INSTANCE_APPROVE, INSTANCE_CANCEL, INSTANCE_OPERATION, INSTANCE_OPERATIONS,
        INSTANCE_REJECT, INSTANCE_SECURITY_POLICY, TENANT_APPROVE, TENANT_CANCEL, TENANT_OPERATION,
    },
    operation::Clock,
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, BootstrapRequest, NewAdminRoleBinding, NewTenant, Status,
            bootstrap_instance,
        },
    },
};

use super::a22_tls_writes::{approve, assert_ok, assert_pending, toggle};
use super::a49_wire::{OPS, assert_operation, base64url, seed_op, write_uri};
use super::ledger::{Ledger, assert_unchanged, ledger};
use super::tls_fixture::{
    CLIENT_CA_2_REF, CLIENT_CA_REF, MIN_SERVED_CONNECTIONS, ServedListener, enroll, exchanges,
};
use super::wire_fixture::{Answer, assert_wire_error, at, key, wire_error};
use crate::harness::admin_tls::{
    Fixture, Presentation, Request, client_config, credential_identity,
};

// ---------------------------------------------------------------------------
// The fixture

/// The instance ID [`stage`] bootstraps.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a48f1";

/// The connections of the listener's pool, at least the listener's floor.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);

/// The instance `security_admin` that requests every toggle, `adm_<leaf>`.
const REQUESTER: &str = "client_ed25519";
/// The second instance `security_admin`, under the other CA, `adm_<leaf>`.
const APPROVER: &str = "client_ca2_ed25519";
/// An instance `auditor`, `adm_<leaf>`.
const AUDITOR: &str = "client_p256";
/// `adm_trust_a`: `ten_a`'s `trust_admin`, requester of the seeded
/// `op_a1`, and an instance `security_admin` (a third one).
const TRUST_A: &str = "client_rsa_ca_ed25519";

/// The trust anchors: `client_ca`'s reference also holds `client_ca_rsa`,
/// the CA of [`TRUST_A`]'s leaf.
const BUNDLES: &[(&str, &[&str])] = &[
    (CLIENT_CA_REF, &["client_ca", "client_ca_rsa"]),
    (CLIENT_CA_2_REF, &["client_ca_2"]),
];

/// The seeded operation of `ten_a` (`a49_wire`'s `OPS[2]`).
const TENANT_OP: &str = "op_a1";

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

/// A clock fixed at an instant (the wire tests' `FixedClock` is fixed an
/// hour after bootstrap).
struct At(SystemTime);

impl Clock for At {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// One test's database and the admin listener serving it.
struct Stage {
    db: TestDb,
    pool: PgPool,
    /// The listener's own pool, so its requests and the test's ledger reads
    /// do not wait on each other.
    served_pool: PgPool,
    /// `None` only inside [`Stage::restart`] and [`Stage::finish`].
    listener: Option<ServedListener>,
    tls: Fixture,
}

/// The bootstrapped instance, its operators, `op_a1` and the listener (see
/// the module docs).
async fn stage() -> Stage {
    let tls = Fixture::load();
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: &key(1),
            trust_anchor_ref: CLIENT_CA_REF,
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x48; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_a".into(),
            name: "Tenant ten_a".into(),
            secret_namespace: "ns_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let instance = |role| Some((role, None));
    for (name, leaf, reference, binding) in [
        (
            REQUESTER,
            REQUESTER,
            CLIENT_CA_REF,
            instance(AdminRole::SecurityAdmin),
        ),
        (
            APPROVER,
            APPROVER,
            CLIENT_CA_2_REF,
            instance(AdminRole::SecurityAdmin),
        ),
        (
            AUDITOR,
            AUDITOR,
            CLIENT_CA_REF,
            instance(AdminRole::Auditor),
        ),
        (
            "trust_a",
            TRUST_A,
            CLIENT_CA_REF,
            Some((AdminRole::TrustAdmin, Some("ten_a"))),
        ),
    ] {
        let identity = credential_identity(&tls, leaf);
        enroll(&pool, name, &identity, reference, binding).await;
    }
    registry::test_support::create_admin_role_binding(
        &pool,
        &NewAdminRoleBinding {
            id: "rb_trust_a_sec".into(),
            admin_id: "adm_trust_a".into(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    // `OPS[2]` is `op_a1`: its read below checks it.
    seed_op(&pool, &OPS[2]).await;
    let served_pool = db.pool_with_max_connections(SERVED_CONNECTIONS).await;
    let listener = ServedListener::start(&served_pool, BUNDLES).await;
    let stage = Stage {
        db,
        pool,
        served_pool,
        listener: Some(listener),
        tls,
    };
    let seeded = stage.read(&tenant_operation_uri()).await;
    assert_operation(&seeded, TENANT_OP, "the seeded tenant operation");
    stage
}

impl Stage {
    fn config(&self, leaf: &'static str) -> Arc<ClientConfig> {
        client_config(&self.tls, Some(&Presentation::leaf(leaf)))
    }

    /// The requests over one connection presenting `leaf`, each answer
    /// unwrapped: the connection served every one.
    async fn over_tls(&self, leaf: &'static str, requests: Vec<Request>) -> Vec<Answer> {
        let count = requests.len();
        let address = self.listener.as_ref().expect("a listener").address();
        let results = exchanges(address, self.config(leaf), requests).await;
        assert_eq!(results.len(), count, "as {leaf}: {results:?}");
        results
            .into_iter()
            .map(|result| result.unwrap_or_else(|error| panic!("as {leaf}: {error:?}")))
            .collect()
    }

    /// The one request over its own connection presenting `leaf`.
    async fn once(&self, leaf: &'static str, request: Request) -> Answer {
        self.over_tls(leaf, vec![request]).await.remove(0)
    }

    /// `uri` read over TLS by [`REQUESTER`] (an instance `security_admin`
    /// reads every operation on both paths): 200, its JSON.
    async fn read(&self, uri: &str) -> Value {
        let answer = self.once(REQUESTER, Request::get(uri)).await;
        assert_ok(&answer, &format!("GET {uri}"))
    }

    /// The `outcome` of the instance operation `id`, read over TLS.
    async fn outcome(&self, id: &str) -> String {
        let json = self.read(&write_uri(INSTANCE_OPERATION, "", id)).await;
        assert_eq!(json["id"], id);
        json["outcome"].as_str().unwrap().to_owned()
    }

    /// `leaf`'s `request` is refused with `code` and writes nothing: the
    /// ledger after it is the one before.
    async fn assert_refused(
        &self,
        leaf: &'static str,
        request: Request,
        code: &'static str,
        what: &str,
    ) {
        let before = ledger(&self.pool).await;
        let answer = self.once(leaf, request).await;
        assert_wire_error(&answer, &wire_error(code), what);
        assert_unchanged(what, &before, &ledger(&self.pool).await);
    }

    /// `count` toggles by [`REQUESTER`], each 202 with a pending operation:
    /// the operations.
    async fn pending_toggles(&self, count: usize) -> Vec<Value> {
        let actor = format!("adm_{REQUESTER}");
        let answers = self.over_tls(REQUESTER, vec![toggle(); count]).await;
        answers
            .iter()
            .map(|answer| assert_pending(answer, &actor, "a toggle"))
            .collect()
    }

    /// Stops the listener (its task joined) and serves the same database
    /// with another listener whose state reads `clock`.
    async fn restart(&mut self, clock: SystemTime) {
        self.listener.take().expect("a listener").stop().await;
        let listener =
            ServedListener::start_with_clock(&self.served_pool, BUNDLES, Arc::new(At(clock))).await;
        self.listener = Some(listener);
    }

    async fn finish(mut self) {
        self.listener.take().expect("a listener").stop().await;
        self.db.drop([self.pool, self.served_pool]).await;
    }
}

// ---------------------------------------------------------------------------
// Requests and answers

fn id(operation: &Value) -> &str {
    operation["id"].as_str().unwrap()
}

fn tenant_operation_uri() -> String {
    write_uri(TENANT_OPERATION, "ten_a", TENANT_OP)
}

/// `POST route` (an approve, cancel or reject route) of `operation` on
/// `ten_a`'s path or the instance's (a route without `{tenant}`), with
/// `body` and the one `application/json` `Content-Type`.
fn act(route: &str, operation: &str, body: &str) -> Request {
    Request::post(
        &write_uri(route, "ten_a", operation),
        body.as_bytes().to_vec(),
    )
    .header("Content-Type", "application/json")
}

/// The instance approve of `operation` with `body`.
fn approve_with(operation: &Value, body: &Value) -> Request {
    act(INSTANCE_APPROVE, id(operation), &body.to_string())
}

/// An approve body: `request_digest` and `expected_revision`.
fn echo(request_digest: &str, expected_revision: i64) -> Value {
    json!({"request_digest": request_digest, "expected_revision": expected_revision})
}

/// The instance cancel of `operation`, `{}`.
fn cancel(operation: &Value) -> Request {
    act(INSTANCE_CANCEL, id(operation), "{}")
}

/// The instance reject of `operation`, `{}`.
fn reject(operation: &Value) -> Request {
    act(INSTANCE_REJECT, id(operation), "{}")
}

/// `answer` is the 200 of an approve that applied `operation`'s toggle: the
/// policy with the gate on at revision 2.
#[track_caller]
fn assert_applied(answer: &Answer, operation: &Value, what: &str) {
    let json = assert_ok(answer, what);
    assert_eq!(json["result"], "applied", "{what}: {json}");
    assert_eq!(json["operation_id"], operation["id"], "{what}");
    assert_eq!(json["object"]["widening_second_approver"], true, "{what}");
    assert_eq!(json["object"]["revision"], 2, "{what}");
}

/// `answer` is the 200 of a cancel or a reject of `operation`:
/// `{"id": ..., "outcome": outcome}`.
#[track_caller]
fn assert_revoked(answer: &Answer, operation: &Value, outcome: &str, what: &str) {
    let json = assert_ok(answer, what);
    assert_eq!(
        json,
        json!({"id": operation["id"], "outcome": outcome}),
        "{what}"
    );
}

/// The stored `request_digest` of `operation`, whose canonical unpadded
/// base64url is the one its reads return.
async fn stored_digest(pool: &PgPool, operation: &Value) -> Vec<u8> {
    let digest: Vec<u8> =
        sqlx::query_scalar("SELECT request_digest FROM administrative_operation WHERE id = $1")
            .bind(id(operation))
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(digest.len(), 32);
    assert_eq!(base64url(&digest), operation["request_digest"]);
    digest
}

/// `time` in microseconds since the epoch, as `expires_at` is given.
fn micros(time: SystemTime) -> u64 {
    u64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
}

// ---------------------------------------------------------------------------
// The tests

/// Self-approval over TLS. [`REQUESTER`] turns the gate on (202 pending);
/// its own approve of that operation, echoing it exactly, is 403
/// `forbidden`, writes nothing and leaves the operation pending, read back
/// exactly as the 202 gave it. On `ten_a`'s path, `adm_trust_a`'s approve
/// of its own `op_a1`, echoing its digest, is the same 403 and writes
/// nothing: `adm_trust_a` holds instance `security_admin`, so the approver's
/// role passes and the refusal is the requester's own, before the plan,
/// which is no real one, is read; `op_a1` is still pending. Control: the
/// distinct [`APPROVER`] approves the toggle, 200 `applied`, and the
/// operation reads `applied`.
#[tokio::test]
async fn a48_neg_self_approval_over_tls_is_forbidden_and_writes_nothing() {
    let stage = stage().await;
    let operation = stage.pending_toggles(1).await.remove(0);

    stage
        .assert_refused(
            REQUESTER,
            approve(&operation),
            "forbidden",
            "the requester's approve",
        )
        .await;
    let read = stage
        .read(&write_uri(INSTANCE_OPERATION, "", id(&operation)))
        .await;
    assert_eq!(read, operation, "the operation after the refusal");

    let seeded = stage.read(&tenant_operation_uri()).await;
    let echo = json!({
        "request_digest": seeded["request_digest"],
        "expected_revision": seeded["expected_revision"],
    });
    stage
        .assert_refused(
            TRUST_A,
            act(TENANT_APPROVE, TENANT_OP, &echo.to_string()),
            "forbidden",
            "adm_trust_a's approve of its own op_a1",
        )
        .await;
    assert_eq!(
        stage.read(&tenant_operation_uri()).await,
        seeded,
        "op_a1 after the refusal"
    );

    let answer = stage.once(APPROVER, approve(&operation)).await;
    assert_applied(&answer, &operation, "the distinct approver's approve");
    assert_eq!(stage.outcome(id(&operation)).await, "applied");
    stage.finish().await;
}

/// Who may cancel and reject, over TLS, each refusal writing nothing and
/// leaving the operation pending. Three pending toggles by [`REQUESTER`]:
/// on the first, [`APPROVER`]'s cancel (another operator's operation on the
/// instance path), the requester's reject, and the instance `auditor`'s
/// cancel and reject are each 403 `forbidden`; the requester cancels the
/// second (200 `cancelled`) and [`APPROVER`] rejects the third (200
/// `rejected`), each read back so; the first still reads `pending`. On
/// `ten_a`'s path, the cancel of `op_a1` by [`REQUESTER`], an instance
/// `security_admin` but not `ten_a`'s `trust_admin` (the cancel's role is
/// the path's), is 403 and writes nothing; its requester `adm_trust_a`
/// then cancels it (200 `cancelled`), and [`APPROVER`]'s exact approve
/// echo on that route is 409 `not_approvable`, writing nothing (so the
/// tenant approve route is no blanket 403 for the self-approval probe).
#[tokio::test]
async fn a48_neg_cancel_and_reject_authority_over_tls() {
    let stage = stage().await;
    let toggles = stage.pending_toggles(3).await;
    let (refused, cancelled, rejected) = (&toggles[0], &toggles[1], &toggles[2]);

    for (leaf, request, what) in [
        (APPROVER, cancel(refused), "another security_admin's cancel"),
        (REQUESTER, reject(refused), "the requester's reject"),
        (AUDITOR, cancel(refused), "the instance auditor's cancel"),
        (AUDITOR, reject(refused), "the instance auditor's reject"),
    ] {
        stage.assert_refused(leaf, request, "forbidden", what).await;
        assert_eq!(stage.outcome(id(refused)).await, "pending", "{what}");
    }

    let answer = stage.once(REQUESTER, cancel(cancelled)).await;
    assert_revoked(&answer, cancelled, "cancelled", "the requester's cancel");
    assert_eq!(stage.outcome(id(cancelled)).await, "cancelled");
    let answer = stage.once(APPROVER, reject(rejected)).await;
    assert_revoked(
        &answer,
        rejected,
        "rejected",
        "another security_admin's reject",
    );
    assert_eq!(stage.outcome(id(rejected)).await, "rejected");
    assert_eq!(stage.outcome(id(refused)).await, "pending");

    stage
        .assert_refused(
            REQUESTER,
            act(TENANT_CANCEL, TENANT_OP, "{}"),
            "forbidden",
            "an instance security_admin's cancel on ten_a's path",
        )
        .await;
    let seeded = stage.read(&tenant_operation_uri()).await;
    assert_eq!(seeded["outcome"], "pending");
    let answer = stage
        .once(TRUST_A, act(TENANT_CANCEL, TENANT_OP, "{}"))
        .await;
    assert_revoked(
        &answer,
        &seeded,
        "cancelled",
        "adm_trust_a's cancel of op_a1",
    );
    assert_eq!(
        stage.read(&tenant_operation_uri()).await["outcome"],
        "cancelled"
    );
    // The distinct approver's valid echo on the same tenant route is the
    // 409 of the settled operation, not a 403: the tenant approve is
    // reachable by an approver who is not the requester, so the self-approval
    // 403 above is the requester's own and no blanket denial of the route.
    let echo = json!({
        "request_digest": seeded["request_digest"],
        "expected_revision": seeded["expected_revision"],
    });
    stage
        .assert_refused(
            APPROVER,
            act(TENANT_APPROVE, TENANT_OP, &echo.to_string()),
            "not_approvable",
            "the distinct security_admin's approve of the cancelled op_a1",
        )
        .await;
    stage.finish().await;
}

/// The approve's echo over TLS. Two pending toggles by [`REQUESTER`], both
/// at the policy's revision 1. [`APPROVER`]'s approve of the first is
/// refused, writing nothing, the first still pending:
///
/// - 409 `conflict` (`EchoMismatch`: the echo is compared with the locked
///   operation's stored digest and `expected_revision`) for the second
///   one's digest, the digest with one bit flipped (first and last byte),
///   and `expected_revision` 0 or 2, one off either way;
/// - 400 `invalid_request`, from the body's bytes alone, for a digest that
///   is padded, in the standard alphabet, not canonical in its last
///   character, empty, or of 31 or 33 bytes, and for a body without
///   `request_digest`, without `expected_revision`, or with another member.
///
/// Its exact echo then applies it (200, the policy at revision 2). The
/// second toggle's own exact echo is then 409 `stale_revision`: the
/// policy has moved past the revision it was requested at (the toggle's
/// `expected_revision` is the policy's revision), and it writes nothing
/// and stays pending.
#[tokio::test]
async fn a48_neg_a_wrong_echo_or_stale_revision_is_refused_over_tls() {
    let stage = stage().await;
    let toggles = stage.pending_toggles(2).await;
    let (first, second) = (&toggles[0], &toggles[1]);
    assert_eq!(first["expected_revision"], 1);
    assert_eq!(second["expected_revision"], 1);
    let digest = stored_digest(&stage.pool, first).await;
    let text = base64url(&digest);

    let flipped = |index: usize, bit: u8| {
        let mut bytes = digest.clone();
        bytes[index] ^= bit;
        base64url(&bytes)
    };
    let mismatches = [
        (
            "the other operation's digest",
            echo(second["request_digest"].as_str().unwrap(), 1),
        ),
        ("the digest's first bit flipped", echo(&flipped(0, 0x80), 1)),
        ("the digest's last bit flipped", echo(&flipped(31, 0x01), 1)),
        ("expected_revision one less", echo(&text, 0)),
        ("expected_revision one more", echo(&text, 2)),
    ];
    for (what, body) in &mismatches {
        stage
            .assert_refused(APPROVER, approve_with(first, body), "conflict", what)
            .await;
    }

    // The standard alphabet's text of 32 bytes whose base64url has `-` and
    // `_`; the last character one past the canonical one (its two low bits
    // set no more to zero).
    let standard = base64url(&[0xfb; 32]).replace('-', "+").replace('_', "/");
    assert!(
        standard.contains('+') && standard.contains('/'),
        "{standard}"
    );
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = ALPHABET.find(text.chars().last().unwrap()).unwrap();
    assert_eq!(last % 4, 0, "a canonical last character: {text}");
    let noncanonical = format!("{}{}", &text[..42], &ALPHABET[last + 1..last + 2]);
    let malformed = [
        ("a padded digest", echo(&format!("{text}="), 1)),
        ("a digest in the standard alphabet", echo(&standard, 1)),
        ("a noncanonical last character", echo(&noncanonical, 1)),
        ("an empty digest", echo("", 1)),
        ("a digest of 31 bytes", echo(&base64url(&digest[..31]), 1)),
        (
            "a digest of 33 bytes",
            echo(&base64url(&[&digest[..], &[0]].concat()), 1),
        ),
        ("no request_digest", json!({"expected_revision": 1})),
        ("no expected_revision", json!({"request_digest": text})),
        (
            "another member",
            json!({"request_digest": text, "expected_revision": 1, "extra": 1}),
        ),
    ];
    for (what, body) in &malformed {
        stage
            .assert_refused(APPROVER, approve_with(first, body), "invalid_request", what)
            .await;
    }
    assert_eq!(stage.outcome(id(first)).await, "pending");

    let answer = stage
        .once(APPROVER, approve_with(first, &echo(&text, 1)))
        .await;
    assert_applied(&answer, first, "the exact echo");
    assert_eq!(stage.outcome(id(first)).await, "applied");

    stage
        .assert_refused(
            APPROVER,
            approve(second),
            "stale_revision",
            "the other toggle's exact echo after the policy moved",
        )
        .await;
    assert_eq!(stage.outcome(id(second)).await, "pending");
    stage.finish().await;
}

/// The expiry over TLS, at an injected clock (no wall clock, no sleep).
/// Three toggles by [`REQUESTER`] at the wire tests' clock (an hour after
/// bootstrap) each expire a day later (`expires_at` of the 202). The
/// listener is stopped and another serves the same database with its clock
/// at that `expires_at` exactly: the list of open operations is empty,
/// [`APPROVER`]'s exact approve of the first is 409 `not_approvable`, writes
/// nothing and the first still reads `pending`; the requester cancels the
/// second (200 `cancelled`) and [`APPROVER`] rejects the third (200
/// `rejected`): an expired operation may still be revoked. With a listener
/// a microsecond before the expiry (the rule is `now < expires_at`), the
/// first is open again and the same approve applies it (200).
#[tokio::test]
async fn a48_neg_an_expired_operation_is_not_approvable_over_tls() {
    let mut stage = stage().await;
    let toggles = stage.pending_toggles(3).await;
    let (late, cancelled, rejected) = (&toggles[0], &toggles[1], &toggles[2]);
    let expires_at = micros(at(HOUR + DAY));
    for operation in &toggles {
        assert_eq!(operation["expires_at"], expires_at, "{}", id(operation));
    }
    let expiry = UNIX_EPOCH + Duration::from_micros(expires_at);

    stage.restart(expiry).await;
    let listed = stage.read(INSTANCE_OPERATIONS).await;
    assert_eq!(listed["operations"], json!([]), "open at the expiry");
    stage
        .assert_refused(
            APPROVER,
            approve(late),
            "not_approvable",
            "the approve at the expiry",
        )
        .await;
    assert_eq!(stage.outcome(id(late)).await, "pending");
    let answer = stage.once(REQUESTER, cancel(cancelled)).await;
    assert_revoked(&answer, cancelled, "cancelled", "the cancel at the expiry");
    assert_eq!(stage.outcome(id(cancelled)).await, "cancelled");
    let answer = stage.once(APPROVER, reject(rejected)).await;
    assert_revoked(&answer, rejected, "rejected", "the reject at the expiry");
    assert_eq!(stage.outcome(id(rejected)).await, "rejected");

    stage.restart(expiry - Duration::from_micros(1)).await;
    let listed = stage.read(INSTANCE_OPERATIONS).await;
    assert_eq!(
        listed["operations"],
        json!([stage
            .read(&write_uri(INSTANCE_OPERATION, "", id(late)))
            .await]),
        "open a microsecond before the expiry"
    );
    let answer = stage.once(APPROVER, approve(late)).await;
    assert_applied(&answer, late, "the approve a microsecond before the expiry");
    assert_eq!(stage.outcome(id(late)).await, "applied");
    stage.finish().await;
}

/// A settled operation over TLS. Three toggles by [`REQUESTER`]; the
/// first is approved by [`APPROVER`] (200 `applied`), the second cancelled
/// by the requester, the third rejected by [`APPROVER`]. Then, each writing
/// nothing (the ledger is the one after the settling writes) and each
/// operation still reading as settled:
///
/// - the applied one: the same approve again, and the approve of another
///   `security_admin` (`adm_trust_a`), 409 `not_approvable`; the
///   requester's cancel 409 `not_approvable`; the reject of either
///   non-requester 409 `not_approvable`; the requester's approve and reject
///   403 `forbidden` (its own operation, before its state is read); the
///   cancel of either non-requester 403 `forbidden` (another operator's
///   operation), the answers of `a48`'s
///   `a48_neg_an_applied_operator_operation_answers_later_probes_as_its_siblings_do`;
/// - the cancelled and the rejected one: [`APPROVER`]'s exact approve, the
///   requester's cancel and [`APPROVER`]'s reject, 409 `not_approvable`.
#[tokio::test]
async fn a48_neg_a_settled_operation_is_not_approvable_again_over_tls() {
    let stage = stage().await;
    let toggles = stage.pending_toggles(3).await;
    let (applied, cancelled, rejected) = (&toggles[0], &toggles[1], &toggles[2]);
    let answer = stage.once(APPROVER, approve(applied)).await;
    assert_applied(&answer, applied, "the first approve");
    let after_approve = ledger(&stage.pool).await;
    stage
        .assert_refused(
            APPROVER,
            approve(applied),
            "not_approvable",
            "the same approve again",
        )
        .await;
    assert_unchanged(
        "the approve again",
        &after_approve,
        &ledger(&stage.pool).await,
    );
    let answer = stage.once(REQUESTER, cancel(cancelled)).await;
    assert_revoked(&answer, cancelled, "cancelled", "the requester's cancel");
    let answer = stage.once(APPROVER, reject(rejected)).await;
    assert_revoked(&answer, rejected, "rejected", "the approver's reject");
    let settled: Ledger = ledger(&stage.pool).await;

    let probes = [
        (applied, TRUST_A, "approve", "not_approvable"),
        (applied, REQUESTER, "approve", "forbidden"),
        (applied, REQUESTER, "cancel", "not_approvable"),
        (applied, APPROVER, "cancel", "forbidden"),
        (applied, TRUST_A, "cancel", "forbidden"),
        (applied, APPROVER, "reject", "not_approvable"),
        (applied, TRUST_A, "reject", "not_approvable"),
        (applied, REQUESTER, "reject", "forbidden"),
        (cancelled, APPROVER, "approve", "not_approvable"),
        (cancelled, REQUESTER, "cancel", "not_approvable"),
        (cancelled, APPROVER, "reject", "not_approvable"),
        (rejected, APPROVER, "approve", "not_approvable"),
        (rejected, REQUESTER, "cancel", "not_approvable"),
        (rejected, APPROVER, "reject", "not_approvable"),
    ];
    for (operation, leaf, verb, code) in probes {
        let request = match verb {
            "approve" => approve(operation),
            "cancel" => cancel(operation),
            _ => reject(operation),
        };
        let what = format!("the {verb} of {} by {leaf}", id(operation));
        stage.assert_refused(leaf, request, code, &what).await;
    }
    assert_unchanged("the settled probes", &settled, &ledger(&stage.pool).await);
    for (operation, outcome) in [
        (applied, "applied"),
        (cancelled, "cancelled"),
        (rejected, "rejected"),
    ] {
        assert_eq!(stage.outcome(id(operation)).await, outcome);
    }
    let policy = stage.read(INSTANCE_SECURITY_POLICY).await;
    assert_eq!(policy["revision"], 2, "one applied toggle");
    stage.finish().await;
}
