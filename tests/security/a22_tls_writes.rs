//! A22 over the real admin listener, the write leg: the first writes over
//! real mutual TLS, through the service's serve entry point
//! (`admin_http::AdminListener`, S7b-4), where [`super::a22_tls`] reads. The
//! write is the instance's `widening_second_approver` toggle
//! (`PATCH /admin/v1/instance-security-policy`, a gated write: a second
//! `security_admin` must approve it), the one write an instance
//! `security_admin` has on a freshly bootstrapped instance.
//!
//! **The fixture** ([`stage`]), one fresh database per test: the instance
//! bootstrapped as the wire tests bootstrap it (`adm_first`, key `key(1)`,
//! which no test presents), and the admin listener of `security::tls_fixture`
//! serving it on `127.0.0.1:0` from its own pool of [`SERVED_CONNECTIONS`]
//! connections, trusting `client_ca` ([`CLIENT_CA_REF`]) and `client_ca_2`
//! ([`CLIENT_CA_2_REF`]). Each test enrolls the leaves it presents
//! ([`Stage::enroll`]): the instance `security_admin`s `client_ed25519` and
//! `client_ca2_ed25519` (`adm_client_ed25519`, `adm_client_ca2_ed25519`), and
//! for the refusals the instance `auditor` `client_p256`.
//!
//! **What is asserted** is what the wire tests assert of the same writes
//! (`a49_wire`'s `gate_on`, `assert_pending`; the write conventions of
//! API-157 in `docs/contracts/public-api.md`): the 202 pending answer and the
//! operation it shows, the approval's 200 applied, the catalogue's errors
//! (`forbidden`, `unauthenticated`, `invalid_request`) for a refused write,
//! and, for every refusal, the tables and the audit chain's head as they
//! were (the shared ledger). Nothing here pins how the HTTP server frames or
//! closes a connection.
//!
//! The client is the blocking client of `harness::admin_tls`; the listener is
//! stopped and its task joined at the end of each test (no sleep).
//!
//! **A22 partial: no claim.** Like the wire tests, these are registered (by
//! the test session) on A22's planned M1a stage and count for nothing until
//! it says otherwise.

use std::sync::Arc;

use axum::http::{StatusCode, header};
use ed25519_dalek::SigningKey;
use rustls::ClientConfig;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{
        INSTANCE_IDENTITY, INSTANCE_OPERATION, INSTANCE_OPERATIONS, INSTANCE_SECURITY_POLICY,
    },
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, AdminRoleBindingChanges, BootstrapRequest, Status, bootstrap_instance,
        },
    },
};

use super::a49_wire::{assert_no_audit_sink, assert_policy_members};
use super::ledger::{Ledger, assert_unchanged, ledger};
use super::tls_fixture::{
    CLIENT_CA_2_REF, CLIENT_CA_REF, DEFAULT_BUNDLES, MIN_SERVED_CONNECTIONS, ServedListener,
    enroll, exchanges, exchanges_across,
};
use super::wire_fixture::{Answer, assert_wire_error, at, key, wire_error};
use crate::harness::admin_tls::{
    Fixture, HttpError, Presentation, Request, client_config, credential_identity,
};

// ---------------------------------------------------------------------------
// The fixture

/// The instance ID [`stage`] bootstraps.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a22f2";

/// The connections of the listener's pool, at least the listener's floor.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);

/// The instance `security_admin` that requests, `adm_<leaf>`.
const FIRST: &str = "client_ed25519";
/// The second instance `security_admin`, under the other CA.
const SECOND: &str = "client_ca2_ed25519";
/// An instance `auditor`.
const AUDITOR: &str = "client_p256";

/// One test's database and the admin listener serving it.
struct Stage {
    db: TestDb,
    pool: PgPool,
    /// The listener's own pool, so its requests and the test's ledger reads
    /// do not wait on each other.
    served_pool: PgPool,
    listener: ServedListener,
    tls: Fixture,
}

/// The bootstrapped instance and the listener (see the module docs).
async fn stage() -> Stage {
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
            recovery_public_key: &SigningKey::from_bytes(&[0x23; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let served_pool = db.pool_with_max_connections(SERVED_CONNECTIONS).await;
    let listener = ServedListener::start(&served_pool, DEFAULT_BUNDLES).await;
    Stage {
        db,
        pool,
        served_pool,
        listener,
        tls: Fixture::load(),
    }
}

impl Stage {
    /// Enrolls `leaf`'s identity as `adm_<leaf>` under `reference` with
    /// `role` on the instance.
    async fn enroll(&self, leaf: &str, reference: &str, role: AdminRole) {
        let identity = credential_identity(&self.tls, leaf);
        enroll(&self.pool, leaf, &identity, reference, Some((role, None))).await;
    }

    fn config(&self, leaf: &'static str) -> Arc<ClientConfig> {
        client_config(&self.tls, Some(&Presentation::leaf(leaf)))
    }

    /// The requests over one connection presenting `leaf`, each answer
    /// unwrapped.
    async fn over_tls(&self, leaf: &'static str, requests: Vec<Request>) -> Vec<Answer> {
        let count = requests.len();
        let results = exchanges(self.listener.address(), self.config(leaf), requests).await;
        unwrap_all(results, count, leaf)
    }

    /// The one request over its own connection presenting `leaf`.
    async fn once(&self, leaf: &'static str, request: Request) -> Answer {
        self.over_tls(leaf, vec![request]).await.remove(0)
    }

    async fn finish(self) {
        self.listener.stop().await;
        self.db.drop([self.pool, self.served_pool]).await;
    }
}

/// `results` are `count` answers.
#[track_caller]
fn unwrap_all(results: Vec<Result<Answer, HttpError>>, count: usize, who: &str) -> Vec<Answer> {
    assert_eq!(results.len(), count, "{who}: {results:?}");
    results
        .into_iter()
        .map(|result| result.unwrap_or_else(|error| panic!("{who}: {error:?}")))
        .collect()
}

// ---------------------------------------------------------------------------
// Requests

/// The toggle's body at the bootstrapped policy's revision 1.
const TOGGLE_BODY: &str = r#"{"widening_second_approver":true,"expected_revision":1}"#;

/// `PATCH` of the toggle with the one `application/json` `Content-Type`.
fn toggle() -> Request {
    toggle_with(TOGGLE_BODY.as_bytes().to_vec())
}

fn toggle_with(body: Vec<u8>) -> Request {
    Request::patch(INSTANCE_SECURITY_POLICY, body).header("Content-Type", "application/json")
}

fn operation_uri(id: &str) -> String {
    INSTANCE_OPERATION.replace("{operation}", id)
}

/// The approval of `operation`, echoing its digest and revision.
fn approve(operation: &Value) -> Request {
    let body = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    Request::post(
        &format!(
            "{}/approve",
            operation_uri(operation["id"].as_str().unwrap())
        ),
        body.to_string().into_bytes(),
    )
    .header("Content-Type", "application/json")
}

// ---------------------------------------------------------------------------
// Answers

/// `answer` is the 202 of a gated toggle by `actor`: exactly
/// `{"operation": ..., "result": "pending"}`, the operation pending at
/// revision 1, of kind `instance_security_policy_update`, of the instance
/// (`tenant_id` null). The operation is returned.
#[track_caller]
fn assert_pending(answer: &Answer, actor: &str, what: &str) -> Value {
    assert_eq!(
        answer.status,
        StatusCode::ACCEPTED,
        "{what}: {:?}",
        answer.body
    );
    assert_eq!(
        answer.header(header::CONTENT_TYPE).as_deref(),
        Some("application/json"),
        "{what}"
    );
    assert_eq!(
        answer.header(header::CACHE_CONTROL).as_deref(),
        Some(wire_error("not_found").cache_control.as_str()),
        "{what}"
    );
    let json = answer.json();
    let members: Vec<&String> = json.as_object().unwrap().keys().collect();
    assert_eq!(members, ["operation", "result"], "{what}");
    assert_eq!(json["result"], "pending", "{what}");
    let operation = json["operation"].clone();
    assert_eq!(
        operation["kind"], "instance_security_policy_update",
        "{what}"
    );
    assert_eq!(
        operation.get("tenant_id"),
        Some(&Value::Null),
        "{what}: tenant_id is present and null"
    );
    assert_eq!(operation["actor_id"], actor, "{what}");
    assert_eq!(operation["outcome"], "pending", "{what}");
    assert_eq!(operation["revision"], 1, "{what}");
    operation
}

/// `answer` is a 200 JSON body: its value is returned.
#[track_caller]
fn assert_ok(answer: &Answer, what: &str) -> Value {
    assert_eq!(answer.status, StatusCode::OK, "{what}: {:?}", answer.body);
    assert_eq!(
        answer.header(header::CONTENT_TYPE).as_deref(),
        Some("application/json"),
        "{what}"
    );
    answer.json()
}

/// `policy` is the instance's policy with the gate on at revision 2: its six
/// members, the sink's two present and `null`, not single-actor.
#[track_caller]
fn assert_gate_on(policy: &Value, what: &str) {
    assert_policy_members(policy, what);
    assert_no_audit_sink(policy, what);
    assert_eq!(policy["instance_id"], INSTANCE_ID, "{what}");
    assert_eq!(policy["widening_second_approver"], true, "{what}");
    assert_eq!(policy["single_actor_mode"], false, "{what}");
    assert_eq!(policy["revision"], 2, "{what}");
}

/// The tables whose rows differ between two ledgers, by name.
fn changed_tables(before: &Ledger, after: &Ledger) -> Vec<String> {
    assert_eq!(
        before
            .tables
            .iter()
            .map(|table| &table.0)
            .collect::<Vec<_>>(),
        after
            .tables
            .iter()
            .map(|table| &table.0)
            .collect::<Vec<_>>(),
        "the schema changed"
    );
    before
        .tables
        .iter()
        .zip(&after.tables)
        .filter(|(before, after)| before != after)
        .map(|(before, _)| before.0.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// The tests

/// The first gated write over TLS. An instance `security_admin` (`FIRST`)
/// turns `widening_second_approver` on: 202 `pending`, with a pending
/// `instance_security_policy_update` operation (revision 1, `tenant_id`
/// null, requested by `adm_client_ed25519`) that the same operator reads
/// back on a new connection exactly as the 202 gave it; the write has
/// changed the operation and the audit tables, and the policy is still the
/// bootstrapped one (revision 1, the gate off). A second `security_admin`
/// (`SECOND`, under the other CA) approves it: 200 `applied`, the policy
/// with the gate on at revision 2, which the first operator then reads; the
/// approval has changed the policy table besides.
#[tokio::test]
async fn a22_pos_a_gated_operator_write_is_202_pending_and_a_second_admin_approves_it_over_tls() {
    let stage = stage().await;
    let sec = AdminRole::SecurityAdmin;
    stage.enroll(FIRST, CLIENT_CA_REF, sec).await;
    stage.enroll(SECOND, CLIENT_CA_2_REF, sec).await;
    let actor = format!("adm_{FIRST}");

    let start = ledger(&stage.pool).await;
    let pending = stage.once(FIRST, toggle()).await;
    let operation = assert_pending(&pending, &actor, "the toggle");
    let id = operation["id"].as_str().unwrap().to_owned();
    let requested = ledger(&stage.pool).await;
    assert_eq!(
        changed_tables(&start, &requested),
        [
            "administrative_operation",
            "audit_chain_head",
            "audit_event"
        ],
        "the toggle's request"
    );
    assert!(requested.head > start.head);

    let reads = stage
        .over_tls(
            FIRST,
            vec![
                Request::get(&operation_uri(&id)),
                Request::get(INSTANCE_OPERATIONS),
                Request::get(INSTANCE_SECURITY_POLICY),
            ],
        )
        .await;
    assert_eq!(assert_ok(&reads[0], "the pending operation"), operation);
    let listed = assert_ok(&reads[1], "the operation list");
    assert_eq!(listed["operations"], json!([operation]));
    let policy = assert_ok(&reads[2], "the policy before the approval");
    assert_eq!(policy["widening_second_approver"], false);
    assert_eq!(policy["revision"], 1);
    assert_unchanged(
        "the reads of the pending operation",
        &requested,
        &ledger(&stage.pool).await,
    );

    let applied = stage.once(SECOND, approve(&operation)).await;
    let json = assert_ok(&applied, "the approval");
    assert_eq!(json["result"], "applied", "{json}");
    assert_gate_on(&json["object"], "the approval's policy");
    assert_eq!(json["operation_id"], id, "the approval names the operation");
    // Who approved what: the toggle's operation is applied, and the one
    // approval row that approves it is SECOND's.
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM administrative_operation WHERE id = $1")
            .bind(&id)
            .fetch_one(&stage.pool)
            .await
            .unwrap();
    assert_eq!(outcome, "applied", "the requested operation");
    let approvals: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kind, actor_id, outcome FROM administrative_operation \
         WHERE approves_operation_id = $1",
    )
    .bind(&id)
    .fetch_all(&stage.pool)
    .await
    .unwrap();
    assert_eq!(
        approvals,
        [(
            "approve".to_owned(),
            format!("adm_{SECOND}"),
            "success".to_owned()
        )],
        "the approval row"
    );
    let approved = ledger(&stage.pool).await;
    assert_eq!(
        changed_tables(&requested, &approved),
        [
            "administrative_operation",
            "audit_chain_head",
            "audit_event",
            "instance_security_policy"
        ],
        "the approval"
    );
    let after = stage
        .once(FIRST, Request::get(INSTANCE_SECURITY_POLICY))
        .await;
    assert_eq!(
        assert_ok(&after, "the policy after the approval"),
        json["object"]
    );
    stage.finish().await;
}

/// An instance `auditor` (a usable credential without the role) that writes
/// over TLS gets the catalogue's `forbidden` (403), writes nothing (the
/// tables and the audit chain's head are as before), and its connection
/// still serves its next request, the identity read every bound operator has (200).
#[tokio::test]
async fn a22_neg_an_instance_auditor_write_is_403_and_writes_nothing_over_tls() {
    let stage = stage().await;
    stage
        .enroll(FIRST, CLIENT_CA_REF, AdminRole::SecurityAdmin)
        .await;
    stage
        .enroll(AUDITOR, CLIENT_CA_REF, AdminRole::Auditor)
        .await;
    let before = ledger(&stage.pool).await;
    let answers = stage
        .over_tls(AUDITOR, vec![toggle(), Request::get(INSTANCE_IDENTITY)])
        .await;
    assert_wire_error(
        &answers[0],
        &wire_error("forbidden"),
        "the auditor's toggle",
    );
    let identity = assert_ok(&answers[1], "the auditor's next read");
    assert_eq!(identity, json!({ "instance_id": INSTANCE_ID }));
    assert_unchanged(
        "the auditor's refused write",
        &before,
        &ledger(&stage.pool).await,
    );
    stage.finish().await;
}

/// A write on a connection that stays open across a change of the
/// credential's state is refused as a read is: `FIRST` reads the policy
/// (200) and the lever then revokes its credential, or disables its
/// binding; its next write on the open connection, like a new handshake's,
/// is the catalogue's `unauthenticated` (401) for the revoked credential,
/// and `forbidden` (403) for the disabled binding. The ledger taken right
/// after the lever is the ledger at the end: no refusal wrote anything.
#[tokio::test]
async fn a22_neg_a_write_after_the_credential_state_changes_on_an_open_connection_is_refused_over_tls()
 {
    for lever in ["revoked credential", "disabled binding"] {
        let stage = stage().await;
        stage
            .enroll(FIRST, CLIENT_CA_REF, AdminRole::SecurityAdmin)
            .await;
        let pool = stage.pool.clone();
        let revoke = lever == "revoked credential";
        let change = async move {
            if revoke {
                registry::test_support::revoke_admin_credential(
                    &pool,
                    &format!("crd_{FIRST}"),
                    at(2),
                )
                .await
                .unwrap();
            } else {
                let binding = registry::test_support::update_admin_role_binding(
                    &pool,
                    &format!("rb_{FIRST}"),
                    1,
                    &AdminRoleBindingChanges {
                        status: Status::Disabled,
                    },
                )
                .await
                .unwrap();
                assert_eq!(binding.status, Status::Disabled);
            }
            ledger(&pool).await
        };
        let (before, changed, after) = exchanges_across(
            stage.listener.address(),
            stage.config(FIRST),
            vec![Request::get(INSTANCE_SECURITY_POLICY)],
            change,
            vec![toggle()],
        )
        .await;
        let before = unwrap_all(before, 1, lever);
        assert_ok(&before[0], "the read before the lever");
        let open = unwrap_all(after, 1, lever);
        let fresh = stage.over_tls(FIRST, vec![toggle()]).await;
        let expected = if revoke {
            "unauthenticated"
        } else {
            "forbidden"
        };
        for (connection, answer) in [
            ("the open connection", &open[0]),
            ("a new handshake", &fresh[0]),
        ] {
            assert_wire_error(
                answer,
                &wire_error(expected),
                &format!("{lever}: the toggle on {connection}"),
            );
        }
        assert_unchanged(lever, &changed, &ledger(&stage.pool).await);
        stage.finish().await;
    }
}

/// A write body is bounded on its raw bytes (API-157: 64 KiB): the
/// well-formed toggle padded with trailing JSON whitespace to 64 KiB plus one
/// byte is the catalogue's `invalid_request` (400, not 413) and writes
/// nothing (the tables and the audit chain's head are as before), and the
/// same toggle padded to exactly 64 KiB is accepted: 202 with a pending
/// operation.
#[tokio::test]
async fn a22_neg_a_write_body_over_64_kib_is_400_invalid_request_and_one_at_64_kib_is_served_over_tls()
 {
    let stage = stage().await;
    stage
        .enroll(FIRST, CLIENT_CA_REF, AdminRole::SecurityAdmin)
        .await;
    let limit = 64 * 1024;
    let padded = |length: usize| {
        let mut body = TOGGLE_BODY.as_bytes().to_vec();
        body.resize(length, b' ');
        body
    };
    let before = ledger(&stage.pool).await;
    let over = stage.once(FIRST, toggle_with(padded(limit + 1))).await;
    assert_wire_error(&over, &wire_error("invalid_request"), "the 64 KiB + 1 body");
    assert_unchanged("the oversize body", &before, &ledger(&stage.pool).await);
    let at_limit = stage.once(FIRST, toggle_with(padded(limit))).await;
    assert_pending(&at_limit, &format!("adm_{FIRST}"), "the 64 KiB body");
    stage.finish().await;
}

/// The `Content-Type` rules of a write hold over TLS (API-157): a request
/// that names none, `text/plain`, `application/merge-patch+json`, two
/// `Content-Type` headers (both `application/json`) or a target with a
/// query component (an empty one included) is the catalogue's
/// `invalid_request` (400) with the tables and the audit chain's head as
/// before; the same well-formed toggle with one `Content-Type`
/// `Application/JSON; charset=utf-8` (the media type compared
/// case-insensitively, parameters allowed) is accepted: 202, and exactly
/// one operation is pending.
#[tokio::test]
async fn a22_neg_the_content_type_and_query_rules_of_a_write_hold_over_tls() {
    let stage = stage().await;
    stage
        .enroll(FIRST, CLIENT_CA_REF, AdminRole::SecurityAdmin)
        .await;
    let body = || TOGGLE_BODY.as_bytes().to_vec();
    let refused: Vec<(&str, Request)> = vec![
        (
            "no Content-Type",
            Request::patch(INSTANCE_SECURITY_POLICY, body()),
        ),
        (
            "text/plain",
            Request::patch(INSTANCE_SECURITY_POLICY, body()).header("Content-Type", "text/plain"),
        ),
        (
            "application/merge-patch+json",
            Request::patch(INSTANCE_SECURITY_POLICY, body())
                .header("Content-Type", "application/merge-patch+json"),
        ),
        (
            "two Content-Type headers",
            Request::patch(INSTANCE_SECURITY_POLICY, body())
                .header("Content-Type", "application/json")
                .header("Content-Type", "application/json"),
        ),
        (
            "a query component",
            Request::patch(&format!("{INSTANCE_SECURITY_POLICY}?x=1"), body())
                .header("Content-Type", "application/json"),
        ),
        (
            "an empty query component",
            Request::patch(&format!("{INSTANCE_SECURITY_POLICY}?"), body())
                .header("Content-Type", "application/json"),
        ),
    ];
    let before = ledger(&stage.pool).await;
    for (what, request) in refused {
        let answer = stage.once(FIRST, request).await;
        assert_wire_error(&answer, &wire_error("invalid_request"), what);
    }
    assert_unchanged("the refused writes", &before, &ledger(&stage.pool).await);
    let accepted = stage
        .once(
            FIRST,
            Request::patch(INSTANCE_SECURITY_POLICY, body())
                .header("Content-Type", "Application/JSON; charset=utf-8"),
        )
        .await;
    assert_pending(
        &accepted,
        &format!("adm_{FIRST}"),
        "Application/JSON; charset=utf-8",
    );
    let listed = stage.once(FIRST, Request::get(INSTANCE_OPERATIONS)).await;
    let listed = assert_ok(&listed, "the operation list");
    assert_eq!(listed["operations"].as_array().unwrap().len(), 1);
    stage.finish().await;
}
