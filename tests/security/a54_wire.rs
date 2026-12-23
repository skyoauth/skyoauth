//! A54 over the admin write routes: a `single_use` trust source of the three
//! A54 shapes, created or changed through the served trust source routes
//! (`POST /admin/v1/tenants/ten_a/trust-sources`, `PATCH
//! .../trust-sources/{source}`) by `ten_a`'s `trust_admin`, and approved on
//! the tenant's approve route (`POST
//! /admin/v1/tenants/ten_a/operations/{operation}/approve`) by a distinct
//! instance `security_admin`, where [`super::a54`] drives the registry
//! floor and the gated library writes those routes call. Each test runs on
//! two legs, as [`super::a05_wire`]'s do ([`Leg`]): the router in process
//! with an already-verified peer, and the real admin listener over mutual
//! TLS.
//!
//! **The rule** is [`super::a54`]'s (its header): projected and TokenReview
//! tokens are reusable by design, so `single_use` is refused for a
//! `kubernetes_token_review` source and for a `projected_service_account`
//! source on `oidc_discovery` or `uploaded_jwks` (the row's "even with local
//! keys"); the database's `trust_source_single_use_replay_check` refuses
//! it. On the wire that check is a code, not a name (the contract,
//! `docs/contracts/public-api.md`, the trust sources row: "The database's
//! own checks refuse only when the create applies: ... 400
//! `invalid_request` ...; a pending create checks none of them, and its
//! approve answers 409 `not_approvable`"; `admin_http`'s error table,
//! `Invariant Check` 400, and at the approve 409).
//!
//! **The fixture** is [`super::a05_wire`]'s: the stage of
//! [`super::a22_tls_write_refusals`] (one fresh database per test, its
//! router and its listener on one state; `ten_a`'s keyset `ks_a1`, the
//! enabled `oidc_discovery` entry `egr_x` of [`EGRESS_DESTINATION`]) with
//! `a05_wire`'s egress entries ([`seed_entries`]), among them the enabled
//! `token_review` entry of [`TOKEN_REVIEW`]. The shapes ([`Shape`]) are
//! `a05_wire`'s bodies made projected and reusable: the TokenReview source
//! on [`TOKEN_REVIEW`] (`k8s_body`, already `projected_service_account` and
//! `reusable`), and a `projected_service_account` source with
//! `stale_revocation_acknowledged` true (IR-151, as in `a54`) on
//! `oidc_discovery` (egr_x's destination) and on `uploaded_jwks` (`ks_a1`).
//! With the gate on ([`turn_gate_on`]), the instance's
//! `widening_second_approver` is turned on first through the router:
//! `adm_first` ([`SEC`]) requests the toggle and a second instance
//! `security_admin`, `adm_sec_b` (enrolled here with `wire_fixture::key`),
//! approves it. Every trust source approval is `adm_first`'s, who is not the
//! requester (`adm_trust_a`, [`TRUST_A`]).
//!
//! **What is asserted.** For each shape, in one stage:
//!
//! - **The create.** The acknowledged create with `single_use` is refused;
//!   then the same body with `reusable`, the one member changed, is
//!   accepted (the control and the row's positive): gate off, 201 applied,
//!   read back as answered at revision 1, changing only `trust_source` and
//!   the audit chain; gate on, 202 with a pending `trust_source_create`
//!   that changes no source, then 200 applied by `adm_first`, read back so,
//!   the operation then `applied`.
//! - **The change.** On that stored `reusable` source, three acknowledged
//!   full replaces are refused: `replay_mode` `single_use` alone, with a
//!   rename, and with a disable (a disable with another change is no
//!   disable-only update). Then the rename with `reusable`, which differs
//!   from the second refusal in `replay_mode` alone, is accepted at revision
//!   2 (gate off 200 applied; gate on 202 pending at the stored revision,
//!   then approved).
//!
//! A refusal with the gate off is 400 `invalid_request`, the catalogue's
//! error (status, `Content-Type`, `Cache-Control`, body bytes;
//! `wire_fixture`'s `assert_wire_error`), writing nothing: the shared
//! ledger (every table and the audit chain's head, `security::ledger`) and
//! the route's read (the sources, or the changed source) are as before
//! (`a05_wire`'s `assert_refused`). With the gate on, the refusal is at the
//! approval ([`refused_at_the_approval`]), as the contract and D27 have it
//! (the request pre-validates only the plainly typed checks; the replay
//! check stays approve-time): 202 with a pending operation of the write's
//! kind by `adm_trust_a`, whose plan is this `single_use` write (an update's
//! at the stored revision, its `changed` exactly the submitted members at
//! their values; that request adds one operation and one audit event, and
//! changes no source), then the
//! approve 409 `not_approvable`, which writes nothing (no audit event; the
//! operation, read back, is the 202's, still pending: neither consumed nor
//! revoked, D14), the sources' read unchanged throughout. A refusal moved to
//! the request would be a contract change and fails here, where
//! [`super::a54`]'s library test accepts either.
//!
//! A refusal is guarded against other causes: each is sent by the
//! credential, on the route, that its control is then accepted with, no
//! write applied in between, and the code is compared exactly, so a 401,
//! 403, 404, 409 `conflict` or 422 fails. A create's control is the same
//! body but `reusable`. The three changes share one control, the rename
//! with `reusable`: it differs from the refused rename in `replay_mode`
//! alone; the change of `replay_mode` alone and the one with a disable
//! have no control of their own.
//!
//! **Not covered.** The registry's reasons (the wire carries codes only:
//! one 400 `invalid_request`, or one 409 `not_approvable`, is any check the
//! database refuses; [`super::a54`] pins `trust_source_single_use_replay_check`
//! by name). A disabled `single_use` create, and a TokenReview source with
//! another profile, which [`super::a54`] covers on the registry floor. The
//! import path (T10.5), renewal (A54's M2 stage), the second approver's own
//! refusals (the A48 and service tests), the short disable (no replay mode
//! in its body) and the operator client (`skyoauth-operator`).
//!
//! **A54 partial: no claim.** Registered (by the test session) on A54's
//! planned M1a stage, with `a54`'s, these count for nothing until it says
//! otherwise.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{INSTANCE_APPROVE, INSTANCE_SECURITY_POLICY, TENANT_APPROVE, TENANT_OPERATION},
    persistence::registry::AdminRole,
};

use super::a05_wire::{
    Leg, TOKEN_REVIEW, assert_refused, k8s_body, oidc_body, refusal, rows, seed_entries,
    source_applied, source_change, source_create, source_uri, sources_uri,
};
use super::a22_tls_write_refusals::{Case, EGRESS_DESTINATION, SEC, Stage, TRUST_A, stage};
use super::a22_tls_writes::{assert_pending, assert_pending_of};
use super::ledger::{Ledger, assert_unchanged, changed_tables, ledger};
use super::tls_fixture::{CLIENT_CA_REF, enroll};
use super::wire_fixture::{Answer, assert_wire_error, get_with, key, wire_error, write_with};

// ---------------------------------------------------------------------------
// The shapes

/// The three A54 source shapes, each a source whose tokens are reused by
/// design ([`super::a54`]'s).
#[derive(Debug, Clone, Copy)]
enum Shape {
    /// `kubernetes_token_review` on the enabled `token_review` entry.
    TokenReview,
    /// `projected_service_account` on `oidc_discovery` (egr_x's
    /// destination): local keys from a discovery document.
    ProjectedOidc,
    /// `projected_service_account` on `uploaded_jwks` (`ten_a`'s `ks_a1`):
    /// local keys from a tenant-owned keyset.
    ProjectedJwks,
}

const SHAPES: [Shape; 3] = [
    Shape::TokenReview,
    Shape::ProjectedOidc,
    Shape::ProjectedJwks,
];

impl Shape {
    fn label(self) -> &'static str {
        match self {
            Self::TokenReview => "token-review",
            Self::ProjectedOidc => "projected-oidc",
            Self::ProjectedJwks => "projected-jwks",
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::TokenReview => "kubernetes_token_review",
            Self::ProjectedOidc => "oidc_discovery",
            Self::ProjectedJwks => "uploaded_jwks",
        }
    }

    /// The acknowledged create of an enabled, `reusable`,
    /// `projected_service_account` source of this shape named
    /// `a54-<label>`.
    fn reusable(self) -> Value {
        let name = format!("a54-{}", self.label());
        let mut body = match self {
            Self::TokenReview => k8s_body(&name, TOKEN_REVIEW),
            Self::ProjectedOidc | Self::ProjectedJwks => {
                let mut body = oidc_body(&name, EGRESS_DESTINATION);
                body["assertion_profile"] = json!("projected_service_account");
                body["stale_revocation_acknowledged"] = json!(true);
                body
            }
        };
        if let Self::ProjectedJwks = self {
            body["kind"] = json!("uploaded_jwks");
            body["discovery_url"] = Value::Null;
            body["jwks_keyset_id"] = json!("ks_a1");
        }
        body["replay_mode"] = json!("reusable");
        assert_eq!(body["kind"], self.kind(), "{self:?}");
        assert_eq!(body["assertion_profile"], "projected_service_account");
        assert_eq!(body["status"], "enabled", "{self:?}");
        assert_eq!(body["acknowledge_widening"], true, "{self:?}");
        body
    }
}

/// `body` with `replay_mode` `mode`, and no other member changed.
fn with_replay(body: &Value, mode: &str) -> Value {
    let mut body = body.clone();
    body["replay_mode"] = json!(mode);
    body
}

/// The refused changes of a stored `reusable` source, each a full replace
/// with `single_use`: alone (the stored row is its pair), with
/// [`renamed`]'s rename (the control's pair), and with a disable.
fn single_use_changes(stored: &Value) -> [(&'static str, Vec<(&'static str, Value)>); 3] {
    let single_use = ("replay_mode", json!("single_use"));
    [
        ("single_use alone", vec![single_use.clone()]),
        ("single_use with a rename", renamed(stored, "single_use")),
        (
            "single_use with a disable",
            vec![single_use, ("status", json!("disabled"))],
        ),
    ]
}

/// The rename of `stored` with `replay_mode` `mode`: the control's change
/// with `reusable`, its paired refusal's with `single_use`.
fn renamed(stored: &Value, mode: &str) -> Vec<(&'static str, Value)> {
    let name = format!("{}-renamed", stored["name"].as_str().unwrap());
    vec![("name", json!(name)), ("replay_mode", json!(mode))]
}

/// `object` is a `reusable` source of `shape` at `revision`.
#[track_caller]
fn assert_reusable(object: &Value, shape: Shape, revision: i64, what: &str) {
    assert_eq!(object["tenant_id"], "ten_a", "{what}: {object}");
    assert_eq!(object["kind"], shape.kind(), "{what}: {object}");
    assert_eq!(
        object["assertion_profile"], "projected_service_account",
        "{what}: {object}"
    );
    assert_eq!(object["replay_mode"], "reusable", "{what}: {object}");
    assert_eq!(object["status"], "enabled", "{what}: {object}");
    assert_eq!(object["revision"], revision, "{what}: {object}");
}

// ---------------------------------------------------------------------------
// The gate off

async fn gate_off(leg: Leg) {
    let stage = stage(None).await;
    seed_entries(&stage).await;
    for shape in SHAPES {
        let reusable = shape.reusable();
        let what = format!("{shape:?}: the single_use create");
        let case = source_create(&with_replay(&reusable, "single_use"));
        let refused = refusal(what, case, "invalid_request");
        assert_refused(&stage, leg, TRUST_A, &refused, &sources_uri()).await;

        let what = format!("{shape:?}: the reusable create");
        let created = (StatusCode::CREATED, 1);
        let stored = source_applied(&stage, leg, &source_create(&reusable), created, &what).await;
        assert_eq!(stored["name"], reusable["name"], "{what}");
        assert_reusable(&stored, shape, 1, &what);

        let read = source_uri(stored["id"].as_str().unwrap());
        for (change, changes) in single_use_changes(&stored) {
            let what = format!("{shape:?}: the change to {change}");
            let case = source_change(&stored, &changes, true);
            let refused = refusal(what, case, "invalid_request");
            assert_refused(&stage, leg, TRUST_A, &refused, &read).await;
        }

        let what = format!("{shape:?}: the reusable rename");
        let case = source_change(&stored, &renamed(&stored, "reusable"), true);
        let changed = source_applied(&stage, leg, &case, (StatusCode::OK, 0), &what).await;
        assert_eq!(changed["id"], stored["id"], "{what}");
        assert_eq!(changed["name"], renamed(&stored, "reusable")[0].1, "{what}");
        assert_reusable(&changed, shape, 2, &what);
    }
    stage.finish().await;
}

/// With `widening_second_approver` off, over the router: for each shape (a
/// `kubernetes_token_review` source, and a `projected_service_account`
/// source on `oidc_discovery` and on `uploaded_jwks`), the acknowledged
/// create with `single_use` is 400 `invalid_request` and writes nothing,
/// and the same body `reusable` is then 201 applied; on that stored source,
/// a full replace with `single_use` (alone, with a rename, with a disable)
/// is 400 `invalid_request` and writes nothing, and the rename `reusable`
/// is then 200 applied at revision 2.
#[tokio::test]
async fn a54_neg_single_use_source_write_is_refused_over_the_router() {
    gate_off(Leg::Router).await;
}

/// [`a54_neg_single_use_source_write_is_refused_over_the_router`] over
/// mutual TLS.
#[tokio::test]
async fn a54_neg_single_use_source_write_is_refused_over_tls() {
    gate_off(Leg::Tls).await;
}

// ---------------------------------------------------------------------------
// The gate on

/// The key of `adm_sec_b`, the second instance `security_admin`, who
/// approves the toggle only.
const SEC_B: u8 = 0x54;

/// `case` with the verified peer `peer`, through the stage's router.
async fn through_the_router(stage: &Stage, peer: &str, case: &Case) -> Answer {
    write_with(
        &stage.router,
        Some(peer),
        &case.method,
        &case.uri,
        &case.body,
        &[],
    )
    .await
}

/// The approve of `operation` (an operation object as the reads return it)
/// on `route`, echoing its digest and revision.
fn approve_case(route: &'static str, operation: &Value) -> Case {
    let id = operation["id"].as_str().unwrap();
    Case {
        method: Method::POST,
        route,
        uri: route
            .replace("{tenant}", "ten_a")
            .replace("{operation}", id),
        body: json!({
            "request_digest": operation["request_digest"],
            "expected_revision": operation["expected_revision"],
        })
        .to_string(),
    }
}

/// `widening_second_approver` turned on through the router: `adm_sec_b` is
/// enrolled as a second instance `security_admin`, `adm_first` requests the
/// toggle (202 pending) and `adm_sec_b` approves it (200 applied); the
/// policy then reads with the gate on.
async fn turn_gate_on(stage: &Stage) {
    let sec_b = key(SEC_B);
    let instance = Some((AdminRole::SecurityAdmin, None));
    enroll(&stage.pool, "sec_b", &sec_b, CLIENT_CA_REF, instance).await;
    let toggle = Case {
        method: Method::PATCH,
        route: INSTANCE_SECURITY_POLICY,
        uri: INSTANCE_SECURITY_POLICY.to_owned(),
        body: json!({"widening_second_approver": true, "expected_revision": 1}).to_string(),
    };
    let pending = through_the_router(stage, &stage.identity(SEC), &toggle).await;
    let operation = assert_pending(&pending, "adm_first", "the toggle");
    let approved =
        through_the_router(stage, &sec_b, &approve_case(INSTANCE_APPROVE, &operation)).await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the toggle's approval: {:?}",
        approved.body
    );
    let policy = get_with(
        &stage.router,
        Some(&stage.identity(SEC)),
        INSTANCE_SECURITY_POLICY,
        &[],
    )
    .await;
    assert_eq!(policy.status, StatusCode::OK, "{:?}", policy.body);
    let policy = policy.json();
    assert_eq!(policy["widening_second_approver"], true, "{policy}");
    assert_eq!(policy["single_actor_mode"], false, "{policy}");
}

/// `answer` is the 202 of a gated trust source write of `kind` by
/// `adm_trust_a` in `ten_a`. The pending operation is returned.
#[track_caller]
fn assert_source_pending(answer: &Answer, kind: &str, what: &str) -> Value {
    assert_pending_of(answer, kind, Some("ten_a"), "adm_trust_a", what)
}

/// The operation `id` of `ten_a` as `adm_first` reads it over `leg`.
async fn operation_read(stage: &Stage, leg: Leg, id: &str) -> Value {
    let uri = TENANT_OPERATION
        .replace("{tenant}", "ten_a")
        .replace("{operation}", id);
    leg.read(stage, SEC, &uri).await
}

/// The tables a pending request writes: the operation and its audit event.
const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// From `before` to `after` one request went pending: it changed only the
/// [`REQUESTED`] tables, added one operation and one audit event, and moved
/// the chain by one.
#[track_caller]
fn assert_requested(before: &Ledger, after: &Ledger, what: &str) {
    assert_eq!(changed_tables(before, after), REQUESTED, "{what}");
    for table in ["administrative_operation", "audit_event"] {
        assert_eq!(
            rows(after, table),
            rows(before, table) + 1,
            "{what}: {table}"
        );
    }
    assert_eq!(after.head, before.head + 1, "{what}: the audit chain");
}

/// `adm_trust_a`'s `case` over `leg`, the gate on, goes pending as `kind`
/// (writing only the operation and its event, and no source: `read` answers
/// as before), and `adm_first`'s approve then applies it: 200
/// `{"result":"applied","operation_id":...,"object":...}`, the approval
/// changing exactly the source, the operations and the audit chain, the
/// object read back as answered and the operation then `applied`. Returns
/// the pending operation and the object.
async fn approved(
    stage: &Stage,
    leg: Leg,
    case: &Case,
    (kind, read): (&str, &str),
    what: &str,
) -> (Value, Value) {
    let what = format!("{what} ({leg:?})");
    let read_before = leg.read(stage, TRUST_A, read).await;
    let before = ledger(&stage.pool).await;
    let operation = assert_source_pending(&leg.send(stage, TRUST_A, case).await, kind, &what);
    let requested = ledger(&stage.pool).await;
    assert_requested(&before, &requested, &what);
    assert_eq!(
        leg.read(stage, TRUST_A, read).await,
        read_before,
        "{what}: pending"
    );

    let answer = leg
        .send(stage, SEC, &approve_case(TENANT_APPROVE, &operation))
        .await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "{what}: the approval: {:?}",
        answer.body
    );
    let json = answer.json();
    let members: Vec<&String> = json.as_object().unwrap().keys().collect();
    assert_eq!(
        members,
        ["object", "operation_id", "result"],
        "{what}: {json}"
    );
    assert_eq!(json["result"], "applied", "{what}");
    assert_eq!(json["operation_id"], operation["id"], "{what}");
    let mut expected = vec!["trust_source"];
    expected.extend(REQUESTED);
    expected.sort_unstable();
    let applied = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&requested, &applied), expected, "{what}");
    let object = json["object"].clone();
    let id = object["id"].as_str().unwrap();
    assert_eq!(
        leg.read(stage, TRUST_A, &source_uri(id)).await,
        object,
        "{what}: read back"
    );
    let id = operation["id"].as_str().unwrap();
    let after = operation_read(stage, leg, id).await;
    assert_eq!(after["outcome"], "applied", "{what}: {after}");
    (operation, object)
}

/// What a refused gated write is of: the create of a source of this body,
/// or these changes of this stored source.
#[derive(Debug, Clone, Copy)]
enum Write<'a> {
    Create(&'a Value),
    Update(&'a Value, &'a [(&'static str, Value)]),
}

/// The pending `operation` is the `single_use` `write` itself, so that its
/// approve's 409 is not a stale revision or another queued write: its plan
/// holds `single_use`, and names the create's source, or the changed source
/// at its stored revision with exactly the submitted members as `changed`,
/// each at its submitted value.
#[track_caller]
fn assert_plans_single_use(operation: &Value, write: Write<'_>, what: &str) {
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    assert_eq!(plan["replay_mode"], "single_use", "{what}: {plan}");
    match write {
        Write::Create(body) => {
            assert_eq!(plan["tenant_id"], "ten_a", "{what}: {plan}");
            assert_eq!(plan["name"], body["name"], "{what}: {plan}");
        }
        Write::Update(stored, changes) => {
            assert_eq!(plan["source_id"], stored["id"], "{what}: {plan}");
            let mut changed: Vec<&str> = changes.iter().map(|(member, _)| *member).collect();
            changed.sort_unstable();
            assert_eq!(plan["changed"], json!(changed), "{what}: {plan}");
            for (member, value) in changes {
                assert_eq!(&plan[*member], value, "{what}: {member}: {plan}");
            }
            assert_eq!(
                operation["expected_revision"], stored["revision"],
                "{what}: the operation is at the stored revision"
            );
        }
    }
}

/// `adm_trust_a`'s `single_use` `case` over `leg`, the gate on, goes pending
/// (writing only the operation and its event, and no source), and
/// `adm_first`'s approve is 409 `not_approvable`: the ledger is as the
/// request left it and the operation reads back exactly as the 202 showed
/// it, still pending. `read`, the route's read, answers as before
/// throughout.
async fn refused_at_the_approval(
    stage: &Stage,
    leg: Leg,
    case: &Case,
    (write, read): (Write<'_>, &str),
    what: &str,
) {
    let what = format!("{what} ({leg:?})");
    let kind = match write {
        Write::Create(_) => "trust_source_create",
        Write::Update(..) => "trust_source_update",
    };
    let read_before = leg.read(stage, TRUST_A, read).await;
    let before = ledger(&stage.pool).await;
    let operation = assert_source_pending(&leg.send(stage, TRUST_A, case).await, kind, &what);
    assert_plans_single_use(&operation, write, &what);
    let requested = ledger(&stage.pool).await;
    assert_requested(&before, &requested, &what);
    assert_eq!(
        leg.read(stage, TRUST_A, read).await,
        read_before,
        "{what}: pending"
    );

    let refused = leg
        .send(stage, SEC, &approve_case(TENANT_APPROVE, &operation))
        .await;
    let approval = format!("{what}: the approval");
    assert_wire_error(&refused, &wire_error("not_approvable"), &approval);
    assert_unchanged(&approval, &requested, &ledger(&stage.pool).await);
    let id = operation["id"].as_str().unwrap();
    assert_eq!(
        operation_read(stage, leg, id).await,
        operation,
        "{approval}: the operation is still pending"
    );
    assert_eq!(
        leg.read(stage, TRUST_A, read).await,
        read_before,
        "{what}: the read after it"
    );
}

async fn gate_on(leg: Leg) {
    let stage = stage(None).await;
    seed_entries(&stage).await;
    turn_gate_on(&stage).await;
    let creates = sources_uri();
    for shape in SHAPES {
        let reusable = shape.reusable();
        let what = format!("{shape:?}: the single_use create");
        let case = source_create(&with_replay(&reusable, "single_use"));
        let single_use = (Write::Create(&reusable), creates.as_str());
        refused_at_the_approval(&stage, leg, &case, single_use, &what).await;

        let what = format!("{shape:?}: the reusable create");
        let case = source_create(&reusable);
        let (_, stored) =
            approved(&stage, leg, &case, ("trust_source_create", &creates), &what).await;
        assert_eq!(stored["name"], reusable["name"], "{what}");
        assert_reusable(&stored, shape, 1, &what);

        let read = source_uri(stored["id"].as_str().unwrap());
        let update = ("trust_source_update", read.as_str());
        for (change, changes) in single_use_changes(&stored) {
            let what = format!("{shape:?}: the change to {change}");
            let case = source_change(&stored, &changes, true);
            let single_use = (Write::Update(&stored, &changes), read.as_str());
            refused_at_the_approval(&stage, leg, &case, single_use, &what).await;
        }

        let what = format!("{shape:?}: the reusable rename");
        let case = source_change(&stored, &renamed(&stored, "reusable"), true);
        let (operation, changed) = approved(&stage, leg, &case, update, &what).await;
        assert_eq!(
            operation["expected_revision"], stored["revision"],
            "{what}: the operation is at the stored revision"
        );
        assert_eq!(changed["id"], stored["id"], "{what}");
        assert_eq!(changed["name"], renamed(&stored, "reusable")[0].1, "{what}");
        assert_reusable(&changed, shape, 2, &what);
    }
    stage.finish().await;
}

/// With `widening_second_approver` on, over the router: for each shape, the
/// acknowledged `single_use` create, and on a stored `reusable` source the
/// full replace with `single_use` (alone, with a rename, with a disable),
/// go pending (202) and are refused at the approval by a distinct instance
/// `security_admin` (409 `not_approvable`, the operation left pending), the
/// approve writing nothing and consuming no operation; the same create
/// `reusable`, and the rename `reusable`, go pending and are applied by that
/// approval (the rename at revision 2).
#[tokio::test]
async fn a54_neg_single_use_source_write_is_refused_through_the_second_approver_over_the_router() {
    gate_on(Leg::Router).await;
}

/// [`a54_neg_single_use_source_write_is_refused_through_the_second_approver_over_the_router`]
/// over mutual TLS.
#[tokio::test]
async fn a54_neg_single_use_source_write_is_refused_through_the_second_approver_over_tls() {
    gate_on(Leg::Tls).await;
}
