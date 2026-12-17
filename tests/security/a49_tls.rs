//! A49 over the real admin listener: two of the cross-tenant tests of
//! [`super::a49_wire`] repeated over real mutual TLS, through the service's
//! serve entry point (`admin_http::AdminListener`, S7b-4), the two reads
//! that bear on tenancy: each reader reads its own tenant's operations, and
//! another tenant's path is the 403 of a tenant that does not exist
//! (tasks §8; T10.2; docs/proposals/s7-admin-listener.md, 7.5 step 6). The
//! wire tests hand the router an already-verified peer; here the peer is
//! the one the listener derives from the presented leaf, after the
//! handshake, the chain against the trust anchor bundle and the anchored
//! check of the credential's `trust_anchor_ref` (D5).
//!
//! **The fixture** ([`stage`]), one fresh database per test, the wire
//! tests' (`a49_wire`'s `fixture`, whose helpers are private to it, so the
//! rows are copied here: [`OPS`], [`plan`], [`READERS`]): the instance
//! bootstrapped with `adm_first`, the instance `security_admin`; tenants
//! `ten_a` and `ten_b`; `ten_a`'s two `trust_admin`s and `auditor` and
//! `ten_b`'s `trust_admin` and `auditor`, with the wire tests' operator,
//! credential and binding IDs; and the operations of [`OPS`], each after
//! its `administrative_operation.create` event (`wire_fixture::seed_operation`).
//! One thing differs: each operator's credential is the canonical identity
//! of a fixture leaf of its own ([`SEC_LEAF`], [`Reader::leaf`];
//! `harness::admin_tls::credential_identity`), not of `wire_fixture::key`,
//! under `deployment/operator-ca` ([`CLIENT_CA_REF`]) as the wire tests'
//! credentials are. That reference's one bundle ([`BUNDLES`]) holds every
//! CA those leaves chain to (`client_ca`, `client_ca_2`, `client_ca_rsa`,
//! `client_ca_p384` and `cross_root_a`, the root of `client_cross_leaf`,
//! which is presented with its intermediate `client_cross_ca`). The admin
//! listener of `security::tls_fixture` serves that database on
//! `127.0.0.1:0` from its own pool of [`SERVED_CONNECTIONS`] connections.
//!
//! **The comparison.** Every answer over TLS is compared with the answer
//! of the same request through the router with `oneshot` (the wire tests'
//! `get_with`, the verified peer the reader's leaf identity) by
//! [`same_answer_modulo_date`]: the status, the body bytes and the header
//! set, ignoring only `date`, which the server adds. Two TLS answers are
//! "the same" by the same comparison (each carries its own `date`). The
//! wire tests' content checks are kept on the TLS answers: a 200's
//! operations, each with its own ID, tenant, requester, kind and plan, and
//! a refusal checked against the wire error catalogue.
//!
//! The client is the blocking client of `harness::admin_tls`
//! (`tls_fixture::exchanges`), each reader's requests over one connection,
//! closed before the next; the listener is stopped and its task joined at
//! the end of each test (no sleep).
//!
//! **A49 partial: no claim.** Like the wire tests, these count for nothing
//! on A49's planned M1a stage until the registry says otherwise.

use std::collections::BTreeSet;

use axum::http::{StatusCode, header};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminRole, BootstrapRequest, JsonObject, NewTenant, Status, bootstrap_instance,
    },
};

use super::ledger::{assert_unchanged, ledger};
use super::tls_fixture::{
    CLIENT_CA_REF, MIN_SERVED_CONNECTIONS, ServedListener, enroll, exchanges, oneshot_router,
    same_answer_modulo_date,
};
use super::wire_fixture::{
    Answer, SeededOperation, assert_wire_error, at, get_with, seed_operation, wire_error,
};
use crate::harness::admin_tls::{
    Fixture as TlsFixture, Presentation, Request, client_config, credential_identity,
};

// ---------------------------------------------------------------------------
// Requests

/// The URI of a tenant's list, with `query` (empty for none).
fn list_uri(tenant: &str, query: &str) -> String {
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    format!("/admin/v1/tenants/{tenant}/operations{query}")
}

/// The URI of one operation on a tenant's path.
fn op_uri(tenant: &str, operation: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/operations/{operation}")
}

/// The URI of one operation on the instance path.
fn instance_op_uri(operation: &str) -> String {
    format!("/admin/v1/operations/{operation}")
}

// ---------------------------------------------------------------------------
// The fixture

/// One seeded operation.
struct Op {
    id: &'static str,
    tenant: Option<&'static str>,
    actor: &'static str,
    kind: &'static str,
}

/// The wire tests' seeded operations (`a49_wire`'s `OPS`), every one
/// pending and expiring a day after bootstrap, but `op_a9`:
///
/// - `op_i1`: an instance toggle by `adm_first`;
/// - `op_ix`: an instance row of a tenant kind, which no path shows;
/// - `op_a1`, `op_c1`: `ten_a`'s, by `adm_trust_a`; `op_c1` sorts after
///   `ten_b`'s IDs;
/// - `op_a2`: `ten_a`'s, by `adm_second_a`;
/// - `op_a9`: an `approve` of `op_a1` in `ten_a`, by `adm_first`, consumed
///   with no expiry (a kind outside the flow, which no path shows);
/// - `op_b1`, `op_b2`: `ten_b`'s, by `adm_trust_b`.
const OPS: [Op; 8] = [
    Op {
        id: "op_i1",
        tenant: None,
        actor: "adm_first",
        kind: "instance_security_policy_update",
    },
    Op {
        id: "op_ix",
        tenant: None,
        actor: "adm_first",
        kind: "trust_source_create",
    },
    Op {
        id: "op_a1",
        tenant: Some("ten_a"),
        actor: "adm_trust_a",
        kind: "trust_source_create",
    },
    Op {
        id: "op_a2",
        tenant: Some("ten_a"),
        actor: "adm_second_a",
        kind: "trust_keyset_version_create",
    },
    Op {
        id: "op_c1",
        tenant: Some("ten_a"),
        actor: "adm_trust_a",
        kind: "trust_source_update",
    },
    Op {
        id: "op_a9",
        tenant: Some("ten_a"),
        actor: "adm_first",
        kind: "approve",
    },
    Op {
        id: "op_b1",
        tenant: Some("ten_b"),
        actor: "adm_trust_b",
        kind: "trust_source_create",
    },
    Op {
        id: "op_b2",
        tenant: Some("ten_b"),
        actor: "adm_trust_b",
        kind: "trust_keyset_version_create",
    },
];

fn op(id: &str) -> &'static Op {
    OPS.iter()
        .find(|op| op.id == id)
        .unwrap_or_else(|| panic!("no operation {id}"))
}

/// The marker in the plan of every operation of `tenant` (`None`: the
/// instance).
fn plan_marker(tenant: Option<&str>) -> String {
    match tenant {
        Some(tenant) => format!("plan-of-{tenant}-only"),
        None => "plan-of-the-instance-only".to_owned(),
    }
}

/// The plan of `op`: its requester's credential and its tenant's marker.
fn plan(op: &Op) -> JsonObject {
    let Value::Object(plan) = json!({
        "requester_credential_id": op.actor.replace("adm_", "crd_"),
        "note": plan_marker(op.tenant),
    }) else {
        unreachable!()
    };
    plan
}

/// The instance ID [`stage`] bootstraps (`a49_wire`'s).
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a49e1";

/// The leaf of `adm_first`, the bootstrapped instance `security_admin`.
const SEC_LEAF: &str = "client_ed25519";

/// The trust anchors: one reference, the wire tests' credentials'
/// ([`CLIENT_CA_REF`]), whose bundle holds every CA the readers' leaves
/// chain to.
const BUNDLES: &[(&str, &[&str])] = &[(
    CLIENT_CA_REF,
    &[
        "client_ca",
        "client_ca_2",
        "client_ca_rsa",
        "client_ca_p384",
        "cross_root_a",
    ],
)];

/// The connections of the listener's pool.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);

/// What `leaf` presents: its certificate, and for `client_cross_leaf` its
/// intermediate `client_cross_ca` (under `cross_root_a`).
fn presented(leaf: &'static str) -> Presentation {
    match leaf {
        "client_cross_leaf" => Presentation::leaf(leaf).with_intermediate("client_cross_ca"),
        _ => Presentation::leaf(leaf),
    }
}

/// A tenant reader: who, its operator name (`adm_<name>`, `crd_<name>`,
/// `rb_<name>`, the wire tests' IDs), its role, its fixture leaf, its
/// tenant, the other tenant, and the open operations of its tenant it
/// reads, by ID byte-wise.
struct Reader {
    who: &'static str,
    name: &'static str,
    role: AdminRole,
    leaf: &'static str,
    tenant: &'static str,
    other: &'static str,
    reads: &'static [&'static str],
}

/// Every tenant reader of the fixture (`a49_wire`'s `READERS`), each with
/// a leaf of its own.
const READERS: [Reader; 5] = [
    Reader {
        who: "ten_a's trust_admin",
        name: "trust_a",
        role: AdminRole::TrustAdmin,
        leaf: "client_p256",
        tenant: "ten_a",
        other: "ten_b",
        reads: &["op_a1", "op_c1"],
    },
    Reader {
        who: "ten_a's second trust_admin",
        name: "second_a",
        role: AdminRole::TrustAdmin,
        leaf: "client_ca2_ed25519",
        tenant: "ten_a",
        other: "ten_b",
        reads: &["op_a2"],
    },
    Reader {
        who: "ten_a's auditor",
        name: "aud_a",
        role: AdminRole::Auditor,
        leaf: "client_rsa_ca_ed25519",
        tenant: "ten_a",
        other: "ten_b",
        reads: &["op_a1", "op_a2", "op_c1"],
    },
    Reader {
        who: "ten_b's trust_admin",
        name: "trust_b",
        role: AdminRole::TrustAdmin,
        leaf: "client_p384_ca_p256",
        tenant: "ten_b",
        other: "ten_a",
        reads: &["op_b1", "op_b2"],
    },
    Reader {
        who: "ten_b's auditor",
        name: "aud_b",
        role: AdminRole::Auditor,
        leaf: "client_cross_leaf",
        tenant: "ten_b",
        other: "ten_a",
        reads: &["op_b1", "op_b2"],
    },
];

/// The open operations of `tenant`'s path that a reader of every
/// operation there reads, by ID byte-wise.
fn all_of(tenant: &str) -> &'static [&'static str] {
    match tenant {
        "ten_a" => &["op_a1", "op_a2", "op_c1"],
        "ten_b" => &["op_b1", "op_b2"],
        other => panic!("no tenant {other}"),
    }
}

/// One test's database, the admin listener serving it, and the oneshot
/// router of the same state.
struct Stage {
    db: TestDb,
    pool: PgPool,
    /// The listener's own pool, so its requests and the test's oneshot and
    /// ledger reads do not wait on each other.
    served_pool: PgPool,
    listener: ServedListener,
    router: axum::Router,
    tls: TlsFixture,
    /// The catalogue's `Cache-Control`, for the 200s.
    cache_control: String,
}

/// The wire tests' fixture with the readers' leaves, and the listener (see
/// the module docs).
async fn stage() -> Stage {
    let tls = TlsFixture::load();
    // One leaf per operator, and no two with one identity.
    let leaves: Vec<&str> = std::iter::once(SEC_LEAF)
        .chain(READERS.iter().map(|reader| reader.leaf))
        .collect();
    let identities: BTreeSet<String> = leaves
        .iter()
        .map(|leaf| credential_identity(&tls, leaf))
        .collect();
    assert_eq!(identities.len(), leaves.len(), "{leaves:?}");

    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: &credential_identity(&tls, SEC_LEAF),
            trust_anchor_ref: CLIENT_CA_REF,
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x49; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: tenant.replace("ten_", "ns_"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for reader in &READERS {
        enroll(
            &pool,
            reader.name,
            &credential_identity(&tls, reader.leaf),
            CLIENT_CA_REF,
            Some((reader.role, Some(reader.tenant))),
        )
        .await;
    }
    for op in &OPS {
        seed_operation(
            &pool,
            &SeededOperation {
                id: op.id,
                tenant: op.tenant,
                actor: op.actor,
                kind: op.kind,
                plan: plan(op),
                approves: (op.kind == "approve").then_some("op_a1"),
            },
        )
        .await;
    }
    let served_pool = db.pool_with_max_connections(SERVED_CONNECTIONS).await;
    let listener = ServedListener::start(&served_pool, BUNDLES).await;
    let router = oneshot_router(&pool);
    Stage {
        db,
        pool,
        served_pool,
        listener,
        router,
        tls,
        cache_control: wire_error("not_found").cache_control,
    }
}

impl Stage {
    /// `GET` of each of `uris` over one TLS connection presenting `leaf`:
    /// the answers, each first checked to be the oneshot answer of the same
    /// request with `leaf`'s identity as the verified peer, modulo `date`.
    async fn gets(&self, leaf: &'static str, uris: &[String]) -> Vec<Answer> {
        let config = client_config(&self.tls, Some(&presented(leaf)));
        let requests = uris.iter().map(|uri| Request::get(uri)).collect();
        let results = exchanges(self.listener.address(), config, requests).await;
        assert_eq!(results.len(), uris.len(), "as {leaf}: {results:?}");
        let identity = credential_identity(&self.tls, leaf);
        let mut answers = Vec::with_capacity(uris.len());
        for (uri, result) in uris.iter().zip(results) {
            let answer = result.unwrap_or_else(|error| panic!("GET {uri} as {leaf}: {error:?}"));
            let oneshot = get_with(&self.router, Some(&identity), uri, &[]).await;
            same_answer_modulo_date(&answer, &oneshot)
                .unwrap_or_else(|diff| panic!("GET {uri} as {leaf}: TLS != oneshot:\n{diff}"));
            answers.push(answer);
        }
        answers
    }

    /// `answer` is a 200 JSON body with the catalogue's `Cache-Control`.
    #[track_caller]
    fn assert_ok(&self, answer: &Answer, what: &str) -> Value {
        assert_eq!(answer.status, StatusCode::OK, "{what}: {:?}", answer.body);
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        answer.json()
    }

    /// `answer` reads the operation `id`: 200, its own ID, tenant,
    /// requester, kind and plan.
    #[track_caller]
    fn assert_reads(&self, answer: &Answer, id: &str, what: &str) {
        let json = self.assert_ok(answer, what);
        assert_operation(&json, id, what);
    }

    /// `answer` lists exactly the operations `ids`, in that order, with no
    /// `next`.
    #[track_caller]
    fn assert_lists(&self, answer: &Answer, ids: &[&str], what: &str) {
        let json = self.assert_ok(answer, what);
        let operations = json["operations"].as_array().expect("operations");
        let listed: Vec<&str> = operations
            .iter()
            .map(|operation| operation["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, ids, "{what}");
        for operation in operations {
            assert_operation(operation, operation["id"].as_str().unwrap(), what);
        }
        assert_eq!(json["next"], Value::Null, "{what}: next");
    }

    /// Over TLS, `leaf` lists `list` (exactly `ids`) and reads each of
    /// `ids` at `uri_of(id)`, each answer the oneshot one.
    async fn assert_list_and_reads(
        &self,
        leaf: &'static str,
        who: &str,
        list: String,
        ids: &[&str],
        uri_of: impl Fn(&str) -> String,
    ) {
        let mut uris = vec![list];
        uris.extend(ids.iter().map(|id| uri_of(id)));
        let answers = self.gets(leaf, &uris).await;
        let what = |uri: &str| format!("{who} ({leaf}) GET {uri} over TLS");
        self.assert_lists(&answers[0], ids, &what(&uris[0]));
        for ((id, uri), answer) in ids.iter().zip(&uris[1..]).zip(&answers[1..]) {
            self.assert_reads(answer, id, &what(uri));
        }
    }

    async fn finish(self) {
        self.listener.stop().await;
        self.db.drop([self.pool, self.served_pool]).await;
    }
}

/// `json` is the seeded operation `id`, with its own tenant, requester,
/// kind and plan.
#[track_caller]
fn assert_operation(json: &Value, id: &str, what: &str) {
    let op = op(id);
    assert_eq!(json["id"], op.id, "{what}");
    assert_eq!(json["tenant_id"], json!(op.tenant), "{what}");
    assert_eq!(json["actor_id"], op.actor, "{what}");
    assert_eq!(json["kind"], op.kind, "{what}");
    assert_eq!(json["outcome"], "pending", "{what}");
    let shown: Value = serde_json::from_str(json["plan"].as_str().unwrap()).unwrap();
    assert_eq!(shown, Value::Object(plan(op)), "{what}: plan");
}

// ---------------------------------------------------------------------------
// The tests

/// Over TLS, every reader presenting its own leaf reads, single and
/// listed, exactly the operations the read rules give it on its tenant's
/// path, each with its own ID, tenant, requester, kind and plan; the
/// instance `security_admin` (`client_ed25519`) reads every open operation
/// of both tenants' paths and the instance's toggle. Every answer is the
/// oneshot answer of the same request modulo `date`.
#[tokio::test]
async fn a49_pos_each_reader_reads_its_own_tenants_operations_over_tls() {
    let stage = stage().await;
    for reader in &READERS {
        stage
            .assert_list_and_reads(
                reader.leaf,
                reader.who,
                list_uri(reader.tenant, ""),
                reader.reads,
                |id| op_uri(reader.tenant, id),
            )
            .await;
    }
    let who = "the instance security_admin";
    for tenant in ["ten_a", "ten_b"] {
        stage
            .assert_list_and_reads(SEC_LEAF, who, list_uri(tenant, ""), all_of(tenant), |id| {
                op_uri(tenant, id)
            })
            .await;
    }
    stage
        .assert_list_and_reads(
            SEC_LEAF,
            who,
            "/admin/v1/operations".to_owned(),
            &["op_i1"],
            instance_op_uri,
        )
        .await;
    stage.finish().await;
}

/// Over TLS, a tenant's reader on the other tenant's path gets one 403
/// `forbidden`, the very answer it gets on a tenant that does not exist
/// (status, body and header set, modulo `date`), and each the oneshot
/// answer of the same request: for the list (with and without a query)
/// and the single read of the other tenant's real operations, of its own
/// and of a missing one; and on unknown, case-variant, padded and
/// near-miss tenant IDs of both tenants. One 403 for every reader. Every
/// table and the audit chain's head are as before each reader's refusals
/// (the shared ledger). The controls: each reads its own path, and the
/// instance `security_admin` reads the other tenant's.
#[tokio::test]
async fn a49_neg_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist_over_tls() {
    let stage = stage().await;
    let forbidden = wire_error("forbidden");
    // Tenant IDs no row has (`a49_wire`'s): unknown ones, and case
    // variants, padded and near-miss forms of both tenants' IDs
    // (percent-encoded in the path; `%D0%B0` is the Cyrillic `а`, `%00` a
    // NUL no stored ID can hold).
    let not_tenants = [
        "ten_zzz",
        "ten_c",
        "ten_",
        "TEN_B",
        "Ten_b",
        "ten_B",
        "ten_b%20",
        "%20ten_b",
        "ten_b%09",
        "ten_bb",
        "ten_b%00",
        "TEN_A",
        "ten_A",
        "ten_a%20",
        "%20ten_a",
        "ten_%D0%B0",
    ];
    let mut first: Option<Answer> = None;
    for reader in &READERS {
        let what = |uri: &str| format!("{} ({}) GET {uri} over TLS", reader.who, reader.leaf);
        // The reference, first: an unknown tenant's list.
        let mut uris = vec![list_uri("ten_zzz", "")];
        let mut tenants = vec![reader.other];
        tenants.extend(not_tenants);
        // The other tenant's operations, the reader's own, the instance's
        // and a missing one.
        let mut ids = all_of(reader.other).to_vec();
        ids.extend(all_of(reader.tenant));
        ids.extend(["op_i1", "op_missing"]);
        for tenant in tenants {
            uris.extend([
                list_uri(tenant, ""),
                list_uri(tenant, "limit=1"),
                list_uri(tenant, "limit=500&after=op_a"),
            ]);
            uris.extend(ids.iter().map(|id| op_uri(tenant, id)));
        }
        assert!(uris.len() > 100, "{}", uris.len());

        let before = ledger(&stage.pool).await;
        let answers = stage.gets(reader.leaf, &uris).await;
        let after = ledger(&stage.pool).await;
        assert_unchanged(
            &format!("{}'s refusals over TLS", reader.who),
            &before,
            &after,
        );

        let reference = &answers[0];
        assert_wire_error(reference, &forbidden, &what(&uris[0]));
        // One 403 for every reader, too: it names no reader.
        let first = first.get_or_insert_with(|| reference.clone());
        same_answer_modulo_date(reference, first)
            .unwrap_or_else(|diff| panic!("{}: not the same 403:\n{diff}", reader.who));
        for (uri, answer) in uris.iter().zip(&answers).skip(1) {
            assert_wire_error(answer, &forbidden, &what(uri));
            same_answer_modulo_date(answer, reference)
                .unwrap_or_else(|diff| panic!("{}: not the 403 of no tenant:\n{diff}", what(uri)));
        }

        // The controls: the reader lists and reads its own path (each of
        // its operations, where the wire test reads the first); the
        // instance `security_admin` reads the other tenant's.
        stage
            .assert_list_and_reads(
                reader.leaf,
                reader.who,
                list_uri(reader.tenant, ""),
                reader.reads,
                |id| op_uri(reader.tenant, id),
            )
            .await;
        stage
            .assert_list_and_reads(
                SEC_LEAF,
                "the instance security_admin",
                list_uri(reader.other, ""),
                all_of(reader.other),
                |id| op_uri(reader.other, id),
            )
            .await;
    }
    stage.finish().await;
}
