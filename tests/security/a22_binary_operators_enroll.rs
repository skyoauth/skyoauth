//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: enrollment and credential add of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 5d, enrollment and
//! credential add, as built"), `remote operators enroll` and `remote
//! credentials add`, and the approve of their pending operations
//! (`operator_enroll`, `operator_credential_add`) with `remote operations
//! approve`, run as a process over real mutual TLS on the stage of
//! [`super::a22_binary_operators`], answered by the service's `POST`
//! routes (`service/src/admin_http/operators.rs`, `enroll` and
//! `add_credential`). The operator's own tests (`operator/tests/cli/
//! remote_enroll_writes.rs`) answer scripted bytes; the "S9b closing" row
//! of the tasks names this real-listener test as held by no other row.
//!
//! **The keys** are the DER `SubjectPublicKeyInfo` of fixture leaves
//! (`_tls/tls.test-key.json`), each written to a `--public-key` file of a
//! private directory: `client_p256`'s (P-256, under `client_ca`, which the
//! listener trusts under `CLIENT_CA_REF`), so the enrolled credential can
//! be shown to authenticate; `client_rsa_ca_ed25519`'s (Ed25519) for an
//! add; `client_p384`'s (P-384), a key the service does not accept (its
//! credentials take Ed25519 and P-256 alone, `key_algorithm`,
//! `service/migrations/0005_operator.sql`). The public identity each
//! credential must carry is the service's derivation of the key
//! (`spki-sha256:` and its SHA-256, the proposal's "The public identity the
//! credential must carry").
//!
//! **What is asserted.** An applied write's `--json` output is the answer
//! as the listener then serves its rows: an enrollment
//! `{"operator":<operator>,"credential":<credential>}` (`EnrolledObject`),
//! a credential add the credential, with `"result":"applied"`; a pending
//! one is the pending lines of the operation `SECOND` then reads, its plan
//! holding the key as sent (`public_key_der`, the body's unpadded
//! base64url, recomputed here) and the reference; an approve prints the
//! object as served. Every refusal is exit 1 with the service's code and
//! the proposal's hint (`widening_not_acknowledged`, `conflict`; the texts
//! are the binary's, `cmd_remote_status.rs`), the ledger unchanged, each
//! with a positive control.
//!
//! **A22 partial: no claim.** Like the other A22 tests, these are
//! registered on A22's planned M1a stage and count for nothing until it
//! says otherwise.

use std::fs;

use serde_json::{Value, json};
use skyoauth_service::{admin_http::INSTANCE_OPERATION, persistence::registry};

use super::{
    a22_binary::{Run, refused},
    a22_binary_operators::{
        Admins, CREDENTIAL_MEMBERS, FIRST, WIDENING_HINT, admins, assert_approved, credential_uri,
        operator, operator_uri, plan, printed, refused_with, with_result,
    },
    a22_binary_writes::{approve, base64url, refusal, review, workstation},
    ledger::{assert_unchanged, changed_tables, ledger},
    tls_fixture::{CLIENT_CA_REF, PrivateDir},
};
use crate::harness::admin_tls::{credential_identity, spki};

/// The leaf whose key is enrolled.
const ENROLLED: &str = "client_p256";
/// The leaf whose key is added.
const ADDED: &str = "client_rsa_ca_ed25519";
/// The leaf of a key the service does not accept (P-384).
const REFUSED: &str = "client_p384";

/// The hint of an enrollment or a credential add refused `conflict`.
const CONFLICT_HINT: &str = "a credential of this key exists already, revoked or not (a key's \
                             public_identity is unique); if an earlier attempt may have \
                             committed, find it (remote credentials list and get)";

/// The tables a pending request changes: its operation and its audit event.
const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// The `--public-key` files, one per leaf, as DER.
struct Keys {
    dir: PrivateDir,
}

impl Keys {
    fn new() -> Self {
        Self {
            dir: PrivateDir::new(),
        }
    }

    /// The path of a file holding `leaf`'s key's DER.
    fn file(&self, admins: &Admins, leaf: &str) -> String {
        let path = self.dir.file(&format!("{leaf}.der"), "");
        fs::write(&path, spki(&admins.stage.tls, leaf).as_ref()).unwrap();
        path.to_str().unwrap().to_owned()
    }
}

/// The flags of an enrollment of the key in `file`, then `more`.
fn enrollment<'a>(file: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec!["--public-key", file, "--trust-anchor-ref", CLIENT_CA_REF];
    flags.extend(more);
    flags
}

/// The flags of an add of the key in `file` to `operator`, then `more`.
fn addition<'a>(operator: &'a str, file: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec!["--operator", operator];
    flags.extend(enrollment(file, more));
    flags
}

/// The enrollment's object as the listener serves its two rows:
/// `{"operator":...,"credential":...}`.
async fn enrolled(admins: &Admins, operator: &str, credential: &str) -> String {
    let operator_body = admins.raw(&operator_uri(operator)).await;
    let credential_body = admins.raw(&credential_uri(operator, credential)).await;
    format!(r#"{{"operator":{operator_body},"credential":{credential_body}}}"#)
}

/// `credential` is an enabled, unrevoked credential of `operator` for the
/// key of `leaf` under `CLIENT_CA_REF`.
#[track_caller]
fn of_key(credential: &Value, operator: &str, leaf: &str, admins: &Admins) {
    let identity = credential_identity(&admins.stage.tls, leaf);
    assert_eq!(
        json!([
            credential["admin_id"],
            credential["public_identity"],
            credential["trust_anchor_ref"],
            credential["status"],
            credential["revoked_at"]
        ]),
        json!([operator, identity, CLIENT_CA_REF, "enabled", null]),
        "{credential}"
    );
}

/// With the gate off, both writes apply at once. An enrollment without
/// `--acknowledge-widening` is exit 1 `widening_not_acknowledged` with the
/// widening hint (public-api: "an enrollment or credential add without the
/// acknowledgement is 422 `widening_not_acknowledged`, gate on or off"),
/// the ledger unchanged. Acknowledged, it is 201: `--json` prints the
/// enrollment as the listener serves its rows, the operator enabled, its
/// credential of the key; the identity, credential and audit tables change.
/// The same key again is 409 `conflict` with its hint, the ledger
/// unchanged. The credential authenticates: once `FIRST` binds the new
/// operator as an instance `security_admin` (exit 0), `client_p256`'s own
/// binary reads the operator (exit 0, as served). Then an add to the
/// disabled operator `adm_off` (public-api: "the operator may be
/// disabled"), text: the credential's lines as served and `result:
/// applied`, the credential and audit tables changed.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_enrolls_an_operator_and_adds_a_credential_at_once() {
    let admins = admins().await;
    let stage = &admins.stage;
    let keys = Keys::new();
    let key = keys.file(&admins, ENROLLED);
    let enroll = ["operators", "enroll"];
    let before = ledger(&stage.pool).await;
    let run = admins.first.run(&enroll, &enrollment(&key, &[]));
    assert_eq!(
        run,
        refused_with(
            "operators enroll",
            "widening_not_acknowledged",
            WIDENING_HINT
        )
    );
    assert_unchanged(
        "the unacknowledged enrollment",
        &before,
        &ledger(&stage.pool).await,
    );

    let ack = ["--acknowledge-widening", "--json"];
    let run = admins.first.run(&enroll, &enrollment(&key, &ack));
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let shown: Value = serde_json::from_str(&run.stdout).unwrap();
    let id = shown["operator"]["id"].as_str().unwrap().to_owned();
    let credential = shown["credential"]["id"].as_str().unwrap().to_owned();
    let object = enrolled(&admins, &id, &credential).await;
    assert_eq!(run.stdout, with_result(&object, "applied"));
    let object: Value = serde_json::from_str(&object).unwrap();
    assert_eq!(object["operator"]["status"], "enabled", "{object}");
    of_key(&object["credential"], &id, ENROLLED, &admins);
    let applied = ledger(&stage.pool).await;
    assert_eq!(
        changed_tables(&before, &applied),
        [
            "admin_credential",
            "admin_identity",
            "audit_chain_head",
            "audit_event"
        ]
    );
    let run = admins.first.run(&enroll, &enrollment(&key, &ack));
    assert_eq!(
        run,
        refused_with("operators enroll", "conflict", CONFLICT_HINT)
    );
    assert_unchanged(
        "the repeated enrollment",
        &applied,
        &ledger(&stage.pool).await,
    );

    let run = admins.first.run(
        &["operator-roles", "create"],
        &[
            "--operator",
            &id,
            "--role",
            "security_admin",
            "--acknowledge-widening",
        ],
    );
    assert_eq!(run.code, 0, "{run:?}");
    let run =
        workstation(stage, ENROLLED).run(&["operators", "get"], &["--operator", &id, "--json"]);
    let body = admins.raw(&operator_uri(&id)).await;
    assert_eq!((run.code, run.stdout), (0, with_result(&body, "ok")));

    operator(stage, "adm_off", 1).await;
    registry::test_support::disable_admin_identity(&stage.pool, "adm_off")
        .await
        .unwrap();
    let added = keys.file(&admins, ADDED);
    let before = ledger(&stage.pool).await;
    let flags = addition("adm_off", &added, &["--acknowledge-widening"]);
    let run = admins.first.run(&["credentials", "add"], &flags);
    let credential: String = run
        .stdout
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("id: "))
        .and_then(|id| serde_json::from_str(id).ok())
        .unwrap_or_else(|| panic!("{run:?}"));
    let body = admins.raw(&credential_uri("adm_off", &credential)).await;
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: printed(&body, &CREDENTIAL_MEMBERS, "applied"),
            stderr: String::new(),
        }
    );
    of_key(
        &serde_json::from_str(&body).unwrap(),
        "adm_off",
        ADDED,
        &admins,
    );
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        ["admin_credential", "audit_chain_head", "audit_event"]
    );
    admins.finish().await;
}

/// The service's refusals of a credential add reach the operator as the
/// proposal documents them, each exit 1, nothing on standard output, the
/// ledger unchanged: an add without `--acknowledge-widening` is
/// `widening_not_acknowledged` with the hint; an add to an operator that
/// does not exist is `not_found` (the proposal's PR 5d: "an add first reads
/// the operator ...: 404 `not_found`"), no hint; a P-384 key, which the
/// service does not accept, is `invalid_request` (public-api: "A key that
/// ... the server does not accept ... 400 `invalid_request`"), no hint; a
/// key registered already (`client_ed25519`'s, `FIRST`'s own) is
/// `conflict` with its hint, though added to another operator. The
/// control: the acknowledged add of an unregistered Ed25519 key to `FIRST`
/// (exit 0, the credential as served, `--json`).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_credential_adds_the_listener_refuses_write_nothing() {
    let admins = admins().await;
    let stage = &admins.stage;
    let keys = Keys::new();
    let (good, p384, taken) = (
        keys.file(&admins, ADDED),
        keys.file(&admins, REFUSED),
        keys.file(&admins, FIRST),
    );
    let own = format!("adm_{FIRST}");
    let add = ["credentials", "add"];
    let ack = ["--acknowledge-widening"];
    let before = ledger(&stage.pool).await;
    let run = admins.first.run(&add, &addition(&own, &good, &[]));
    assert_eq!(
        run,
        refused_with(
            "credentials add",
            "widening_not_acknowledged",
            WIDENING_HINT
        )
    );
    let run = admins.first.run(&add, &addition("adm_zzz", &good, &ack));
    assert_eq!(run, refused("credentials add", "not_found"));
    let run = admins.first.run(&add, &addition(&own, &p384, &ack));
    assert_eq!(run, refused("credentials add", "invalid_request"));
    let run = admins.first.run(&add, &addition("adm_first", &taken, &ack));
    assert_eq!(
        run,
        refused_with("credentials add", "conflict", CONFLICT_HINT)
    );
    assert_unchanged("the refused adds", &before, &ledger(&stage.pool).await);

    let run = admins.first.run(
        &add,
        &addition(&own, &good, &["--acknowledge-widening", "--json"]),
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let shown: Value = serde_json::from_str(&run.stdout).unwrap();
    let body = admins
        .raw(&credential_uri(&own, shown["id"].as_str().unwrap()))
        .await;
    assert_eq!(run.stdout, with_result(&body, "applied"));
    of_key(&serde_json::from_str(&body).unwrap(), &own, ADDED, &admins);
    admins.finish().await;
}

/// With the gate on, both writes are pending and `SECOND`'s binary
/// approves them. The acknowledged enrollment is pending
/// (`operator_enroll` of the instance, `expected_revision` 0), its plan the
/// seven members of the proposal's answer matrix, `public_key_der` the
/// key's DER as unpadded base64url and `trust_anchor_ref` the one sent,
/// changing the operation and audit tables only; the approve prints the
/// enrollment as the listener then serves its rows (the operator the plan's
/// `admin_id`, created at its `created_at_us`; the credential the plan's
/// `credential_id`, of the key). The acknowledged add to `FIRST` is pending
/// (`operator_credential_add`, a plan of five members, its `admin_id`
/// `FIRST`'s), and its approve prints the credential as served. The same
/// enrollment once more is pending too (a pending request does not check
/// the key's uniqueness), and its approve is exit 1 `not_approvable` with
/// the hint, after the review, the ledger unchanged, the operation still
/// pending (public-api: "a key already registered is 409 `conflict` (at
/// the approve when pending: 409 `not_approvable`)").
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_enrollment_and_credential_add_pending_are_approved() {
    let admins = admins().await;
    let stage = &admins.stage;
    admins.gate_on().await;
    let keys = Keys::new();
    let key = keys.file(&admins, ENROLLED);
    let der = base64url(spki(&stage.tls, ENROLLED).as_ref());
    let enroll = ["operators", "enroll"];
    let ack = ["--acknowledge-widening"];
    let before = ledger(&stage.pool).await;
    let run = admins.first.run(&enroll, &enrollment(&key, &ack));
    let operation = admins.pending(&run, "operator_enroll", 0).await;
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        REQUESTED
    );
    let enroll_plan = plan(&operation);
    assert_eq!(enroll_plan.as_object().unwrap().len(), 7, "{enroll_plan}");
    assert_eq!(
        (
            &enroll_plan["public_key_der"],
            &enroll_plan["trust_anchor_ref"]
        ),
        (&json!(der), &json!(CLIENT_CA_REF))
    );
    let id = enroll_plan["admin_id"].as_str().unwrap();
    let credential = enroll_plan["credential_id"].as_str().unwrap();
    let approval = approve(&admins.second, &operation, &[]);
    let object = enrolled(&admins, id, credential).await;
    assert_approved(stage, &approval, &operation, &object).await;
    let object: Value = serde_json::from_str(&object).unwrap();
    assert_eq!(
        (
            &object["operator"]["status"],
            &object["operator"]["created_at"]
        ),
        (&json!("enabled"), &enroll_plan["created_at_us"])
    );
    of_key(&object["credential"], id, ENROLLED, &admins);

    let own = format!("adm_{FIRST}");
    let added = keys.file(&admins, ADDED);
    let run = admins
        .first
        .run(&["credentials", "add"], &addition(&own, &added, &ack));
    let operation = admins.pending(&run, "operator_credential_add", 0).await;
    let add_plan = plan(&operation);
    assert_eq!(add_plan.as_object().unwrap().len(), 5, "{add_plan}");
    assert_eq!(
        (&add_plan["admin_id"], &add_plan["public_key_der"]),
        (
            &json!(own),
            &json!(base64url(spki(&stage.tls, ADDED).as_ref()))
        )
    );
    let approval = approve(&admins.second, &operation, &[]);
    let uri = credential_uri(&own, add_plan["credential_id"].as_str().unwrap());
    let body = admins.raw(&uri).await;
    assert_approved(stage, &approval, &operation, &body).await;
    of_key(&serde_json::from_str(&body).unwrap(), &own, ADDED, &admins);

    let run = admins.first.run(&enroll, &enrollment(&key, &ack));
    let again = admins.pending(&run, "operator_enroll", 0).await;
    let before = ledger(&stage.pool).await;
    let approval = approve(&admins.second, &again, &[]);
    assert_eq!(
        approval,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}if an earlier approve of this operation may have committed, read the \
                 operation's outcome (remote operations get)\n",
                review(&again),
                refusal("operations approve", "not_approvable")
            ),
        }
    );
    assert_unchanged(
        "the approve of a registered key",
        &before,
        &ledger(&stage.pool).await,
    );
    let uri = INSTANCE_OPERATION.replace("{operation}", again["id"].as_str().unwrap());
    assert_eq!(admins.object(&uri).await, again);
    admins.finish().await;
}
