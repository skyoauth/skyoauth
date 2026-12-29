//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the decisions of `docs/proposals/operator-cli-remote.md`
//! (S9b PR 1b-a), `remote operations approve`, `cancel` and `reject`, run
//! as a process over real mutual TLS on the stage of
//! [`super::a22_tls_writes`] (one fresh database, the instance
//! bootstrapped, the listener serving it, two instance `security_admin`s
//! under two client CAs). [`super::a22_binary`] has the binary's
//! reads; the operator's own tests (`operator/tests/cli/remote_decisions.rs`)
//! run the same commands against a canned in-process server, so what only
//! the pair shows is here: that the binary's review, its digest and
//! revision checks and its two connections are understood by the service's
//! routes, and that the service's refusals reach the operator as the
//! operator documents them.
//!
//! **The operations are the service's own.** The first `security_admin`
//! (`FIRST`, `adm_client_ed25519`) requests the gated toggle of
//! `widening_second_approver` over TLS with the harness's client (the 202
//! pending answer of [`super::a22_tls_writes`]), so the plan, the digest,
//! the expiry and the revisions are the ones the service writes; nothing
//! is seeded. The second (`SECOND`, `adm_client_ca2_ed25519`) is the
//! approver, whose workstation runs the binary; the first's runs it for
//! the requester's own decisions. The binary runs as in
//! [`super::a22_binary`]: `SKYOAUTH_OPERATOR_BIN` names it (the tests fail
//! when it is unset, empty, not absolute or names no file), under
//! `timeout` with an empty environment, with an exit code of 0 to 6 and
//! printable ASCII output only.
//!
//! **What is asserted.** Every decision's standard error is the review
//! (`skyoauth-operator: review: NAME: VALUE`, the operation read's ten
//! members in the read's order, compared with the operation the harness
//! reads from the same listener) and then the documented line of its
//! outcome; a decision that is refused or not sent leaves the tables and
//! the audit chain as they were (the shared ledger) and the operation as
//! it was; an applied one changes the tables the harness's own approval
//! changes. Each digest the binary is given is also recomputed here from
//! the contract's preimage (`docs/contracts/public-api.md`, OQ-API-14: the
//! SHA-256 of the 37 bytes `skyoauth.administrative_operation.v1` and a
//! line feed, then the canonical text of the operation's members), with the
//! hash of `rustls`'s crypto provider, so the binary's recomputation is not
//! the only one, and the recomputation is first checked against the
//! contract's two vectors.
//!
//! **What is not claimed.** No test shows that the binary refuses a second
//! connection whose server certificate is not the first's: the listener
//! has no hook that counts or shows its connections, so that rule is
//! exercised only implicitly (an approve that succeeds made both
//! connections to the same server). The decisions' exits 5 and 6 (a connection that ends, a wait
//! that runs out, another certificate on the second connection) are the
//! operator's own tests'; a real listener cannot be made to end a
//! connection at those points without a proxy. A tenant's writes and their
//! approval are [`super::a22_binary_writes_tenant`]'s and
//! [`super::a22_binary_writes_tenant_keysets`]'s, on the stage of
//! [`super::binary_tenant_fixture`].
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use std::fmt::Write as _;

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::INSTANCE_SECURITY_POLICY,
    persistence::registry::{AdminRole, AuditActor},
};

use super::{
    a22_binary::{Run, Workstation, refused},
    a22_tls_writes::{
        FIRST, INSTANCE_ID, SECOND, Stage, assert_ok, assert_pending, operation_uri, stage,
    },
    ledger::{assert_unchanged, changed_tables, ledger},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};
use crate::harness::admin_tls::Request;

/// The members of an operation read, in the contract's order
/// (`docs/contracts/public-api.md`, the single operation read).
const MEMBERS: [&str; 10] = [
    "id",
    "tenant_id",
    "actor_id",
    "kind",
    "request_digest",
    "expected_revision",
    "expires_at",
    "plan",
    "outcome",
    "revision",
];

/// The review lines of `operation` (the read's object): one
/// `skyoauth-operator: review: NAME: VALUE` per member, in the contract's
/// order, each value as compact JSON. Every value here is printable ASCII,
/// where the binary's quoting of a string and `serde_json`'s agree; the
/// binary escapes a character that is not printable ASCII (`\u{e9}`,
/// `\u{1}`), so a test whose values hold one (a tenant's or a trust
/// source's decision) needs that quoting here first.
pub(super) fn review(operation: &Value) -> String {
    let object = operation.as_object().unwrap();
    assert_eq!(object.len(), MEMBERS.len(), "{operation}");
    MEMBERS.iter().fold(String::new(), |mut lines, name| {
        let value = &object[*name];
        writeln!(lines, "skyoauth-operator: review: {name}: {value}").unwrap();
        lines
    })
}

/// The refusal line of `command` by the server with `code`.
pub(super) fn refusal(command: &str, code: &str) -> String {
    String::from_utf8(refused(command, code).stderr.into_bytes()).unwrap()
}

// ---------------------------------------------------------------------------
// The contract's digest

/// The SHA-256 of `bytes`, by the hash of `rustls`'s crypto provider (not
/// the operator's or the service's); also `security::a04_binary`'s.
pub(super) fn sha256(bytes: &[u8]) -> Vec<u8> {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let hash = suite.tls13().unwrap().common.hash_provider;
    hash.hash(bytes).as_ref().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// Unpadded base64url of `bytes`.
pub(super) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (at, byte)| {
            word | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..=chunk.len() {
            text.push(char::from(ALPHABET[(word >> (18 - 6 * at) & 63) as usize]));
        }
    }
    text
}

/// A JSON string as RFC 8785 writes it, as OQ-API-14 spells the
/// preimage's strings: `\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, `\u` and
/// four lowercase hexadecimal digits for any other character below
/// U+0020, every other character as itself.
fn string(value: &str) -> String {
    let mut text = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            '\u{8}' => text.push_str("\\b"),
            '\t' => text.push_str("\\t"),
            '\n' => text.push_str("\\n"),
            '\u{c}' => text.push_str("\\f"),
            '\r' => text.push_str("\\r"),
            below if below < ' ' => write!(text, "\\u{:04x}", u32::from(below)).unwrap(),
            other => text.push(other),
        }
    }
    text.push('"');
    text
}

/// The 37 bytes the digest's SHA-256 starts with (OQ-API-14).
const DOMAIN: &str = "skyoauth.administrative_operation.v1\n";

/// The digest's hash input for the text `C` of [`preimage`]: [`DOMAIN`],
/// then `C`'s UTF-8 bytes.
fn hashed(c: &str) -> Vec<u8> {
    assert_eq!(DOMAIN.len(), 37);
    [DOMAIN.as_bytes(), c.as_bytes()].concat()
}

/// The preimage `C` of OQ-API-14: one JSON object with the members
/// `actor_id`, `expected_revision`, `expires_at`, `id`, `kind`, `plan`
/// and `tenant_id`, in that order, no whitespace, each the operation
/// read's member of that name (`plan` spliced in verbatim: the read's
/// string's value, never parsed).
fn preimage(operation: &Value) -> String {
    let text = |member: &str| string(operation[member].as_str().unwrap());
    let tenant = match &operation["tenant_id"] {
        Value::Null => "null".to_owned(),
        tenant => string(tenant.as_str().unwrap()),
    };
    format!(
        "{{\"actor_id\":{},\"expected_revision\":{},\"expires_at\":{},\"id\":{},\"kind\":{},\
         \"plan\":{},\"tenant_id\":{}}}",
        text("actor_id"),
        operation["expected_revision"],
        operation["expires_at"],
        text("id"),
        text("kind"),
        operation["plan"].as_str().unwrap(),
        tenant
    )
}

/// The digest of `operation` as the operation read writes it: the
/// unpadded base64url of the SHA-256 of [`DOMAIN`] and the preimage.
pub(super) fn digest(operation: &Value) -> String {
    base64url(&sha256(&hashed(&preimage(operation))))
}

/// The recomputation is the contract's: OQ-API-14's two vectors (each `C`
/// and the SHA-256 of the domain line and `C`, in hexadecimal), and the encoding of a digest of 32
/// bytes in 43 characters.
#[test]
fn digest_recompute_is_the_contracts_preimage() {
    let first = json!({
        "actor_id": "adm_1", "expected_revision": 3, "expires_at": 1_790_086_400_123_456_i64,
        "id": "op_1", "kind": "instance_security_policy_update",
        "plan": r#"{"requester_credential_id":"crd_1","widening_second_approver":true}"#,
        "tenant_id": null,
    });
    assert_eq!(
        preimage(&first),
        r#"{"actor_id":"adm_1","expected_revision":3,"expires_at":1790086400123456,"id":"op_1","kind":"instance_security_policy_update","plan":{"requester_credential_id":"crd_1","widening_second_approver":true},"tenant_id":null}"#
    );
    assert_eq!(
        hex(&sha256(&hashed(&preimage(&first)))),
        "29d86502fae51ee777623a165f09a04381f742e79761f6d0d14d25786d773d92"
    );
    let second = json!({
        "actor_id": "adm_2", "expected_revision": 0, "expires_at": -1,
        "id": "op_2", "kind": "trust_source_update",
        "plan": "{\"B\":{\"x\":\"\\n\",\"y\":9223372036854775807},\"a\":\"\",\"z\":[1,-2,null,false,{\"a\":\"é\",\"b\":\"\\u0001\\\"\\\\\"}]}",
        "tenant_id": "ten_a",
    });
    assert_eq!(
        hex(&sha256(&hashed(&preimage(&second)))),
        "adf18319a76355511f56dc2a21422b1a80a21631aa00c05be720108bff99dda3"
    );
    // The strings' escapes.
    assert_eq!(string("a\"b\\c\n\u{1}/é"), "\"a\\\"b\\\\c\\n\\u0001/é\"");
    let encoded = digest(&first);
    assert_eq!(encoded.len(), 43, "{encoded}");
    assert!(
        encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "{encoded}"
    );
}

// ---------------------------------------------------------------------------
// The stage

/// The stage with `FIRST` and `SECOND` enrolled as instance
/// `security_admin`s, and the two workstations.
async fn flow() -> (Stage, Workstation, Workstation) {
    let stage = stage().await;
    let sec = AdminRole::SecurityAdmin;
    stage.enroll(FIRST, CLIENT_CA_REF, sec).await;
    stage.enroll(SECOND, CLIENT_CA_2_REF, sec).await;
    let first = workstation(&stage, FIRST);
    let second = workstation(&stage, SECOND);
    (stage, first, second)
}

pub(super) fn workstation(stage: &Stage, leaf: &str) -> Workstation {
    Workstation::at(&stage.tls, stage.listener.address(), INSTANCE_ID, leaf)
}

/// `FIRST` requests the toggle of `widening_second_approver` to `on` at
/// the policy's `revision` over TLS (a turn-off acknowledges the widening):
/// the 202's pending operation, whose digest the contract's preimage
/// reproduces.
async fn request(stage: &Stage, on: bool, revision: i64) -> Value {
    let mut body = json!({"widening_second_approver": on, "expected_revision": revision});
    if !on {
        body["acknowledge_widening"] = json!(true);
    }
    let request = Request::patch(INSTANCE_SECURITY_POLICY, body.to_string().into_bytes())
        .header("Content-Type", "application/json");
    let answer = stage.once(FIRST, request).await;
    let operation = assert_pending(&answer, &format!("adm_{FIRST}"), "the toggle's request");
    assert_eq!(
        digest(&operation),
        operation["request_digest"],
        "{operation}"
    );
    operation
}

/// The operation `id` as `SECOND` reads it from the listener.
async fn read(stage: &Stage, id: &str) -> Value {
    let answer = stage.once(SECOND, Request::get(&operation_uri(id))).await;
    assert_ok(&answer, "the operation read")
}

/// The stored outcome of the operation `id`.
pub(super) async fn outcome(stage: &Stage, id: &str) -> String {
    sqlx::query_scalar("SELECT outcome FROM administrative_operation WHERE id = $1")
        .bind(id)
        .fetch_one(&stage.pool)
        .await
        .unwrap()
}

/// The instance policy as `SECOND` reads it.
async fn policy(stage: &Stage) -> Value {
    let answer = stage
        .once(SECOND, Request::get(INSTANCE_SECURITY_POLICY))
        .await;
    assert_ok(&answer, "the policy")
}

/// The bytes of the same read's body, as the listener wrote them.
async fn policy_body(stage: &Stage) -> String {
    let answer = stage
        .once(SECOND, Request::get(INSTANCE_SECURITY_POLICY))
        .await;
    assert_ok(&answer, "the policy");
    String::from_utf8(answer.body.to_vec()).unwrap()
}

/// The decision row the operation `id` links to (`revocation_operation_id`)
/// and the audit event it names: `(kind, actor, outcome, approves,
/// audit action, audit actor, audit object)`.
async fn decision(
    stage: &Stage,
    id: &str,
) -> (
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
) {
    let linked: String = sqlx::query_scalar(
        "SELECT revocation_operation_id FROM administrative_operation WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&stage.pool)
    .await
    .unwrap();
    sqlx::query_as(
        "SELECT o.kind, o.actor_id, o.outcome, o.approves_operation_id, e.action, e.actor, \
         e.object_id FROM administrative_operation o JOIN audit_event e ON e.id = o.audit_id \
         WHERE o.id = $1",
    )
    .bind(linked)
    .fetch_one(&stage.pool)
    .await
    .unwrap()
}

/// `remote operations approve` of `operation` with its own digest (as
/// `--request-digest=DIGEST`, the one form that carries a digest that starts
/// with `--`) and revision, then `more`.
pub(super) fn approve(workstation: &Workstation, operation: &Value, more: &[&str]) -> Run {
    let id = operation["id"].as_str().unwrap();
    let digest = format!(
        "--request-digest={}",
        operation["request_digest"].as_str().unwrap()
    );
    let revision = operation["expected_revision"].to_string();
    let mut flags = vec!["--operation", id, &digest, "--expected-revision", &revision];
    flags.extend(more);
    workstation.run(&["operations", "approve"], &flags)
}

/// `remote operations cancel` (or `reject`) of the operation `id`.
fn decide(workstation: &Workstation, command: &str, id: &str) -> Run {
    workstation.run(&["operations", command], &["--operation", id])
}

/// The three tables a decision on a pending operation writes: its own
/// operation row and the audit event with its chain's head.
const DECIDED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

// ---------------------------------------------------------------------------
// The tests

/// The approval of a gated write through the binary: `FIRST` requests the
/// toggle of the gate on (202 pending), `SECOND`'s binary approves it with
/// the digest and revision of the operation's read. Exit 0; standard error
/// is the operation's ten review lines, and standard output the
/// operation's ID, the policy the approval applied (the object the harness
/// then reads back) and `result: applied`. The operation is applied, the
/// approval row is `SECOND`'s, and the approval changed the tables the
/// harness's own approval changes. The gate then turned off (a request at
/// the policy's revision 2, acknowledged) is approved the same way, and
/// the policy reads the gate off at revision 3.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_approves_a_gated_toggle_on_and_off() {
    let (stage, _, second) = flow().await;
    for (on, revision) in [(true, 1), (false, 2)] {
        let operation = request(&stage, on, revision).await;
        let id = operation["id"].as_str().unwrap().to_owned();
        let read = read(&stage, &id).await;
        assert_eq!(read, operation, "the read is the 202's operation");
        let requested = ledger(&stage.pool).await;

        let run = approve(&second, &read, &[]);
        let object = policy(&stage).await;
        let body = policy_body(&stage).await;
        assert_eq!(object["widening_second_approver"], on, "{object}");
        assert_eq!(object["revision"], revision + 1, "{object}");
        assert_eq!((run.code, &run.stderr), (0, &review(&read)), "{run:?}");
        // The printed object is the service's text as it was written
        // (OQ: as received): for this fixed policy it is the policy read's
        // body byte for byte, members in the service's order.
        let printed: Vec<&str> = run.stdout.lines().collect();
        assert_eq!(printed.len(), 3, "{run:?}");
        assert_eq!(printed[0], format!("operation_id: {}", json!(id)));
        let applied: Value =
            serde_json::from_str(printed[1].strip_prefix("object: ").unwrap()).unwrap();
        assert_eq!(applied, object, "{run:?}");
        assert_eq!(printed[1].strip_prefix("object: "), Some(body.as_str()));
        assert_eq!(printed[2], "result: applied");
        assert!(run.stdout.ends_with('\n'));
        assert_eq!(outcome(&stage, &id).await, "applied");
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
            )]
        );
        assert_eq!(
            changed_tables(&requested, &ledger(&stage.pool).await),
            [
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "instance_security_policy"
            ],
            "the approval"
        );
    }
    stage.finish().await;
}

/// The binary's checks of what it reviewed come before anything is sent:
/// an approve whose `--request-digest` is not the operation's (an
/// unrelated well-formed digest, and the digest of another pending
/// operation) or whose `--expected-revision` is not its own is exit 1
/// `the decision was not sent`, with the review on standard error and
/// nothing on standard output; a digest that is not 43 characters of
/// base64url is a usage error (exit 2) before any connection. Every case
/// leaves the tables and the audit chain as they were and the operation
/// pending. The control: the same flags with the operation's own digest
/// and revision are the approval (exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_does_not_send_an_approve_whose_digest_or_revision_is_not_the_reviewed_ones()
 {
    let (stage, _, second) = flow().await;
    let operation = request(&stage, true, 1).await;
    let other = request(&stage, true, 1).await;
    assert_ne!(operation["request_digest"], other["request_digest"]);
    let id = operation["id"].as_str().unwrap();
    let before = ledger(&stage.pool).await;

    let unrelated = base64url(&sha256(b"another preimage"));
    let revision = operation["expected_revision"].to_string();
    let other_digest = other["request_digest"].as_str().unwrap();
    for given in [unrelated.as_str(), other_digest] {
        let run = second.run(
            &["operations", "approve"],
            &[
                "--operation",
                id,
                &format!("--request-digest={given}"),
                "--expected-revision",
                &revision,
            ],
        );
        assert_eq!(
            run,
            Run {
                code: 1,
                stdout: String::new(),
                stderr: format!(
                    "{}skyoauth-operator: remote operations approve: the decision was not \
                     sent: the operation's digest is not --request-digest\n",
                    review(&operation)
                ),
            },
            "{given}"
        );
    }
    let digest = operation["request_digest"].as_str().unwrap();
    let run = second.run(
        &["operations", "approve"],
        &[
            "--operation",
            id,
            &format!("--request-digest={digest}"),
            "--expected-revision",
            "2",
        ],
    );
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}skyoauth-operator: remote operations approve: the decision was not sent: \
                 the operation's expected_revision is not --expected-revision\n",
                review(&operation)
            ),
        }
    );
    let run = second.run(
        &["operations", "approve"],
        &[
            "--operation",
            id,
            &format!("--request-digest={}", &digest[..42]),
            "--expected-revision",
            &revision,
        ],
    );
    assert_eq!(run.code, 2, "{run:?}");
    assert!(
        run.stdout.is_empty() && !run.stderr.contains("review:"),
        "{run:?}"
    );

    assert_unchanged("the approves not sent", &before, &ledger(&stage.pool).await);
    assert_eq!(read(&stage, id).await, operation);
    assert_eq!(outcome(&stage, id).await, "pending");
    assert_eq!(policy(&stage).await["widening_second_approver"], false);

    let run = approve(&second, &operation, &[]);
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(outcome(&stage, id).await, "applied");
    stage.finish().await;
}

/// The requester's own approve reaches the server and is refused there:
/// `FIRST`'s binary approves `FIRST`'s own operation with the right digest
/// and revision, the review matches, both connections are made, and the
/// service's 403 is exit 1 `refused by the server: forbidden` after the
/// review, with nothing on standard output. The tables and the audit chain
/// are as before and the operation is still pending; `SECOND`'s approve of
/// it is the control (exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_of_the_requester_is_refused_its_own_approve() {
    let (stage, first, second) = flow().await;
    let operation = request(&stage, true, 1).await;
    let id = operation["id"].as_str().unwrap();
    let before = ledger(&stage.pool).await;
    let run = approve(&first, &operation, &[]);
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}",
                review(&operation),
                refusal("operations approve", "forbidden")
            ),
        }
    );
    assert_unchanged(
        "the requester's approve",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(read(&stage, id).await, operation);
    let run = approve(&second, &operation, &[]);
    assert_eq!(run.code, 0, "{run:?}");
    stage.finish().await;
}

/// Cancel is the requester's and reject another `security_admin`'s: of two
/// pending operations by `FIRST`, `SECOND`'s cancel and `FIRST`'s reject
/// are each exit 1 `forbidden` after the review, with the ledger and the
/// operation unchanged; `FIRST`'s cancel of the first is exit 0 with the
/// operation's ID, outcome `cancelled` and `result: applied`, and
/// `SECOND`'s reject of the second is the same with `rejected`. Each
/// decision changed the operation, audit and chain tables and not the
/// policy, which still reads the gate off at revision 1.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_cancels_as_the_requester_and_rejects_as_another_admin() {
    let (stage, first, second) = flow().await;
    let to_cancel = request(&stage, true, 1).await;
    let to_reject = request(&stage, true, 1).await;

    let before = ledger(&stage.pool).await;
    for (workstation, command, operation) in [
        (&second, "cancel", &to_cancel),
        (&first, "reject", &to_reject),
    ] {
        let id = operation["id"].as_str().unwrap();
        let run = decide(workstation, command, id);
        assert_eq!(
            run,
            Run {
                code: 1,
                stdout: String::new(),
                stderr: format!(
                    "{}{}",
                    review(operation),
                    refusal(&format!("operations {command}"), "forbidden")
                ),
            },
            "{command}"
        );
        assert_eq!(read(&stage, id).await, *operation, "{command}");
    }
    assert_unchanged("the refused decisions", &before, &ledger(&stage.pool).await);

    for (workstation, command, operation, outcome_word) in [
        (&first, "cancel", &to_cancel, "cancelled"),
        (&second, "reject", &to_reject, "rejected"),
    ] {
        let id = operation["id"].as_str().unwrap();
        let before = ledger(&stage.pool).await;
        let run = decide(workstation, command, id);
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: format!(
                    "id: {}\noutcome: \"{outcome_word}\"\nresult: applied\n",
                    json!(id)
                ),
                stderr: review(operation),
            },
            "{command}"
        );
        assert_eq!(outcome(&stage, id).await, outcome_word);
        // The decision row the operation links to is the decider's, a
        // success, with its audit event.
        let decider = format!("adm_{}", if command == "cancel" { FIRST } else { SECOND });
        let actor = AuditActor::Operator(decider.clone()).canonical_json();
        assert_eq!(
            decision(&stage, id).await,
            (
                command.to_owned(),
                decider,
                "success".to_owned(),
                None,
                format!("administrative_operation.{command}"),
                actor,
                id.to_owned()
            ),
            "{command}"
        );
        assert_eq!(
            changed_tables(&before, &ledger(&stage.pool).await),
            DECIDED,
            "{command}"
        );
    }
    let object = policy(&stage).await;
    assert_eq!(object["widening_second_approver"], false, "{object}");
    assert_eq!(object["revision"], 1, "{object}");
    stage.finish().await;
}

/// A target that moved since the request is the server's 409
/// `stale_revision`: two toggles are requested at the policy's revision 1;
/// `SECOND`'s binary approves the first (exit 0, the policy at revision 2)
/// and the approve of the second, whose review matches, is exit 1
/// `refused by the server: stale_revision` with the hint line, the tables
/// and the audit chain as before and the operation pending. The requester
/// can still cancel it (exit 0, `cancelled`).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_is_refused_a_stale_approve_and_can_still_cancel_it() {
    let (stage, first, second) = flow().await;
    let applied = request(&stage, true, 1).await;
    let stale = request(&stage, true, 1).await;
    let run = approve(&second, &applied, &[]);
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(policy(&stage).await["revision"], 2);

    let stale_id = stale["id"].as_str().unwrap();
    let before = ledger(&stage.pool).await;
    let run = approve(&second, &stale, &[]);
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}if an earlier attempt of this write may have committed, read the object \
                 and compare its revision and values before writing again\n",
                review(&stale),
                refusal("operations approve", "stale_revision")
            ),
        }
    );
    assert_unchanged("the stale approve", &before, &ledger(&stage.pool).await);
    assert_eq!(read(&stage, stale_id).await, stale);

    let run = decide(&first, "cancel", stale_id);
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(outcome(&stage, stale_id).await, "cancelled");
    stage.finish().await;
}

/// A decided operation is not decided again: after `SECOND`'s approve of
/// the toggle, the same approve is exit 1 `the decision was not sent: the
/// operation is not pending` (the binary reads the outcome `applied` in
/// its review and sends nothing), and `FIRST`'s cancel of it, which is
/// sent, is the server's 409 `not_approvable` as exit 1 with its hint
/// line; neither changes a table or the audit chain.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_does_not_decide_an_operation_twice() {
    let (stage, first, second) = flow().await;
    let operation = request(&stage, true, 1).await;
    let id = operation["id"].as_str().unwrap();
    let run = approve(&second, &operation, &[]);
    assert_eq!(run.code, 0, "{run:?}");
    let decided = read(&stage, id).await;
    assert_eq!(decided["outcome"], "applied", "{decided}");
    let before = ledger(&stage.pool).await;

    let run = approve(&second, &decided, &[]);
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}skyoauth-operator: remote operations approve: the decision was not sent: \
                 the operation is not pending\n",
                review(&decided)
            ),
        }
    );
    let run = decide(&first, "cancel", id);
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}if an earlier cancel of this operation may have committed, read the \
                 operation's outcome (remote operations get)\n",
                review(&decided),
                refusal("operations cancel", "not_approvable")
            ),
        }
    );
    assert_unchanged(
        "the repeated decisions",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(read(&stage, id).await, decided);
    stage.finish().await;
}
