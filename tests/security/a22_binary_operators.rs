//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the operator, credential and role binding reads of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 5a, the operator,
//! credential and role binding reads, as built"), `remote operators`,
//! `remote credentials` and `remote operator-roles`, `list` and `get`, run
//! as a process over real mutual TLS on the stage of
//! [`super::a22_tls_writes`] (one fresh database, the instance
//! bootstrapped, the listener serving it). The operator's own tests
//! (`operator/tests/remote/reads.rs`, `operator/tests/cli/remote_operators.rs`)
//! run the same commands against an in-process acceptor that answers
//! scripted bytes; here the six `GET`s of the admin router
//! (`service/src/admin_http/operators.rs`) answer, so a route, a member, a
//! page's `next` or an error code that the two sides read differently fails.
//! The tasks row "Operator remote operator, credential and role binding
//! reads: a drift check and a real-listener test", part (b).
//!
//! **The stage** ([`admins`]): [`FIRST`] (`client_ed25519`) and [`SECOND`]
//! (`client_ca2_ed25519`, under the other CA) are instance
//! `security_admin`s, each enrolled with its leaf's canonical public
//! identity (`spki-sha256:` and 64 lowercase hex digits, the service's
//! derivation), as is the bootstrap's `adm_first`: the client refuses any
//! other form (exit 6; [`super::a22_binary_operators_drift`]), so no row of
//! this stage holds one but where a test says so. The binary runs as in
//! [`super::a22_binary`] (`SKYOAUTH_OPERATOR_BIN`, which must be set: the
//! tests fail otherwise).
//!
//! **What is asserted.** A read's `--json` output is the listener's body
//! for the same route, as the harness's client reads it, byte for byte,
//! with `"result":"ok"` last (the proposal's "Output and exits"), so every
//! member, value and order is the service's; the text output is each
//! member's `NAME: value` line in the proposal's order, then `result: ok`.
//! A refusal is exit 1 with the catalogue's code and nothing on standard
//! output, the ledger (`super::ledger`) unchanged, each with a positive
//! control.
//!
//! **Shared here** (`pub(super)`): the stage, the URIs, the pending and
//! approved checks and the `--json` result line, for the writes' modules
//! ([`super::a22_binary_operators_roles`],
//! [`super::a22_binary_operators_narrow`],
//! [`super::a22_binary_operators_enroll`]).
//!
//! **A22 partial: no claim.** Like the other A22 tests, these are
//! registered on A22's planned M1a stage and count for nothing until it
//! says otherwise.

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{
        INSTANCE_OPERATION, INSTANCE_SECURITY_POLICY, OPERATOR, OPERATOR_CREDENTIAL,
        OPERATOR_CREDENTIALS, OPERATOR_ROLE, OPERATOR_ROLES, OPERATORS,
    },
    persistence::registry::{
        self, AdminRole, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewTenant,
        Status,
    },
};

pub(super) use super::a22_tls_writes::{FIRST, SECOND, Stage};
use super::{
    a22_binary::{Run, Workstation, refused},
    a22_binary_writes::{approve, digest, outcome, review, workstation},
    a22_tls_writes::{assert_ok, stage},
    ledger::{assert_unchanged, ledger},
    tls_fixture::{CLIENT_CA_REF, enroll},
    wire_fixture::at,
};
use crate::harness::admin_tls::{Request, credential_identity};

// ---------------------------------------------------------------------------
// The shared stage

/// The stage and the workstations of its two instance `security_admin`s.
pub(super) struct Admins {
    pub(super) stage: Stage,
    pub(super) first: Workstation,
    pub(super) second: Workstation,
}

/// The stage with [`FIRST`] and [`SECOND`] enrolled as instance
/// `security_admin`s (`adm_<leaf>`, `crd_<leaf>`, `rb_<leaf>`).
pub(super) async fn admins() -> Admins {
    let stage = stage().await;
    stage
        .enroll(FIRST, CLIENT_CA_REF, AdminRole::SecurityAdmin)
        .await;
    stage
        .enroll(
            SECOND,
            super::tls_fixture::CLIENT_CA_2_REF,
            AdminRole::SecurityAdmin,
        )
        .await;
    Admins {
        first: workstation(&stage, FIRST),
        second: workstation(&stage, SECOND),
        stage,
    }
}

impl Admins {
    /// The raw body of `GET uri` as `SECOND` reads it (200).
    pub(super) async fn raw(&self, uri: &str) -> String {
        raw_as(&self.stage, SECOND, uri).await
    }

    /// [`Admins::raw`], decoded.
    pub(super) async fn object(&self, uri: &str) -> Value {
        serde_json::from_str(&self.raw(uri).await).unwrap()
    }

    /// `run` is a pending instance write of `kind` by `adm_<FIRST>` at
    /// `expected_revision`: exit 0, nothing on standard error, standard
    /// output the pending lines of the proposal's "D3 gated writes" (the
    /// result line, then `operation_id`, `request_digest`,
    /// `expected_revision`, `expires_at`), each the operation's as `SECOND`
    /// then reads it; the operation of the instance (`tenant_id` `null`),
    /// pending at its own revision 1, its digest the contract's
    /// recomputation. The operation.
    pub(super) async fn pending(&self, run: &Run, kind: &str, expected_revision: i64) -> Value {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        let id: String = run
            .stdout
            .lines()
            .nth(1)
            .and_then(|line| line.strip_prefix("operation_id: "))
            .and_then(|id| serde_json::from_str(id).ok())
            .unwrap_or_else(|| panic!("{run:?}"));
        let operation = self
            .object(&INSTANCE_OPERATION.replace("{operation}", &id))
            .await;
        assert_eq!(
            run.stdout,
            format!(
                "result: pending, not applied: needs a distinct security_admin's approval\n\
                 operation_id: {}\nrequest_digest: {}\nexpected_revision: {}\nexpires_at: {}\n",
                operation["id"],
                operation["request_digest"],
                operation["expected_revision"],
                operation["expires_at"]
            )
        );
        let expected = json!({
            "tenant_id": null, "actor_id": format!("adm_{FIRST}"), "kind": kind,
            "expected_revision": expected_revision, "outcome": "pending", "revision": 1,
        });
        for (member, value) in expected.as_object().unwrap() {
            assert_eq!(&operation[member], value, "{member}: {operation}");
        }
        assert_eq!(digest(&operation), operation["request_digest"]);
        operation
    }

    /// `widening_second_approver` turned on through the binaries: `FIRST`'s
    /// `instance-security-policy update` is pending (the toggle is gated)
    /// and `SECOND`'s approve applies it; the policy reads the gate on at
    /// revision 2. Every widening write after it is pending.
    pub(super) async fn gate_on(&self) {
        let run = self.first.run(
            &["instance-security-policy", "update"],
            &[
                "--widening-second-approver",
                "true",
                "--expected-revision",
                "1",
            ],
        );
        let operation = self
            .pending(&run, "instance_security_policy_update", 1)
            .await;
        let run = approve(&self.second, &operation, &[]);
        let body = self.raw(INSTANCE_SECURITY_POLICY).await;
        assert_approved(&self.stage, &run, &operation, &body).await;
        let policy: Value = serde_json::from_str(&body).unwrap();
        let gate = (&policy["widening_second_approver"], &policy["revision"]);
        assert_eq!(gate, (&json!(true), &json!(2)), "{policy}");
    }

    pub(super) async fn finish(self) {
        self.stage.finish().await;
    }
}

/// The raw body of `GET uri` as `leaf` reads it from the listener (200).
pub(super) async fn raw_as(stage: &Stage, leaf: &'static str, uri: &str) -> String {
    let answer = stage.once(leaf, Request::get(uri)).await;
    assert_ok(&answer, uri);
    String::from_utf8(answer.body.to_vec()).unwrap()
}

/// `run` is `SECOND`'s approve of `operation` applied: exit 0, the review
/// on standard error, and on standard output the operation's ID, `body`
/// (the object as the listener serves it, byte for byte) and `result:
/// applied` (the proposal's PR 1b-a "The flow"); and the operation itself
/// is stored `applied`.
pub(super) async fn assert_approved(stage: &Stage, run: &Run, operation: &Value, body: &str) {
    assert_eq!(
        *run,
        Run {
            code: 0,
            stdout: format!(
                "operation_id: {}\nobject: {body}\nresult: applied\n",
                operation["id"]
            ),
            stderr: review(operation),
        }
    );
    let id = operation["id"].as_str().unwrap();
    assert_eq!(outcome(stage, id).await, "applied");
}

/// The operation's plan, decoded.
pub(super) fn plan(operation: &Value) -> Value {
    serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap()
}

/// A `--json` output: the object `body` as served, then `"result"` of
/// `result` (the proposal's "Output and redaction": the members, then
/// `result`), and a new line.
pub(super) fn with_result(body: &str, result: &str) -> String {
    let head = body.strip_suffix('}').unwrap_or_else(|| panic!("{body}"));
    format!("{head},\"result\":\"{result}\"}}\n")
}

/// The exit 1 of `remote COMMAND` refused `code`, then the line `hint`.
pub(super) fn refused_with(command: &str, code: &str, hint: &str) -> Run {
    let mut run = refused(command, code);
    run.stderr.push_str(hint);
    run.stderr.push('\n');
    run
}

/// The members of an operator, in the proposal's order (PR 5a, "The
/// shapes").
pub(super) const OPERATOR_MEMBERS: [&str; 3] = ["id", "status", "created_at"];
/// The members of a credential, in the proposal's order.
pub(super) const CREDENTIAL_MEMBERS: [&str; 6] = [
    "id",
    "admin_id",
    "public_identity",
    "trust_anchor_ref",
    "status",
    "revoked_at",
];
/// The members of a role binding, in the proposal's order.
pub(super) const BINDING_MEMBERS: [&str; 6] =
    ["id", "admin_id", "role", "tenant_id", "status", "revision"];

/// The text output of the object `body` (ASCII only) of `members`: one
/// `NAME: value` line each, in that order, strings quoted, then `result:
/// RESULT` (the proposal's "Output and redaction").
pub(super) fn printed(body: &str, members: &[&str], result: &str) -> String {
    assert!(body.is_ascii(), "{body}");
    let object: Value = serde_json::from_str(body).unwrap();
    assert_eq!(object.as_object().unwrap().len(), members.len(), "{body}");
    let mut text = String::new();
    for member in members {
        text.push_str(&format!("{member}: {}\n", object[*member]));
    }
    text.push_str(&format!("result: {result}\n"));
    text
}

/// The widening hint after `widening_not_acknowledged` (the proposal's
/// "Exit codes", Hints).
pub(super) const WIDENING_HINT: &str =
    "this write widens access: review it, then repeat with --acknowledge-widening";

pub(super) fn operator_uri(id: &str) -> String {
    OPERATOR.replace("{admin}", id)
}

pub(super) fn credential_uri(admin: &str, id: &str) -> String {
    OPERATOR_CREDENTIAL
        .replace("{admin}", admin)
        .replace("{credential}", id)
}

pub(super) fn binding_uri(id: &str) -> String {
    OPERATOR_ROLE.replace("{binding}", id)
}

/// The tenant `id`, created with `status`.
pub(super) async fn tenant(stage: &Stage, id: &str, status: Status) {
    registry::test_support::create_tenant(
        &stage.pool,
        &NewTenant {
            id: id.into(),
            name: format!("Tenant {id}"),
            secret_namespace: id.replace("ten_", "ns_"),
            status,
        },
    )
    .await
    .unwrap();
}

/// The operator `id`, enabled, created at the stage's clock plus
/// `seconds`.
pub(super) async fn operator(stage: &Stage, id: &str, seconds: u64) {
    registry::test_support::create_admin_identity(
        &stage.pool,
        &NewAdminIdentity {
            id: id.into(),
            status: Status::Enabled,
            created_at: at(seconds),
        },
    )
    .await
    .unwrap();
}

/// A canonical public identity no key of the fixture has: `spki-sha256:`
/// and the 64 lowercase hex digits of `n`.
pub(super) fn identity_of(n: u64) -> String {
    format!("spki-sha256:{n:064x}")
}

/// The credential `id` of `admin`, enabled, of the identity `public` and
/// the reference `reference`.
pub(super) async fn credential(
    stage: &Stage,
    id: &str,
    admin: &str,
    public: &str,
    reference: &str,
) {
    registry::test_support::create_admin_credential(
        &stage.pool,
        &NewAdminCredential {
            id: id.into(),
            admin_id: admin.into(),
            public_identity: public.into(),
            trust_anchor_ref: reference.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// The binding `id` of `admin` to `role` on `tenant` (the instance's when
/// `None`), enabled at revision 1.
pub(super) async fn binding(
    stage: &Stage,
    id: &str,
    admin: &str,
    role: AdminRole,
    tenant: Option<&str>,
) {
    registry::test_support::create_admin_role_binding(
        &stage.pool,
        &NewAdminRoleBinding {
            id: id.into(),
            admin_id: admin.into(),
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// The tests

/// The three lists walked through the binary, `--json`, `next` sent back
/// as `--after` (the client sends no `limit`): 101 operators are added to
/// the stage's three (`adm_first`, `adm_<FIRST>`, `adm_<SECOND>`), each with
/// an instance `auditor` binding, and 101 credentials of `adm_p000`; the
/// service's default page is 100 (`docs/contracts/public-api.md`, "with
/// `limit` and `after` as the operation lists"), and its `next` is "the
/// last ID of a full page, else null". So each list is a full first page
/// whose `next` is its last ID, then a short page whose `next` is `null`,
/// the IDs byte-wise in order; every page the binary prints is the
/// listener's body for the same route and cursor, byte for byte, with
/// `"result":"ok"`. The text output of the last operators page is
/// `operators: N`, the members of each as `operators[I].NAME: value`,
/// `next: null` and `result: ok`.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_pages_through_the_operators_credentials_and_bindings_the_listener_serves()
 {
    const EXTRA: u64 = 101;
    let admins = admins().await;
    let stage = &admins.stage;
    let mut operators = vec![
        "adm_first".to_owned(),
        format!("adm_{FIRST}"),
        format!("adm_{SECOND}"),
    ];
    let mut bindings = vec![
        "rb_first".to_owned(),
        format!("rb_{FIRST}"),
        format!("rb_{SECOND}"),
    ];
    let mut credentials = Vec::new();
    for n in 0..EXTRA {
        let (admin, id) = (format!("adm_p{n:03}"), format!("rb_p{n:03}"));
        operator(stage, &admin, n).await;
        binding(stage, &id, &admin, AdminRole::Auditor, None).await;
        let crd = format!("crd_p{n:03}");
        credential(stage, &crd, "adm_p000", &identity_of(n), CLIENT_CA_REF).await;
        operators.push(admin);
        bindings.push(id);
        credentials.push(crd);
    }
    let before = ledger(&stage.pool).await;
    for (words, more, route, name, mut expected) in [
        (
            ["operators", "list"],
            vec![],
            OPERATORS.to_owned(),
            "operators",
            operators,
        ),
        (
            ["credentials", "list"],
            vec!["--operator", "adm_p000"],
            OPERATOR_CREDENTIALS.replace("{admin}", "adm_p000"),
            "credentials",
            credentials,
        ),
        (
            ["operator-roles", "list"],
            vec![],
            OPERATOR_ROLES.to_owned(),
            "operator_roles",
            bindings,
        ),
    ] {
        expected.sort();
        let mut pages: Vec<Vec<String>> = Vec::new();
        let mut nexts: Vec<Value> = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut flags = more.clone();
            flags.push("--json");
            let uri = match &after {
                Some(after) => {
                    flags.extend(["--after", after]);
                    format!("{route}?after={after}")
                }
                None => route.clone(),
            };
            let run = admins.first.run(&words, &flags);
            let body = admins.raw(&uri).await;
            assert_eq!(
                run,
                Run {
                    code: 0,
                    stdout: with_result(&body, "ok"),
                    stderr: String::new(),
                },
                "{uri}"
            );
            let page: Value = serde_json::from_str(&body).unwrap();
            pages.push(
                page[name]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|element| element["id"].as_str().unwrap().to_owned())
                    .collect(),
            );
            nexts.push(page["next"].clone());
            assert!(pages.len() <= 3, "{name}: the pages do not end: {nexts:?}");
            match page["next"].as_str() {
                Some(next) => after = Some(next.to_owned()),
                None => break,
            }
        }
        assert_eq!(
            pages,
            [expected[..100].to_vec(), expected[100..].to_vec()],
            "{name}"
        );
        assert_eq!(nexts, [json!(expected[99]), Value::Null], "{name}");
    }
    let last = &admins.raw(&format!("{OPERATORS}?after=adm_p096")).await;
    let run = admins
        .first
        .run(&["operators", "list"], &["--after", "adm_p096"]);
    let page: Value = serde_json::from_str(last).unwrap();
    let mut text = String::from("operators: 4\n");
    for (at, element) in page["operators"].as_array().unwrap().iter().enumerate() {
        for member in ["id", "status", "created_at"] {
            text.push_str(&format!("operators[{at}].{member}: {}\n", element[member]));
        }
    }
    text.push_str("next: null\nresult: ok\n");
    assert_eq!((run.code, run.stdout, run.stderr), (0, text, String::new()));
    assert_unchanged("the reads", &before, &ledger(&stage.pool).await);
    admins.finish().await;
}

/// Each single-object read through the binary, of rows in each state: an
/// enabled and a disabled operator, an enabled credential and a revoked
/// one, an instance `security_admin` binding, a tenant's `trust_admin`
/// binding and a disabled tenant `auditor` binding. `--json` prints the
/// listener's body for the same route byte for byte with `"result":"ok"`;
/// the text output is the members in the proposal's order (an operator:
/// `id`, `status`, `created_at`; a credential: `id`, `admin_id`,
/// `public_identity`, `trust_anchor_ref`, `status`, `revoked_at`; a
/// binding: `id`, `admin_id`, `role`, `tenant_id`, `status`, `revision`),
/// strings quoted, then `result: ok`. A `trust_anchor_ref` with a quote, a
/// backslash and a non-ASCII character is a string as any other: `\u{e9}`
/// in text, `\u00e9` in `--json` (the proposal's PR 5a "Output and exits"),
/// whose value decodes to the listener's.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_gets_each_operator_credential_and_binding_the_listener_serves() {
    const ESCAPED: &str = "deployment/operator-c\u{e9}a?a=\"b\"&c=\\d";
    let admins = admins().await;
    let stage = &admins.stage;
    tenant(stage, "ten_a", Status::Enabled).await;
    operator(stage, "adm_on", 1).await;
    operator(stage, "adm_off", 2).await;
    registry::test_support::disable_admin_identity(&stage.pool, "adm_off")
        .await
        .unwrap();
    credential(stage, "crd_live", "adm_on", &identity_of(1), ESCAPED).await;
    credential(stage, "crd_dead", "adm_on", &identity_of(2), CLIENT_CA_REF).await;
    registry::test_support::revoke_admin_credential(&stage.pool, "crd_dead", at(60))
        .await
        .unwrap();
    binding(
        stage,
        "rb_trust",
        "adm_on",
        AdminRole::TrustAdmin,
        Some("ten_a"),
    )
    .await;
    binding(stage, "rb_aud", "adm_on", AdminRole::Auditor, Some("ten_a")).await;
    let off = registry::AdminRoleBindingChanges {
        status: Status::Disabled,
    };
    registry::test_support::update_admin_role_binding(&stage.pool, "rb_aud", 1, &off)
        .await
        .unwrap();
    let before = ledger(&stage.pool).await;

    let operator_members: &[&str] = &OPERATOR_MEMBERS;
    let credential_members: &[&str] = &CREDENTIAL_MEMBERS;
    let binding_members: &[&str] = &BINDING_MEMBERS;
    let reads: [(&str, Vec<&str>, String, &[&str]); 7] = [
        (
            "operators",
            vec!["--operator", "adm_on"],
            operator_uri("adm_on"),
            operator_members,
        ),
        (
            "operators",
            vec!["--operator", "adm_off"],
            operator_uri("adm_off"),
            operator_members,
        ),
        (
            "credentials",
            vec!["--operator", "adm_on", "--credential", "crd_dead"],
            credential_uri("adm_on", "crd_dead"),
            credential_members,
        ),
        (
            "credentials",
            vec!["--operator", "adm_on", "--credential", "crd_live"],
            credential_uri("adm_on", "crd_live"),
            credential_members,
        ),
        (
            "operator-roles",
            vec!["--binding", "rb_first"],
            binding_uri("rb_first"),
            binding_members,
        ),
        (
            "operator-roles",
            vec!["--binding", "rb_trust"],
            binding_uri("rb_trust"),
            binding_members,
        ),
        (
            "operator-roles",
            vec!["--binding", "rb_aud"],
            binding_uri("rb_aud"),
            binding_members,
        ),
    ];
    for (family, flags, uri, members) in reads {
        let body = admins.raw(&uri).await;
        let object: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(object.as_object().unwrap().len(), members.len(), "{body}");
        let mut text = String::new();
        for member in members {
            let value = match &object[*member] {
                Value::String(string) if string == ESCAPED => {
                    "\"deployment/operator-c\\u{e9}a?a=\\\"b\\\"&c=\\\\d\"".to_owned()
                }
                value => value.to_string(),
            };
            text.push_str(&format!("{member}: {value}\n"));
        }
        text.push_str("result: ok\n");
        let run = admins.first.run(&[family, "get"], &flags);
        assert_eq!(
            (run.code, &run.stdout, &run.stderr),
            (0, &text, &String::new()),
            "{uri}"
        );

        let mut json_flags = flags.clone();
        json_flags.push("--json");
        let run = admins.first.run(&[family, "get"], &json_flags);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        if body.is_ascii() {
            assert_eq!(run.stdout, with_result(&body, "ok"), "{uri}");
        } else {
            assert!(run.stdout.contains("c\\u00e9a"), "{run:?}");
            let mut expected = object.clone();
            expected["result"] = json!("ok");
            let printed: Value = serde_json::from_str(&run.stdout).unwrap();
            assert_eq!(printed, expected, "{uri}");
        }
    }
    let dead = admins.object(&credential_uri("adm_on", "crd_dead")).await;
    assert_eq!(
        (&dead["status"], dead["revoked_at"].is_i64()),
        (&json!("disabled"), true)
    );
    assert_unchanged("the reads", &before, &ledger(&stage.pool).await);
    admins.finish().await;
}

/// A credential read on the path of another operator is the service's 404
/// (public-api, `/admin/v1/operators`: "a credential that is not the path
/// operator's, is 404 `not_found`, the same bytes"), and so is a missing
/// operator, credential or binding: each exit 1 `refused by the server:
/// not_found` with nothing on standard output (the proposal's PR 5a: "1
/// for the catalogue (... 404 for an operator, a credential of that
/// operator or a binding that does not exist)"), the ledger unchanged. The
/// controls: the same credential on its own operator's path, the operator
/// and the binding that exist, each exit 0.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_reads_a_credential_only_on_its_own_operators_path() {
    let admins = admins().await;
    let stage = &admins.stage;
    let own = format!("adm_{FIRST}");
    let crd = format!("crd_{FIRST}");
    let before = ledger(&stage.pool).await;
    for (family, flags) in [
        (
            "credentials",
            vec!["--operator", "adm_first", "--credential", crd.as_str()],
        ),
        (
            "credentials",
            vec!["--operator", "adm_zzz", "--credential", crd.as_str()],
        ),
        (
            "credentials",
            vec!["--operator", own.as_str(), "--credential", "crd_zzz"],
        ),
        ("operators", vec!["--operator", "adm_zzz"]),
        ("operator-roles", vec!["--binding", "rb_zzz"]),
    ] {
        let run = admins.second.run(&[family, "get"], &flags);
        assert_eq!(
            run,
            refused(&format!("{family} get"), "not_found"),
            "{flags:?}"
        );
    }
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    for (family, flags, uri) in [
        (
            "credentials",
            vec!["--operator", own.as_str(), "--credential", crd.as_str()],
            credential_uri(&own, &crd),
        ),
        (
            "operators",
            vec!["--operator", "adm_first"],
            operator_uri("adm_first"),
        ),
        (
            "operator-roles",
            vec!["--binding", "rb_first"],
            binding_uri("rb_first"),
        ),
    ] {
        let mut flags = flags;
        flags.push("--json");
        let run = admins.second.run(&[family, "get"], &flags);
        let body = admins.raw(&uri).await;
        assert_eq!(
            (run.code, run.stdout),
            (0, with_result(&body, "ok")),
            "{uri}"
        );
    }
    admins.finish().await;
}

/// The six reads are an instance `security_admin`'s (public-api: the
/// operators and operator-roles rows, "Instance `security_admin`"; "Their
/// 401 and 403 are the lists', before any row is read"): an instance
/// `auditor` (`client_p256`) and a tenant `trust_admin` of `ten_a`
/// (`SECOND`, enrolled with that binding alone here) are each exit 1
/// `forbidden` for every list and get, nothing on standard output, the
/// ledger unchanged. The control: `FIRST`, an instance `security_admin`,
/// reads each (exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_reads_without_the_instance_security_admin_role_are_forbidden() {
    const AUDITOR: &str = "client_p256";
    let stage = stage().await;
    tenant(&stage, "ten_a", Status::Enabled).await;
    stage
        .enroll(FIRST, CLIENT_CA_REF, AdminRole::SecurityAdmin)
        .await;
    stage
        .enroll(AUDITOR, CLIENT_CA_REF, AdminRole::Auditor)
        .await;
    let identity = credential_identity(&stage.tls, SECOND);
    let trust = Some((AdminRole::TrustAdmin, Some("ten_a")));
    enroll(
        &stage.pool,
        SECOND,
        &identity,
        super::tls_fixture::CLIENT_CA_2_REF,
        trust,
    )
    .await;
    let reads: [(&str, &str, Vec<&str>); 6] = [
        ("operators", "list", vec![]),
        ("operators", "get", vec!["--operator", "adm_first"]),
        ("credentials", "list", vec!["--operator", "adm_first"]),
        (
            "credentials",
            "get",
            vec!["--operator", "adm_first", "--credential", "crd_first"],
        ),
        ("operator-roles", "list", vec![]),
        ("operator-roles", "get", vec!["--binding", "rb_first"]),
    ];
    let before = ledger(&stage.pool).await;
    for leaf in [AUDITOR, SECOND] {
        let workstation = workstation(&stage, leaf);
        for (family, command, flags) in &reads {
            let run = workstation.run(&[family, command], flags);
            assert_eq!(
                run,
                refused(&format!("{family} {command}"), "forbidden"),
                "{leaf}"
            );
        }
    }
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    let first = workstation(&stage, FIRST);
    for (family, command, flags) in &reads {
        let run = first.run(&[family, command], flags);
        assert_eq!(
            (run.code, run.stderr.as_str()),
            (0, ""),
            "{family} {command}: {run:?}"
        );
        assert!(run.stdout.ends_with("result: ok\n"), "{run:?}");
    }
    stage.finish().await;
}
