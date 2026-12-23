//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: a tenant's trust source and keyset version writes of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 1b-b, the trust-source
//! writes, as built", "S9b PR 2b, the keyset-version writes, as built")
//! applied at once, with `widening_second_approver` off, on the stage of
//! [`super::binary_tenant_fixture`] ([`untoggled`]: the policy as
//! bootstrapped, the gate off at revision 1).
//! [`super::a22_binary_writes_tenant`] and
//! [`super::a22_binary_writes_tenant_keysets`] have the same writes pending
//! under the gate and approved; the tasks' rows "Operator
//! remote trust-source writes: a real-router test" and "Operator remote
//! keyset-version writes: a real-router test" ask for both answers.
//!
//! **What is asserted.** With the gate off a widening write applies at once
//! (public-api, the keyset version create row: 201 applied "when
//! `widening_second_approver` is off or the one actor applies it"; the
//! mode table of `docs/proposals/second-approver-gated-writes.md`): exit 0,
//! nothing on standard error, standard output the object byte for byte as
//! the listener then serves its read (`--json`: its members and
//! `"result":"applied"`; text: each member as `get` prints it, then
//! `result: applied`), at revision 1 for a create and `--expected-revision`
//! plus one otherwise (the proposal's "The answer"). It changes the
//! object's table and the audit tables only, no operation is written, and
//! its one event is the write's own with the outcome `success_widening`
//! (that proposal's audit table, D23). The acknowledgement is still needed
//! with the gate off: an unacknowledged rename is exit 1
//! `widening_not_acknowledged` with the hint. A write at a revision the
//! object has left is the service's 409 `stale_revision` (public-api: "A
//! moved revision is 409 `stale_revision`"), exit 1 with the proposal's
//! stale hint (its "Messages"; the texts are the binary's,
//! `cmd_remote_status.rs`). Every refusal leaves the tables and the audit
//! chain as they were (`super::ledger`), each with a positive control.
//!
//! **The 128 KiB cap.** The keyset version create's `--body` is capped at
//! 131,072 bytes, the route's `KEYSET_UPLOAD_BODY_LIMIT`, on the bytes sent
//! after `,"acknowledge_widening":true` is appended (the proposal's "The
//! body caps, per route"). A file whose body sent is exactly the cap is
//! created; a file one byte longer is exit 3 before any connection; the
//! same body one byte over, sent by the harness's client, is the service's
//! 400 `invalid_request`, so the client's cap is the route's.
//!
//! **What is not claimed.** The pending answers (202) and their approval,
//! the gate-on disables and the unacknowledged create and enable are
//! [`super::a22_binary_writes_tenant`]'s and
//! [`super::a22_binary_writes_tenant_keysets`]'s; the exits 5 and 6 and a body the
//! client refuses for its syntax are the operator's own tests'
//! (`operator/tests/cli/`); a create's `conflict` and the trust source
//! create's egress refusals are [`super::a22_binary_writes_conflicts`]'s, a
//! disabled tenant and `single_actor_mode`
//! [`super::a22_binary_writes_tenant_modes`]'s.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use serde_json::{Value, json};
use skyoauth_service::admin_http::{INSTANCE_SECURITY_POLICY, KEYSET_VERSIONS};

use super::{
    a22_binary::Run,
    a22_binary_operators::{printed, refused_with},
    a22_tls_writes::SECOND,
    binary_tenant_fixture::{
        KEYSET, REQUESTER, TENANT, Tenancy, appended, event_of, printed_json, source_text,
        source_uri, unacknowledged, untoggled, update_text, version_text, version_uri,
    },
    ledger::{assert_unchanged, changed_tables, ledger},
    wire_fixture::{assert_wire_error, wire_error},
};
use crate::harness::admin_tls::Request;

/// The keyset version create's cap on the body sent, in bytes.
const CAP: usize = 128 * 1024;

/// The member the binary appends for `--acknowledge-widening`.
const ACKNOWLEDGED: &str = ",\"acknowledge_widening\":true";

/// The hint of a trust source update or disable refused `stale_revision`.
const SOURCE_STALE: &str = "if an earlier attempt of this write may have committed, read the \
                            object and compare its revision and values before writing again \
                            (remote trust-sources get)";
/// The hint of a keyset version enable or disable refused `stale_revision`.
const VERSION_STALE: &str = "if an earlier attempt of this write may have committed, read the \
                             object and compare its revision and values before writing again \
                             (remote keyset-versions get)";

/// The members of a keyset version, in the contract's order (public-api,
/// the version read: `{"id","tenant_id","keyset_id","fingerprint",
/// "effective_at","expires_at","status","provenance","revision"}`).
const VERSION_MEMBERS: [&str; 9] = [
    "id",
    "tenant_id",
    "keyset_id",
    "fingerprint",
    "effective_at",
    "expires_at",
    "status",
    "provenance",
    "revision",
];

/// The tables a write applied at once changes besides the audit tables.
fn applied_to(table: &str) -> [String; 3] {
    ["audit_chain_head", "audit_event", table].map(str::to_owned)
}

/// Exit 0, `stdout`, nothing on standard error.
fn ok(stdout: String) -> Run {
    Run {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

/// The `id` of the object a `--json` write printed.
fn printed_id(run: &Run) -> String {
    let printed: Value = serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("{run:?}"));
    printed["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{run:?}"))
        .to_owned()
}

/// `tenancy`'s gate is off, as bootstrapped, at revision 1.
async fn assert_gate_off(tenancy: &Tenancy) {
    let body = tenancy.raw(SECOND, INSTANCE_SECURITY_POLICY).await;
    let policy: Value = serde_json::from_str(&body).unwrap();
    let gate = (&policy["widening_second_approver"], &policy["revision"]);
    assert_eq!(gate, (&json!(false), &json!(1)), "{policy}");
}

/// The requester's acknowledged `--json` create of [`source_text`] `name`,
/// applied at once: exit 0, the source printed as `REQUESTER` then reads
/// it, at revision 1, of `ten_a`, named `name`; the trust source and audit
/// tables changed, one `trust_source.create` event `success_widening`. The
/// source as read.
async fn created_source(tenancy: &Tenancy, name: &str) -> Value {
    let stage = &tenancy.stage;
    let body = tenancy.body(&source_text(name));
    let before = ledger(&stage.pool).await;
    let run = tenancy.requester.run(
        &["trust-sources", "create"],
        &[
            "--tenant",
            TENANT,
            "--body",
            &body,
            "--acknowledge-widening",
            "--json",
        ],
    );
    let id = printed_id(&run);
    let read = tenancy.raw(REQUESTER, &source_uri(&id)).await;
    assert_eq!(run, ok(printed_json(&read)));
    let source: Value = serde_json::from_str(&read).unwrap();
    let members = (&source["revision"], &source["tenant_id"], &source["name"]);
    assert_eq!(members, (&json!(1), &json!(TENANT), &json!(name)), "{read}");
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_to("trust_source")
    );
    assert_eq!(
        appended(stage, before.head).await,
        [event_of(
            "trust_source.create",
            REQUESTER,
            &id,
            "success_widening"
        )]
    );
    source
}

/// The requester's `trust-sources update` of `stored` renamed `name` at
/// `revision`, with `more` after the flags.
fn update(tenancy: &Tenancy, stored: &Value, name: &str, revision: i64, more: &[&str]) -> Run {
    let body = tenancy.body(&update_text(stored, name));
    let revision = revision.to_string();
    let mut flags = vec![
        "--tenant",
        TENANT,
        "--source",
        stored["id"].as_str().unwrap(),
        "--body",
        &body,
        "--expected-revision",
        &revision,
    ];
    flags.extend(more);
    tenancy.requester.run(&["trust-sources", "update"], &flags)
}

/// The flags of a write of the version `id` of `ks_a1` at `revision`, then
/// `more`.
fn version_flags<'a>(id: &'a str, revision: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--tenant",
        TENANT,
        "--keyset",
        KEYSET,
        "--version",
        id,
        "--expected-revision",
        revision,
    ];
    flags.extend(more);
    flags
}

/// The requester's acknowledged create of the version of the file `body`
/// (a path), text output, applied at once: exit 0, the version printed as
/// `REQUESTER` then reads it, disabled at revision 1; the version and audit
/// tables changed, one `trust_keyset_version.create` event
/// `success_widening`. The version's ID.
async fn created_version(tenancy: &Tenancy, body: &str) -> String {
    let stage = &tenancy.stage;
    let before = ledger(&stage.pool).await;
    let run = tenancy.requester.run(
        &["keyset-versions", "create"],
        &[
            "--tenant",
            TENANT,
            "--keyset",
            KEYSET,
            "--body",
            body,
            "--acknowledge-widening",
        ],
    );
    let id: String = run
        .stdout
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("id: "))
        .and_then(|id| serde_json::from_str(id).ok())
        .unwrap_or_else(|| panic!("{run:?}"));
    let read = tenancy.raw(REQUESTER, &version_uri(&id)).await;
    assert_eq!(run, ok(printed(&read, &VERSION_MEMBERS, "applied")));
    let version: Value = serde_json::from_str(&read).unwrap();
    let members = (&version["status"], &version["revision"]);
    assert_eq!(members, (&json!("disabled"), &json!(1)), "{read}");
    assert_eq!(version["keyset_id"], KEYSET, "{read}");
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_to("trust_keyset_version")
    );
    let event = event_of(
        "trust_keyset_version.create",
        REQUESTER,
        &id,
        "success_widening",
    );
    assert_eq!(appended(stage, before.head).await, [event]);
    id
}

/// The requester's acknowledged `--json` enable of the version `id` at
/// revision 1, applied at once: exit 0, the version printed as read,
/// enabled at revision 2; the version and audit tables changed, one
/// `trust_keyset_version.enable` event `success_widening`.
async fn enabled_version(tenancy: &Tenancy, id: &str) {
    let stage = &tenancy.stage;
    let before = ledger(&stage.pool).await;
    let flags = version_flags(id, "1", &["--acknowledge-widening", "--json"]);
    let run = tenancy
        .requester
        .run(&["keyset-versions", "enable"], &flags);
    let read = tenancy.raw(REQUESTER, &version_uri(id)).await;
    assert_eq!(run, ok(printed_json(&read)));
    let version: Value = serde_json::from_str(&read).unwrap();
    let members = (&version["status"], &version["revision"]);
    assert_eq!(members, (&json!("enabled"), &json!(2)), "{read}");
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_to("trust_keyset_version")
    );
    let event = event_of(
        "trust_keyset_version.enable",
        REQUESTER,
        id,
        "success_widening",
    );
    assert_eq!(appended(stage, before.head).await, [event]);
}

/// [`version_text`] with spaces before its final `}`, `length` bytes in
/// all: the binary sends a file's bytes up to that `}` as they are.
fn padded_version(length: usize) -> String {
    let text = version_text();
    let head = text.strip_suffix('}').unwrap();
    assert!(length > text.len(), "{length}");
    format!("{head}{}}}", " ".repeat(length - text.len()))
}

// ---------------------------------------------------------------------------
// The tests

/// With the gate off, the requester's acknowledged trust source create is
/// applied at once (201): `--json` prints the source as its read serves it,
/// at revision 1 (`created_source`). A rename of it without
/// `--acknowledge-widening` is still exit 1 `widening_not_acknowledged`
/// with the hint (public-api: an update that is not disable-only is a
/// widening write whatever the gate), the ledger unchanged; acknowledged,
/// it is applied at once (200): `--json` prints the source as read, renamed
/// at revision 2, the source and audit tables changed and one
/// `trust_source.update` event `success_widening`, no operation written.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_creates_and_updates_a_trust_source_at_once_with_the_gate_off() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    assert_gate_off(&tenancy).await;
    let source = created_source(&tenancy, "a22-direct").await;
    let id = source["id"].as_str().unwrap();

    let before = ledger(&stage.pool).await;
    let run = update(&tenancy, &source, "a22-direct-renamed", 1, &[]);
    assert_eq!(run, unacknowledged("trust-sources update"));
    assert_unchanged(
        "the unacknowledged update",
        &before,
        &ledger(&stage.pool).await,
    );

    let more = ["--acknowledge-widening", "--json"];
    let run = update(&tenancy, &source, "a22-direct-renamed", 1, &more);
    let read = tenancy.raw(REQUESTER, &source_uri(id)).await;
    assert_eq!(run, ok(printed_json(&read)));
    let updated: Value = serde_json::from_str(&read).unwrap();
    let members = (&updated["name"], &updated["revision"], &updated["status"]);
    assert_eq!(
        members,
        (&json!("a22-direct-renamed"), &json!(2), &json!("enabled")),
        "{read}"
    );
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_to("trust_source")
    );
    assert_eq!(
        appended(stage, before.head).await,
        [event_of(
            "trust_source.update",
            REQUESTER,
            id,
            "success_widening"
        )]
    );
    tenancy.finish().await;
}

/// A trust source write at a revision the source has left: the source is
/// created (1) and renamed (2) at once; an acknowledged update and a
/// disable, each at `--expected-revision 1`, are the service's 409
/// `stale_revision`, exit 1 with the stale hint, nothing on standard
/// output, the ledger unchanged and the source as the rename left it. The
/// control: the disable at 2 applies at once, `--json` printing the source
/// as read, `disabled` at revision 3, the source and audit tables changed.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_trust_source_update_and_disable_at_a_stale_revision_are_refused() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    let source = created_source(&tenancy, "a22-stale").await;
    let id = source["id"].as_str().unwrap();
    let uri = source_uri(id);
    let more = ["--acknowledge-widening", "--json"];
    let run = update(&tenancy, &source, "a22-stale-moved", 1, &more);
    assert_eq!(run.code, 0, "{run:?}");
    let moved = tenancy.raw(REQUESTER, &uri).await;

    let before = ledger(&stage.pool).await;
    let run = update(&tenancy, &source, "a22-stale-again", 1, &more[..1]);
    assert_eq!(
        run,
        refused_with("trust-sources update", "stale_revision", SOURCE_STALE)
    );
    let disable = |revision: &str, more: &[&str]| {
        let mut flags = vec![
            "--tenant",
            TENANT,
            "--source",
            id,
            "--expected-revision",
            revision,
        ];
        flags.extend(more);
        tenancy.requester.run(&["trust-sources", "disable"], &flags)
    };
    let run = disable("1", &[]);
    assert_eq!(
        run,
        refused_with("trust-sources disable", "stale_revision", SOURCE_STALE)
    );
    assert_unchanged(
        "the stale update and disable",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(tenancy.raw(REQUESTER, &uri).await, moved);

    let run = disable("2", &["--json"]);
    let read = tenancy.raw(REQUESTER, &uri).await;
    assert_eq!(run, ok(printed_json(&read)));
    let disabled: Value = serde_json::from_str(&read).unwrap();
    let members = (&disabled["status"], &disabled["revision"]);
    assert_eq!(members, (&json!("disabled"), &json!(3)), "{read}");
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_to("trust_source")
    );
    tenancy.finish().await;
}

/// With the gate off, the requester's acknowledged keyset version create is
/// applied at once (201): the text output is the version's members as its
/// read serves them and `result: applied`, disabled at revision 1
/// (`created_version`); its acknowledged enable at 1 is applied at once
/// (200): `--json` prints the version as read, enabled at revision 2
/// (`enabled_version`). Each changed the version and audit tables only,
/// with its own event `success_widening`.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_creates_and_enables_a_keyset_version_at_once_with_the_gate_off() {
    let tenancy = untoggled().await;
    assert_gate_off(&tenancy).await;
    let body = tenancy.body(&version_text());
    let id = created_version(&tenancy, &body).await;
    enabled_version(&tenancy, &id).await;
    tenancy.finish().await;
}

/// A keyset version write at a revision the version has left: the version
/// is created (1) and enabled (2) at once; an acknowledged enable and a
/// disable, each at `--expected-revision 1`, are the service's 409
/// `stale_revision`, exit 1 with the stale hint, nothing on standard
/// output, the ledger unchanged and the version still enabled at 2. The
/// control: the disable at 2 applies at once, `--json` printing the
/// version as read, `disabled` at revision 3, the version and audit tables
/// changed.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_keyset_version_enable_and_disable_at_a_stale_revision_are_refused() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    let body = tenancy.body(&version_text());
    let id = created_version(&tenancy, &body).await;
    enabled_version(&tenancy, &id).await;
    let uri = version_uri(&id);
    let enabled = tenancy.raw(REQUESTER, &uri).await;

    let before = ledger(&stage.pool).await;
    let flags = version_flags(&id, "1", &["--acknowledge-widening"]);
    let run = tenancy
        .requester
        .run(&["keyset-versions", "enable"], &flags);
    assert_eq!(
        run,
        refused_with("keyset-versions enable", "stale_revision", VERSION_STALE)
    );
    let disable = ["keyset-versions", "disable"];
    let run = tenancy
        .requester
        .run(&disable, &version_flags(&id, "1", &[]));
    assert_eq!(
        run,
        refused_with("keyset-versions disable", "stale_revision", VERSION_STALE)
    );
    assert_unchanged(
        "the stale enable and disable",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(tenancy.raw(REQUESTER, &uri).await, enabled);

    let run = tenancy
        .requester
        .run(&disable, &version_flags(&id, "2", &["--json"]));
    let read = tenancy.raw(REQUESTER, &uri).await;
    assert_eq!(run, ok(printed_json(&read)));
    let disabled: Value = serde_json::from_str(&read).unwrap();
    let members = (&disabled["status"], &disabled["revision"]);
    assert_eq!(members, (&json!("disabled"), &json!(3)), "{read}");
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_to("trust_keyset_version")
    );
    tenancy.finish().await;
}

/// A keyset version create at the 128 KiB cap, the gate off. A file of
/// `CAP` minus 27 bytes, whose body with the appended acknowledgement (28
/// bytes) would be `CAP` plus one, is exit 3 before any connection,
/// `--body: with the members its flags add, the body is larger than 131072
/// bytes` (the proposal's `BodyError::TooLarge`), nothing on standard
/// output; that body, sent by the requester's harness client, is the
/// service's 400 `invalid_request`; each with the ledger unchanged. The
/// control: the file one byte shorter, whose body sent is exactly `CAP`
/// bytes, is created at once (`created_version`).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_keyset_version_create_over_the_128_kib_cap_is_refused_and_one_at_it_is_created()
 {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    assert_eq!(ACKNOWLEDGED.len(), 28);
    let over = padded_version(CAP - ACKNOWLEDGED.len() + 1);
    let before = ledger(&stage.pool).await;
    let path = tenancy.body(&over);
    let run = tenancy.requester.run(
        &["keyset-versions", "create"],
        &[
            "--tenant",
            TENANT,
            "--keyset",
            KEYSET,
            "--body",
            &path,
            "--acknowledge-widening",
        ],
    );
    assert_eq!(
        run,
        Run {
            code: 3,
            stdout: String::new(),
            stderr: "skyoauth-operator: remote keyset-versions create: --body: with the members \
                     its flags add, the body is larger than 131072 bytes\n"
                .to_owned(),
        }
    );
    let sent = format!("{}{ACKNOWLEDGED}}}", over.strip_suffix('}').unwrap());
    assert_eq!(sent.len(), CAP + 1);
    let uri = KEYSET_VERSIONS
        .replace("{tenant}", TENANT)
        .replace("{keyset}", KEYSET);
    let request = Request::post(&uri, sent.into_bytes()).header("Content-Type", "application/json");
    let answer = stage.once(REQUESTER, request).await;
    assert_wire_error(
        &answer,
        &wire_error("invalid_request"),
        "the body over the cap",
    );
    assert_unchanged(
        "the bodies over the cap",
        &before,
        &ledger(&stage.pool).await,
    );

    let at_cap = padded_version(CAP - ACKNOWLEDGED.len());
    let id = created_version(&tenancy, &tenancy.body(&at_cap)).await;
    let read: Value =
        serde_json::from_str(&tenancy.raw(REQUESTER, &version_uri(&id)).await).unwrap();
    assert_eq!(read["provenance"], json!({"supplied_by": "a22"}), "{read}");
    tenancy.finish().await;
}
