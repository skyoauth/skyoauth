//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the instance egress allowlist commands of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 4a, the egress allowlist
//! reads, as built" and "S9b PR 4b, the egress allowlist writes, as
//! built"), `remote egress-allowlist list`, `get`, `create`, `enable` and
//! `disable`, and the approve of their pending operations with `remote
//! operations approve`, run as a process over real mutual TLS on the stage
//! of [`super::a22_tls_writes`]. The operator's own tests
//! (`operator/tests/remote/reads.rs`, `operator/tests/remote/egress_writes.rs`,
//! `operator/tests/cli/remote_egress.rs`,
//! `operator/tests/cli/remote_egress_writes.rs`) run the same commands
//! against scripted bytes; here the service's own routes answer
//! (`service/src/admin_http/egress.rs`), so a route, a member, a page rule,
//! a status or an error code that the binary and the service understand
//! differently fails.
//!
//! **Two stages.** With the gate off ([`instance`]): the bootstrapped
//! instance, whose `widening_second_approver` is off, `FIRST` and `SECOND`
//! instance `security_admin`s and [`AUDITOR`] an instance `auditor`, so an
//! acknowledged create or enable applies at once. With the gate on
//! ([`tenancy`], [`super::a22_binary_writes_tenant`]'s): `OTHER` and `SECOND`
//! instance `security_admin`s, `ten_a`'s `trust_admin` `REQUESTER`, the gate
//! turned on through the binaries, and the seeded enabled `oidc_discovery`
//! entry of [`DISCOVERY`]; an acknowledged create or enable is pending,
//! `OTHER` requests and `SECOND` approves. The read tests seed their entries
//! with the registry's bare writer; every entry a write test writes is
//! written through the binary, and no operation is seeded. The binary runs
//! as in [`super::a22_binary`] (`SKYOAUTH_OPERATOR_BIN`, which must be set:
//! the tests fail otherwise).
//!
//! **What is asserted**, from the contract (`docs/contracts/public-api.md`,
//! the rows `/admin/v1/egress-allowlist`, `/admin/v1/egress-allowlist/{entry}`
//! and the instance approve) and the proposal: a `--json` read prints the
//! listener's body for the same request byte for byte with `"result":"ok"`
//! last, a text read the five members as `NAME: value` lines; a page lists
//! every entry, disabled ones included, by ID byte-wise, the server's default
//! page of 100, its `next` the last ID of a full page, else `null`, so a full
//! last page is followed by an empty one; an applied write prints the entry
//! as the listener then serves it with `result: applied` (`"result":"applied"`
//! last with `--json`) and changes the entry table and the audit chain only;
//! a pending write prints the pending lines of the operation the listener
//! then serves (its digest the contract's preimage), writes the operation and
//! its event only, and its plan is the entry's five members; the approve
//! prints the plan's entry. Each refusal is exit 1 with the server's code and
//! the proposal's hint, nothing on standard output, the tables and the audit
//! chain as they were, and has a positive control.
//!
//! **What is not claimed.** The exits 5 and 6 (an answer lost or cut, a
//! contradiction, a 202 to a disable, a shape the service never sends) are
//! the operator's own tests'; a real listener does not give them. An enable
//! of a stored destination the rule refuses (409 `conflict`) needs an entry
//! written outside the service; `single_actor_mode` and a destination the
//! rule refuses (400) are not here.
//!
//! **A22 partial: no claim.** Like the other A22 tests, these are
//! registered on A22's planned M1a stage and count for nothing until it
//! says otherwise.

use std::{collections::BTreeSet, fmt::Write as _, ops::Range};

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{EGRESS_ALLOWLIST, EGRESS_ENTRY},
    persistence::registry::{self, AdminRole, EgressPurpose, NewEgressAllowlistEntry, Status},
};

use super::{
    a22_binary::{Run, Workstation, refused},
    a22_binary_writes::{approve, outcome, refusal, review, workstation},
    a22_binary_writes_tenant::{DISCOVERY, OTHER, plan, printed_json, tenancy, unacknowledged},
    a22_tls_writes::{FIRST, SECOND, Stage, assert_ok, stage},
    ledger::{assert_unchanged, changed_tables, ledger},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};
use crate::harness::admin_tls::Request;

/// An instance `auditor`, under `client_ca`: no egress allowlist route is
/// its (the contract: "Instance `security_admin`, for the `GET` too").
const AUDITOR: &str = "client_p256";
const FAMILY: &str = "egress-allowlist";
/// The members of an entry, in the contract's order.
const MEMBERS: [&str; 5] = ["id", "purpose", "exact_destination", "status", "revision"];
/// The server's default page (the proposal's PR 4a: a list sends no
/// `limit`, "and the server's default page (100) is read").
const PAGE: usize = 100;

/// The tables an applied entry write changes.
const WRITTEN: [&str; 3] = ["audit_chain_head", "audit_event", "egress_allowlist_entry"];
/// The tables a pending request changes: its operation and its event.
const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];
/// The tables the approval of an egress operation changes.
const APPROVED: [&str; 4] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
    "egress_allowlist_entry",
];

/// The hint after a create's `conflict` (the proposal's PR 4b,
/// "Refusals").
const CONFLICT_HINT: &str = "if an earlier create may have committed, find it by its purpose and \
     exact_destination (remote egress-allowlist list)";
/// The hint after an approve's `not_approvable` (the proposal's "Messages":
/// read the operation's outcome, `remote operations get`).
const NOT_APPROVABLE_HINT: &str = "if an earlier approve of this operation may have committed, \
     read the operation's outcome (remote operations get)";

// ---------------------------------------------------------------------------
// The stages and helpers

/// The stage with the gate off: `FIRST` and `SECOND` instance
/// `security_admin`s, [`AUDITOR`] an instance `auditor`, and their
/// workstations.
struct Instance {
    stage: Stage,
    first: Workstation,
    auditor: Workstation,
}

async fn instance() -> Instance {
    let stage = stage().await;
    let sec = AdminRole::SecurityAdmin;
    stage.enroll(FIRST, CLIENT_CA_REF, sec).await;
    stage.enroll(SECOND, CLIENT_CA_2_REF, sec).await;
    stage
        .enroll(AUDITOR, CLIENT_CA_REF, AdminRole::Auditor)
        .await;
    Instance {
        first: workstation(&stage, FIRST),
        auditor: workstation(&stage, AUDITOR),
        stage,
    }
}

/// The bytes of the 200 answer to `GET uri`, `SECOND` presenting.
async fn raw(stage: &Stage, uri: &str) -> String {
    let answer = stage.once(SECOND, Request::get(uri)).await;
    assert_ok(&answer, uri);
    String::from_utf8(answer.body.to_vec()).unwrap()
}

fn entry_uri(id: &str) -> String {
    EGRESS_ENTRY.replace("{entry}", id)
}

/// The ID of the `n`th seeded entry: three digits, so that the byte-wise
/// order of the IDs is `n`'s.
fn id(n: usize) -> String {
    format!("egr_p{n:03}")
}

/// Seeds the entries `range` ([`id`]): the three purposes in turn, every
/// second one disabled, each a destination of its own.
async fn seed(stage: &Stage, range: Range<usize>) {
    for n in range {
        let purpose = [
            EgressPurpose::OidcDiscovery,
            EgressPurpose::Jwks,
            EgressPurpose::TokenReview,
        ][n % 3];
        let status = [Status::Enabled, Status::Disabled][n % 2];
        let entry = NewEgressAllowlistEntry {
            id: id(n),
            purpose,
            exact_destination: format!("https://egress{n:03}.example/keys"),
            status,
        };
        registry::test_support::create_egress_allowlist_entry(&stage.pool, &entry)
            .await
            .unwrap();
    }
}

/// A read's `--json` output: the answer's `body`, `"result":"ok"` last.
fn printed_ok(body: &str) -> String {
    let head = body.strip_suffix('}').unwrap_or_else(|| panic!("{body}"));
    format!("{head},\"result\":\"ok\"}}\n")
}

/// The text output of `entry` (as read): one `NAME: value` line per member
/// in the contract's order, each value as JSON (every value here is
/// printable ASCII), then `result: RESULT`.
fn entry_text(entry: &Value, result: &str) -> String {
    let object = entry.as_object().unwrap();
    assert_eq!(object.len(), MEMBERS.len(), "{entry}");
    let mut text = MEMBERS.iter().fold(String::new(), |mut text, name| {
        writeln!(text, "{name}: {}", object[*name]).unwrap();
        text
    });
    writeln!(text, "result: {result}").unwrap();
    text
}

/// `entry` is the entry `id` of `(purpose, destination, status)` at
/// `revision`, exactly the five members.
#[track_caller]
fn assert_entry(entry: &Value, id: &str, (purpose, destination, status): Sent, revision: i64) {
    let expected = json!({
        "id": id, "purpose": purpose, "exact_destination": destination,
        "status": status, "revision": revision,
    });
    assert_eq!(entry, &expected);
}

/// A create's `--purpose`, `--exact-destination` and `--status`.
type Sent = (&'static str, &'static str, &'static str);

/// `remote egress-allowlist create` of `sent` by `workstation`, with
/// `--acknowledge-widening` if `acknowledged`, then `more`.
fn create(workstation: &Workstation, sent: Sent, acknowledged: bool, more: &[&str]) -> Run {
    let (purpose, destination, status) = sent;
    let mut flags = vec![
        "--purpose",
        purpose,
        "--exact-destination",
        destination,
        "--status",
        status,
    ];
    if acknowledged {
        flags.push("--acknowledge-widening");
    }
    flags.extend(more);
    workstation.run(&[FAMILY, "create"], &flags)
}

/// `remote egress-allowlist VERB --entry ID --expected-revision N`, then
/// `more`.
fn status_write(
    workstation: &Workstation,
    verb: &str,
    id: &str,
    revision: i64,
    more: &[&str],
) -> Run {
    let revision = revision.to_string();
    let mut flags = vec!["--entry", id, "--expected-revision", &revision];
    flags.extend(more);
    workstation.run(&[FAMILY, verb], &flags)
}

/// `run` is an applied write (`--json` if `json`): exit 0, nothing on
/// standard error, and standard output the entry as the listener then serves
/// its read, `result: applied` (`"result":"applied"`) last. The entry.
async fn applied(stage: &Stage, run: &Run, json: bool) -> Value {
    let id: Option<String> = if json {
        serde_json::from_str::<Value>(&run.stdout)
            .ok()
            .and_then(|printed| printed["id"].as_str().map(str::to_owned))
    } else {
        let line = run
            .stdout
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("id: "));
        line.and_then(|id| serde_json::from_str(id).ok())
    };
    let id = id.unwrap_or_else(|| panic!("{run:?}"));
    let body = raw(stage, &entry_uri(&id)).await;
    let entry: Value = serde_json::from_str(&body).unwrap();
    let stdout = if json {
        printed_json(&body)
    } else {
        entry_text(&entry, "applied")
    };
    assert_eq!(
        run,
        &Run {
            code: 0,
            stdout,
            stderr: String::new(),
        }
    );
    entry
}

/// The exit 1 of `remote egress-allowlist COMMAND` refused `code`, then the
/// line `hint`.
fn refused_with(command: &str, code: &str, hint: &str) -> Run {
    let mut run = refused(&format!("{FAMILY} {command}"), code);
    writeln!(run.stderr, "{hint}").unwrap();
    run
}

/// `run` is the `stale_revision` of an enable or a disable: exit 1, nothing
/// on standard output, the refusal and one hint line to read the entry. The
/// proposal fixes the hint's start (the "Messages" sentence: "if an earlier
/// attempt of this write may have committed, read the ...") and its command
/// (PR 4b: "the hint to read the entry (`remote egress-allowlist get`)"),
/// not its middle words.
#[track_caller]
fn assert_stale(run: &Run, command: &str) {
    let head = refusal(&format!("{FAMILY} {command}"), "stale_revision");
    assert_eq!((run.code, run.stdout.as_str()), (1, ""), "{run:?}");
    let hint = run
        .stderr
        .strip_prefix(&head)
        .unwrap_or_else(|| panic!("{run:?}"));
    assert_eq!(hint.lines().count(), 1, "{run:?}");
    assert!(
        hint.starts_with("if an earlier attempt of this write may have committed, read the ")
            && hint.ends_with(" (remote egress-allowlist get)\n"),
        "{run:?}"
    );
}

/// `remote egress-allowlist list --json` from the first page through
/// `next` and `--after` to `next: null`: each page's IDs and `next`. Each
/// page is one line, the listener's body for the same request (the binary
/// sends `after` alone) with `"result":"ok"` last, exactly the members
/// `egress_allowlist`, `next` and `result`, each entry exactly the five.
async fn walk(stage: &Stage, workstation: &Workstation) -> Vec<(Vec<String>, Value)> {
    let mut pages = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let mut more = vec!["--json".to_owned()];
        let mut uri = EGRESS_ALLOWLIST.to_owned();
        if let Some(after) = &after {
            more.push(format!("--after={after}"));
            uri = format!("{uri}?after={after}");
        }
        let more: Vec<&str> = more.iter().map(String::as_str).collect();
        let run = workstation.run(&[FAMILY, "list"], &more);
        let body = raw(stage, &uri).await;
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: printed_ok(&body),
                stderr: String::new(),
            },
            "{uri}"
        );
        let page: Value = serde_json::from_str(&run.stdout).unwrap();
        let keys = |value: &Value| -> BTreeSet<String> {
            value.as_object().unwrap().keys().cloned().collect()
        };
        let members = ["egress_allowlist", "next", "result"].map(str::to_owned);
        assert_eq!(keys(&page), BTreeSet::from(members), "{uri}");
        let entries = page["egress_allowlist"].as_array().unwrap();
        for entry in entries {
            assert_eq!(keys(entry), BTreeSet::from(MEMBERS.map(str::to_owned)));
        }
        let ids = entries
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned());
        pages.push((ids.collect(), page["next"].clone()));
        assert!(pages.len() <= 3, "the pages do not end: {pages:?}");
        match page["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => return pages,
        }
    }
}

// ---------------------------------------------------------------------------
// The reads

/// The list through the binary, at the contract's page rule: an empty
/// allowlist is `egress_allowlist: 0`, `next: null`, `result: ok` (text);
/// 100 entries are one full page whose `next` is its last ID, followed by an
/// empty page with `null`; 101 are a full page and a page of the last one,
/// `null`. Each page is the listener's body for the same request byte for
/// byte; the disabled entries are listed with the enabled ones.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_pages_through_the_egress_allowlist_the_listener_serves() {
    let instance = instance().await;
    let stage = &instance.stage;
    let run = instance.first.run(&[FAMILY, "list"], &[]);
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: "egress_allowlist: 0\nnext: null\nresult: ok\n".to_owned(),
            stderr: String::new(),
        }
    );
    let ids = |range: Range<usize>| range.map(id).collect::<Vec<_>>();
    seed(stage, 0..PAGE).await;
    assert_eq!(
        walk(stage, &instance.first).await,
        [(ids(0..PAGE), json!(id(PAGE - 1))), (vec![], Value::Null)]
    );
    seed(stage, PAGE..PAGE + 1).await;
    assert_eq!(
        walk(stage, &instance.first).await,
        [
            (ids(0..PAGE), json!(id(PAGE - 1))),
            (ids(PAGE..PAGE + 1), Value::Null)
        ]
    );
    instance.stage.finish().await;
}

/// The get through the binary, and its refusals. The controls: `get` of a
/// seeded entry prints its five members as text lines and, with `--json`,
/// the listener's body byte for byte. An entry that does not exist is exit 1
/// `not_found`; the instance `auditor`'s list and get are exit 1 `forbidden`
/// (the routes are an instance `security_admin`'s, the `GET` too); each with
/// the ledger unchanged, and the `security_admin`'s list still reads both
/// entries afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_get_of_an_absent_entry_is_not_found_and_an_auditors_read_forbidden() {
    let instance = instance().await;
    let stage = &instance.stage;
    seed(stage, 0..2).await;
    let get = [FAMILY, "get"];
    for n in 0..2 {
        let body = raw(stage, &entry_uri(&id(n))).await;
        let entry: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(entry["id"], id(n), "{body}");
        let run = instance.first.run(&get, &["--entry", &id(n)]);
        let expected = Run {
            code: 0,
            stdout: entry_text(&entry, "ok"),
            stderr: String::new(),
        };
        assert_eq!(run, expected);
        let run = instance.first.run(&get, &["--entry", &id(n), "--json"]);
        assert_eq!(run.stdout, printed_ok(&body), "{run:?}");
    }

    let before = ledger(&stage.pool).await;
    let run = instance.first.run(&get, &["--entry", "egr_absent"]);
    assert_eq!(run, refused("egress-allowlist get", "not_found"));
    let run = instance.auditor.run(&[FAMILY, "list"], &[]);
    assert_eq!(run, refused("egress-allowlist list", "forbidden"));
    let run = instance.auditor.run(&get, &["--entry", &id(0)]);
    assert_eq!(run, refused("egress-allowlist get", "forbidden"));
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    assert_eq!(
        walk(stage, &instance.first).await,
        [(vec![id(0), id(1)], Value::Null)]
    );
    instance.stage.finish().await;
}

// ---------------------------------------------------------------------------
// The writes with the gate off

/// A create applied at once (201), and the refusals before it. Without
/// `--acknowledge-widening` a create is exit 1 `widening_not_acknowledged`
/// with the widening hint (the contract: "gate on or off"), and the
/// `auditor`'s is exit 1 `forbidden`, the ledger unchanged. Acknowledged, an
/// enabled `jwks` entry is applied, printed as text, and the same
/// destination under another purpose, disabled, with `--json`: each the
/// entry the listener then serves, at revision 1, with the purpose,
/// destination and status sent, each changing the entry table and the audit
/// chain only. The pair is unique: a repeated create of the `jwks` pair,
/// enabled or disabled, is exit 1 `conflict` with the proposal's hint, the
/// ledger unchanged, and the list holds the two entries only.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_creates_entries_applied_at_once_with_the_gate_off() {
    let instance = instance().await;
    let stage = &instance.stage;
    let jwks: Sent = ("jwks", "https://jwks.example/a22/keys", "enabled");
    let before = ledger(&stage.pool).await;
    let run = create(&instance.first, jwks, false, &[]);
    assert_eq!(run, unacknowledged("egress-allowlist create"));
    let run = create(&instance.auditor, jwks, true, &[]);
    assert_eq!(run, refused("egress-allowlist create", "forbidden"));
    assert_unchanged("the refused creates", &before, &ledger(&stage.pool).await);

    let run = create(&instance.first, jwks, true, &[]);
    let entry = applied(stage, &run, false).await;
    let first_id = entry["id"].as_str().unwrap().to_owned();
    assert!((1..=255).contains(&first_id.len()), "{entry}");
    assert_entry(&entry, &first_id, jwks, 1);
    let created = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&before, &created), WRITTEN);

    let discovery: Sent = ("oidc_discovery", jwks.1, "disabled");
    let run = create(&instance.first, discovery, true, &["--json"]);
    let entry = applied(stage, &run, true).await;
    let second_id = entry["id"].as_str().unwrap().to_owned();
    assert_ne!(second_id, first_id);
    assert_entry(&entry, &second_id, discovery, 1);
    let before = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&created, &before), WRITTEN);

    for status in ["enabled", "disabled"] {
        let run = create(&instance.first, ("jwks", jwks.1, status), true, &[]);
        assert_eq!(
            run,
            refused_with("create", "conflict", CONFLICT_HINT),
            "{status}"
        );
    }
    assert_unchanged("the repeated creates", &before, &ledger(&stage.pool).await);
    let mut ids = vec![first_id, second_id];
    ids.sort();
    assert_eq!(walk(stage, &instance.first).await, [(ids, Value::Null)]);
    instance.stage.finish().await;
}

/// An enable and a disable applied at once (200), at `--expected-revision`.
/// The entry: a disabled create, at revision 1. The refusals, each with the
/// ledger unchanged: an enable without `--acknowledge-widening` (exit 1
/// `widening_not_acknowledged` and its hint); an enable and a disable at
/// revision 2 (exit 1 `stale_revision`, the hint to read the entry); both of
/// an entry that does not exist (exit 1 `not_found`, no hint); the
/// `auditor`'s disable (`forbidden`); and a disable at revision 0, exit 2
/// before any connection (the proposal: "`--expected-revision` from 1").
/// Then the enable at 1, the disable at 2 and the enable at 3 (a re-enable)
/// each print the entry as served, at the next revision with the status
/// written (the last as text), each changing the entry table and the audit
/// chain only.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_enables_and_disables_an_entry_at_its_expected_revision() {
    let instance = instance().await;
    let stage = &instance.stage;
    let first = &instance.first;
    let sent: Sent = (
        "token_review",
        "https://k8s.example/apis/tokenreviews",
        "disabled",
    );
    let run = create(first, sent, true, &["--json"]);
    let entry = applied(stage, &run, true).await;
    let id = entry["id"].as_str().unwrap().to_owned();
    assert_entry(&entry, &id, sent, 1);

    let before = ledger(&stage.pool).await;
    let run = status_write(first, "enable", &id, 1, &[]);
    assert_eq!(run, unacknowledged("egress-allowlist enable"));
    let ack = ["--acknowledge-widening"];
    assert_stale(&status_write(first, "enable", &id, 2, &ack), "enable");
    assert_stale(&status_write(first, "disable", &id, 2, &[]), "disable");
    for (verb, more) in [("enable", &ack[..]), ("disable", &[])] {
        let run = status_write(first, verb, "egr_absent", 1, more);
        assert_eq!(run, refused(&format!("{FAMILY} {verb}"), "not_found"));
    }
    let run = status_write(&instance.auditor, "disable", &id, 1, &[]);
    assert_eq!(run, refused("egress-allowlist disable", "forbidden"));
    let run = status_write(first, "disable", &id, 0, &[]);
    assert_eq!((run.code, run.stdout.as_str()), (2, ""), "{run:?}");
    assert_unchanged("the refused writes", &before, &ledger(&stage.pool).await);

    for (verb, revision, status, json) in [
        ("enable", 1, "enabled", true),
        ("disable", 2, "disabled", true),
        ("enable", 3, "enabled", false),
    ] {
        let before = ledger(&stage.pool).await;
        let mut more = if verb == "enable" {
            ack.to_vec()
        } else {
            vec![]
        };
        if json {
            more.push("--json");
        }
        let run = status_write(first, verb, &id, revision, &more);
        let entry = applied(stage, &run, json).await;
        assert_entry(&entry, &id, (sent.0, sent.1, status), revision + 1);
        let after = ledger(&stage.pool).await;
        assert_eq!(
            changed_tables(&before, &after),
            WRITTEN,
            "{verb} at {revision}"
        );
    }
    instance.stage.finish().await;
}

// ---------------------------------------------------------------------------
// The writes with the gate on

/// A create pending (202) with the gate on, approved by a second
/// `security_admin`. Without `--acknowledge-widening` it is exit 1
/// `widening_not_acknowledged` with the hint, and `ten_a`'s `trust_admin`
/// (no instance role) is exit 1 `forbidden`, the ledger unchanged. With it,
/// `OTHER`'s create is pending: the pending lines of an
/// `egress_allowlist_entry_create` of the instance at `expected_revision` 0,
/// its plan exactly the entry's ID, purpose, destination and status sent and
/// the requester's credential, the operation's tables changed and no entry
/// (`get` of the plan's ID is exit 1 `not_found`). `OTHER`'s own approve is
/// exit 1 `forbidden` after the review, the ledger and the operation
/// unchanged; `SECOND`'s applies it: the plan's entry at revision 1, printed
/// byte for byte as its read, the operation, audit and entry tables changed.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_create_pending_with_the_gate_on_is_approved_by_a_second_admin() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let sent: Sent = ("jwks", "https://jwks.example/a22/gated", "enabled");
    let before = ledger(&stage.pool).await;
    let run = create(&tenancy.other, sent, false, &[]);
    assert_eq!(run, unacknowledged("egress-allowlist create"));
    let run = create(&tenancy.requester, sent, true, &[]);
    assert_eq!(run, refused("egress-allowlist create", "forbidden"));
    assert_unchanged("the refused creates", &before, &ledger(&stage.pool).await);

    let run = create(&tenancy.other, sent, true, &[]);
    let kind = (OTHER, "egress_allowlist_entry_create", 0);
    let operation = tenancy.pending(&run, None, kind).await;
    let requested = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&before, &requested), REQUESTED);
    let entry_id = plan(&operation)["entry_id"].as_str().unwrap().to_owned();
    let expected_plan = json!({
        "entry_id": entry_id, "purpose": sent.0, "exact_destination": sent.1,
        "status": sent.2, "requester_credential_id": format!("crd_{OTHER}"),
    });
    assert_eq!(plan(&operation), expected_plan);
    let run = tenancy.other.run(&[FAMILY, "get"], &["--entry", &entry_id]);
    assert_eq!(run, refused("egress-allowlist get", "not_found"));

    let run = approve(&tenancy.other, &operation, &[]);
    let stderr = format!(
        "{}{}",
        review(&operation),
        refusal("operations approve", "forbidden")
    );
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr,
        }
    );
    assert_unchanged(
        "the requester's approve",
        &requested,
        &ledger(&stage.pool).await,
    );
    let id = operation["id"].as_str().unwrap();
    assert_eq!(tenancy.operation(None, id).await, operation);

    let entry = tenancy
        .approved(&operation, None, &entry_uri(&entry_id))
        .await;
    assert_entry(&entry, &entry_id, sent, 1);
    let after = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&requested, &after), APPROVED);
    tenancy.finish().await;
}

/// An enable pending with the gate on, approved, and a disable that applies
/// at once all the same. The entry: a disabled create, pending and approved
/// (revision 1). An enable without the flag is exit 1
/// `widening_not_acknowledged` and an acknowledged one at revision 2 exit 1
/// `stale_revision` (the pending request reads the entry first), the ledger
/// unchanged. The acknowledged enable at 1 is pending: an
/// `egress_allowlist_entry_enable` at `expected_revision` 1, its plan the
/// stored entry (status `disabled`), the entry unchanged; `SECOND`'s approve
/// prints it enabled at revision 2. The disable at 2 is applied (200, never
/// gated): disabled at 3, the entry table and the audit chain changed, no
/// operation.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_enable_pending_with_the_gate_on_is_approved_and_a_disable_applies_at_once()
 {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let other = &tenancy.other;
    let sent: Sent = (
        "token_review",
        "https://k8s.example/apis/tokenreviews",
        "disabled",
    );
    let run = create(other, sent, true, &[]);
    let kind = (OTHER, "egress_allowlist_entry_create", 0);
    let operation = tenancy.pending(&run, None, kind).await;
    let id = plan(&operation)["entry_id"].as_str().unwrap().to_owned();
    let uri = entry_uri(&id);
    let entry = tenancy.approved(&operation, None, &uri).await;
    assert_entry(&entry, &id, sent, 1);

    let before = ledger(&stage.pool).await;
    let run = status_write(other, "enable", &id, 1, &[]);
    assert_eq!(run, unacknowledged("egress-allowlist enable"));
    let ack = ["--acknowledge-widening"];
    assert_stale(&status_write(other, "enable", &id, 2, &ack), "enable");
    assert_unchanged("the refused enables", &before, &ledger(&stage.pool).await);

    let run = status_write(other, "enable", &id, 1, &ack);
    let kind = (OTHER, "egress_allowlist_entry_enable", 1);
    let operation = tenancy.pending(&run, None, kind).await;
    let expected_plan = json!({
        "entry_id": id, "purpose": sent.0, "exact_destination": sent.1,
        "status": "disabled", "requester_credential_id": format!("crd_{OTHER}"),
    });
    assert_eq!(plan(&operation), expected_plan);
    let requested = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&before, &requested), REQUESTED);
    let stored: Value = serde_json::from_str(&raw(stage, &uri).await).unwrap();
    assert_entry(&stored, &id, sent, 1);

    let entry = tenancy.approved(&operation, None, &uri).await;
    assert_entry(&entry, &id, (sent.0, sent.1, "enabled"), 2);
    let approved = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&requested, &approved), APPROVED);

    let run = status_write(other, "disable", &id, 2, &["--json"]);
    let entry = applied(stage, &run, true).await;
    assert_entry(&entry, &id, sent, 3);
    assert_eq!(
        changed_tables(&approved, &ledger(&stage.pool).await),
        WRITTEN
    );
    tenancy.finish().await;
}

/// A repeated create with the gate on is another open operation, and its
/// approve is the server's 409 `not_approvable` (the contract: "pending,
/// the request checks no unique key and the approval is 409
/// `not_approvable`"). `OTHER` creates one pair twice, and the seeded
/// `oidc_discovery` pair once: three pending operations, each with an entry
/// ID of its own. The control: `SECOND` approves the first (exit 0, the
/// entry). The approves of the repeat and of the seeded pair's create are
/// each exit 1 after the review, `not_approvable` with its hint, nothing on
/// standard output, the ledger unchanged and the operation still pending;
/// the list holds the seeded entry and the first's only. The requester can
/// still cancel the repeat (exit 0, `cancelled`).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_repeated_create_with_the_gate_on_is_another_operation_whose_approve_is_not_approvable()
 {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let sent: Sent = ("jwks", "https://jwks.example/a22/twice", "enabled");
    let seeded: Sent = ("oidc_discovery", DISCOVERY, "enabled");
    let mut operations = Vec::new();
    for sent in [sent, sent, seeded] {
        let run = create(&tenancy.other, sent, true, &[]);
        let kind = (OTHER, "egress_allowlist_entry_create", 0);
        operations.push(tenancy.pending(&run, None, kind).await);
    }
    let ids: BTreeSet<String> = operations
        .iter()
        .map(|operation| operation["id"].to_string())
        .collect();
    let plans: Vec<Value> = operations.iter().map(plan).collect();
    let entries: BTreeSet<String> = plans
        .iter()
        .map(|plan| plan["entry_id"].to_string())
        .collect();
    assert_eq!((ids.len(), entries.len()), (3, 3), "{operations:?}");

    let first_id = plans[0]["entry_id"].as_str().unwrap();
    let entry = tenancy
        .approved(&operations[0], None, &entry_uri(first_id))
        .await;
    assert_entry(&entry, first_id, sent, 1);

    let before = ledger(&stage.pool).await;
    for operation in &operations[1..] {
        let run = approve(&tenancy.approver, operation, &[]);
        let stderr = format!(
            "{}{}{NOT_APPROVABLE_HINT}\n",
            review(operation),
            refusal("operations approve", "not_approvable")
        );
        let expected = Run {
            code: 1,
            stdout: String::new(),
            stderr,
        };
        assert_eq!(run, expected, "{}", operation["id"]);
        let id = operation["id"].as_str().unwrap();
        assert_eq!(tenancy.operation(None, id).await, *operation);
        assert_eq!(outcome(stage, id).await, "pending");
    }
    assert_unchanged("the repeats' approves", &before, &ledger(&stage.pool).await);
    // `egr_a22_tenant`: the entry of `DISCOVERY` that `tenancy` seeds.
    let mut listed = vec!["egr_a22_tenant".to_owned(), first_id.to_owned()];
    listed.sort();
    assert_eq!(walk(stage, &tenancy.other).await, [(listed, Value::Null)]);

    let repeat = &operations[1];
    let id = repeat["id"].as_str().unwrap();
    let run = tenancy
        .other
        .run(&["operations", "cancel"], &["--operation", id]);
    let expected = Run {
        code: 0,
        stdout: format!(
            "id: {}\noutcome: \"cancelled\"\nresult: applied\n",
            repeat["id"]
        ),
        stderr: review(repeat),
    };
    assert_eq!(run, expected);
    assert_eq!(outcome(stage, id).await, "cancelled");
    tenancy.finish().await;
}
