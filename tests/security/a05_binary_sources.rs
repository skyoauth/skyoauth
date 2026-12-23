//! A05 with the built `skyoauth-operator` binary against the real admin
//! listener: the egress allowlist refusals of a tenant's trust source
//! writes, sent by `remote trust-sources create` and `update`
//! (`docs/proposals/operator-cli-remote.md`, "S9b PR 1b-b, the trust-source
//! writes, as built"), approved or refused at `remote operations approve
//! --tenant`, with the entries disabled and enabled again by `remote
//! egress-allowlist disable` and `enable`, run as a process over real mutual
//! TLS on the stage of [`super::binary_tenant_fixture`], with
//! `widening_second_approver` off ([`untoggled`]) and on ([`tenancy`]).
//! [`super::a05_wire`] sends the create and change refusals with the
//! harness's client and the gate off; [`super::a05`] pins the registry's
//! reasons at library level; [`super::a22_binary_writes_conflicts`] has a
//! create with no entry at all and a create's approve after an entry
//! disabled by the registry's bare writer.
//!
//! **The entries.** The stage's enabled `oidc_discovery` entry of
//! [`DISCOVERY`], and five more seeded with the registry's bare writer as
//! the stage seeds it ([`stage`]): an enabled `oidc_discovery` entry of
//! [`SECOND_DISCOVERY`], a disabled one of [`DISABLED_DISCOVERY`], an
//! enabled `jwks` entry of [`JWKS_ONLY`] and enabled `token_review` entries
//! of [`TOKEN_REVIEW`] and [`SECOND_TOKEN_REVIEW`]. The entries a test
//! disables or enables again go through the binary (the egress allowlist
//! entry's `PATCH`, by the instance `security_admin` `OTHER`).
//!
//! **What is expected**, from `docs/contracts/public-api.md` (the rows
//! `/admin/v1/tenants/{tenant}/trust-sources` and `.../{source}`) and
//! identity-registry IR-152, never from what the service answers: a
//! `discovery_url` or `token_review_endpoint` with no enabled egress entry
//! of its purpose is 409 `conflict`, on create and on change, checked at
//! the request whether the write applies or goes pending ("a changed
//! destination is checked as a create's"); a destination not in canonical
//! form is 400 `invalid_request`; "a disable or a write leaving them
//! unchanged is never rejected for a missing entry"; and at the approve of
//! a pending write "the egress allowlist refusals at the approve stay 409
//! `conflict`, an instance-level entry change fixes them" (for an update,
//! "the other errors are the create's", the contract's inference). The
//! binary's side (the proposal's "Messages"): a create's `conflict` adds
//! the hint to find the source by its name; an update's `conflict`, a 400
//! and an approve's `conflict` add nothing; `widening_not_acknowledged`
//! adds its hint; an approve's refusal follows its ten review lines.
//!
//! **Why a refusal is the intended guard's.** Each refused body differs from
//! a control body only in the destination (and, where named, a rename or
//! a disable), and the control is sent through the same binary and
//! credential before and after the refusals: applied with the gate off,
//! pending and then approved with it on. With the gate on, an exit 1 in
//! place of the pending lines shows the entry check refusing at the request
//! before anything is queued; at the approve, the same pending operation is
//! applied once its entry is enabled again, so the refusal was the entry's.
//! Each refusal leaves the ledger (every table and the audit chain's head,
//! `super::ledger`), the operation and the source's read as they were.
//! The wire carries the code only: an applied write and an approve also
//! meet the `0011` guard `trust_source_egress_enabled` at the insert or
//! update, so with the gate off and at the approve these tests do not tell
//! the service's entry check from that floor ([`super::a05`] does, at
//! library level); the gate-on request, which writes no source, has no
//! floor behind its check.
//!
//! **Not covered here.** The discovered `jwks_uri` and the fetch through a
//! disabled entry need the fetcher, which does not exist (see
//! [`super::a05`]). The binary's exits 5 and 6 are the operator's own
//! tests'.
//!
//! **A05 partial: no claim.** Registered on A05's planned M1a stage, these
//! count for nothing. The binary runs as in [`super::a22_binary`]
//! (`SKYOAUTH_OPERATOR_BIN`, which must be set: the tests fail otherwise).

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{EGRESS_ENTRY, TRUST_SOURCES},
    persistence::registry::{self, EgressPurpose, NewEgressAllowlistEntry, Status},
};

use super::{
    a05_binary::{Gate, assert_refused},
    a05_wire::{
        DISABLED_DISCOVERY, JWKS_ONLY, SECOND_DISCOVERY, TOKEN_REVIEW, UNLISTED,
        UNLISTED_TOKEN_REVIEW, UNSAFE, k8s_body, oidc_body,
    },
    a22_binary::{Run, refused},
    a22_binary_operators::refused_with,
    a22_binary_writes::{approve, outcome, refusal, review},
    a22_tls_writes::SECOND,
    binary_tenant_fixture::{
        DISCOVERY, OTHER, REQUESTER, TENANT, Tenancy, plan, printed_json, source_uri,
        unacknowledged, update_text,
    },
    ledger::{assert_unchanged, changed_tables, ledger},
};

/// The hint of a trust source create refused `conflict` (the proposal's PR
/// 1b-b "Messages": find the source by its natural key, its name).
const SOURCE_CONFLICT: &str = "if an earlier create may have committed, find it by its natural \
                               key (its name, in remote trust-sources list --tenant)";

/// The second `token_review` destination, the TokenReview change control's.
const SECOND_TOKEN_REVIEW: &str = "https://k8s-second.a05.example:6443/";

/// The entries [`stage`] writes: ID, purpose, destination, status.
const SEEDED: [(&str, EgressPurpose, &str, Status); 5] = [
    (
        "egr_second",
        EgressPurpose::OidcDiscovery,
        SECOND_DISCOVERY,
        Status::Enabled,
    ),
    (
        "egr_disabled",
        EgressPurpose::OidcDiscovery,
        DISABLED_DISCOVERY,
        Status::Disabled,
    ),
    ("egr_jwks", EgressPurpose::Jwks, JWKS_ONLY, Status::Enabled),
    (
        "egr_review",
        EgressPurpose::TokenReview,
        TOKEN_REVIEW,
        Status::Enabled,
    ),
    (
        "egr_review_second",
        EgressPurpose::TokenReview,
        SECOND_TOKEN_REVIEW,
        Status::Enabled,
    ),
];

/// The stage of `gate` with [`SEEDED`] written by the registry's bare
/// writer, as the stage writes its own entry.
async fn stage(gate: Gate) -> Tenancy {
    let tenancy = gate.stage().await;
    for (id, purpose, destination, status) in SEEDED {
        registry::test_support::create_egress_allowlist_entry(
            &tenancy.stage.pool,
            &NewEgressAllowlistEntry {
                id: id.into(),
                purpose,
                exact_destination: destination.into(),
                status,
            },
        )
        .await
        .unwrap();
    }
    tenancy
}

/// `body` (an acknowledged create of `a05_wire`) without its
/// `acknowledge_widening`: only the flag gives it.
fn text(mut body: Value) -> String {
    let acknowledged = body.as_object_mut().unwrap().remove("acknowledge_widening");
    assert_eq!(acknowledged, Some(json!(true)));
    body.to_string()
}

fn oidc(name: &str, discovery_url: &str) -> String {
    text(oidc_body(name, discovery_url))
}

fn k8s(name: &str, endpoint: &str) -> String {
    text(k8s_body(name, endpoint))
}

/// The full replacement of `stored` with `changes`, without
/// `expected_revision` (the flag gives it).
fn change_text(stored: &Value, changes: &[(&str, Value)]) -> String {
    let name = stored["name"].as_str().unwrap();
    let mut body: Value = serde_json::from_str(&update_text(stored, name)).unwrap();
    for (member, value) in changes {
        assert!(body.get(*member).is_some(), "{member}");
        body[*member] = value.clone();
    }
    body.to_string()
}

/// `REQUESTER`'s `trust-sources create` of `text`, then `more`.
fn create(tenancy: &Tenancy, text: &str, more: &[&str]) -> Run {
    let body = tenancy.body(text);
    let mut flags = vec!["--tenant", TENANT, "--body", &body];
    flags.extend(more);
    tenancy.requester.run(&["trust-sources", "create"], &flags)
}

/// `REQUESTER`'s `trust-sources update` of `stored` to `text` at its
/// revision, then `more`.
fn update(tenancy: &Tenancy, stored: &Value, text: &str, more: &[&str]) -> Run {
    let body = tenancy.body(text);
    let revision = stored["revision"].to_string();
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

const ACK: &str = "--acknowledge-widening";

/// `run` (with `--json`) applied a write at once: exit 0, nothing on
/// standard error, standard output the source as its read then serves it
/// with `"result":"applied"` last. The source.
async fn applied(tenancy: &Tenancy, run: &Run, what: &str) -> Value {
    let printed: Value =
        serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("{what}: {run:?}"));
    let read = tenancy
        .raw(REQUESTER, &source_uri(printed["id"].as_str().unwrap()))
        .await;
    let expected = Run {
        code: 0,
        stdout: printed_json(&read),
        stderr: String::new(),
    };
    assert_eq!(run, &expected, "{what}");
    serde_json::from_str(&read).unwrap()
}

/// The write `send` (given its extra flags) of `kind` at `revision` applies:
/// with the gate off at once (`--json`), with it on pending and then by
/// `SECOND`'s approve. It changes the source's table and the audit chain
/// (and the operation's table with the gate on). The source.
async fn written(
    tenancy: &Tenancy,
    gate: Gate,
    (kind, revision): (&str, i64),
    send: impl Fn(&[&str]) -> Run,
    what: &str,
) -> Value {
    let before = ledger(&tenancy.stage.pool).await;
    let (source, mut expected) = match gate {
        Gate::Off => (
            applied(tenancy, &send(&[ACK, "--json"]), what).await,
            vec![],
        ),
        Gate::On => {
            let run = send(&[ACK]);
            let pending = (REQUESTER, kind, revision);
            let operation = tenancy.pending(&run, Some(TENANT), pending).await;
            let plan = plan(&operation);
            let id = plan.get("id").or(plan.get("source_id")).unwrap();
            let uri = source_uri(id.as_str().unwrap());
            let source = tenancy.approved(&operation, Some(TENANT), &uri).await;
            (source, vec!["administrative_operation"])
        }
    };
    assert_eq!(source["revision"], revision + 1, "{what}: {source}");
    expected.extend(["audit_chain_head", "audit_event", "trust_source"]);
    let after = ledger(&tenancy.stage.pool).await;
    assert_eq!(changed_tables(&before, &after), expected, "{what}");
    source
}

/// The create of `text` applies (see [`written`]).
async fn created(tenancy: &Tenancy, gate: Gate, text: &str, what: &str) -> Value {
    let send = |more: &[&str]| create(tenancy, text, more);
    written(tenancy, gate, ("trust_source_create", 0), send, what).await
}

/// The change of `stored` by `changes` applies (see [`written`]).
async fn changed(
    tenancy: &Tenancy,
    gate: Gate,
    stored: &Value,
    changes: &[(&str, Value)],
    what: &str,
) -> Value {
    let text = change_text(stored, changes);
    let send = |more: &[&str]| update(tenancy, stored, &text, more);
    let revision = stored["revision"].as_i64().unwrap();
    let source = written(tenancy, gate, ("trust_source_update", revision), send, what).await;
    for (member, value) in changes {
        assert_eq!(&source[*member], value, "{what}: {member}");
    }
    source
}

// ---------------------------------------------------------------------------
// The create

/// The controls of the create: an `oidc_discovery` source on the stage's
/// entry and a `kubernetes_token_review` source on the enabled
/// `token_review` entry.
async fn create_controls(tenancy: &Tenancy, gate: Gate, tag: &str) {
    let what = format!("the oidc_discovery control {tag} ({gate:?})");
    let source = created(
        tenancy,
        gate,
        &oidc(&format!("a05-oidc-{tag}"), DISCOVERY),
        &what,
    )
    .await;
    assert_eq!(source["discovery_url"], DISCOVERY, "{what}");
    let what = format!("the kubernetes_token_review control {tag} ({gate:?})");
    let text = k8s(&format!("a05-k8s-{tag}"), TOKEN_REVIEW);
    let source = created(tenancy, gate, &text, &what).await;
    assert_eq!(source["token_review_endpoint"], TOKEN_REVIEW, "{what}");
}

async fn creates(gate: Gate) {
    let tenancy = stage(gate).await;
    let list = TRUST_SOURCES.replace("{tenant}", TENANT);
    create_controls(&tenancy, gate, "before").await;
    let name = "a05-refused";
    let conflict = refused_with("trust-sources create", "conflict", SOURCE_CONFLICT);
    let invalid = refused("trust-sources create", "invalid_request");
    let mut table: Vec<(String, String, &Run)> = Vec::new();
    for (what, destination) in [
        ("no entry", UNLISTED),
        ("only a disabled entry", DISABLED_DISCOVERY),
        ("only an enabled jwks entry", JWKS_ONLY),
        ("only an enabled token_review entry", TOKEN_REVIEW),
    ] {
        let what = format!("an oidc_discovery create whose discovery_url has {what}");
        table.push((what, oidc(name, destination), &conflict));
    }
    for (what, endpoint) in [
        ("no entry", UNLISTED_TOKEN_REVIEW),
        ("only an enabled oidc_discovery entry", DISCOVERY),
    ] {
        let what = format!("a kubernetes_token_review create whose endpoint has {what}");
        table.push((what, k8s(name, endpoint), &conflict));
    }
    for (what, destination) in UNSAFE {
        table.push((
            format!("an oidc_discovery create on {what}"),
            oidc(name, destination),
            &invalid,
        ));
        let what = format!("a kubernetes_token_review create on {what}");
        table.push((what, k8s(name, destination), &invalid));
    }
    for (what, text, expected) in &table {
        let what = format!("{what} ({gate:?})");
        let send = || create(&tenancy, text, &[ACK]);
        assert_refused(&tenancy, &what, (REQUESTER, &list), send, expected).await;
    }
    let text = oidc(name, DISCOVERY);
    let send = || create(&tenancy, &text, &[]);
    let what = format!("a create on the listed destination without the flag ({gate:?})");
    let expected = unacknowledged("trust-sources create");
    assert_refused(&tenancy, &what, (REQUESTER, &list), send, &expected).await;
    create_controls(&tenancy, gate, "after").await;
    tenancy.finish().await;
}

/// The trust source create through the binary with the gate off. The
/// controls, before and after: an `oidc_discovery` source on an enabled
/// `oidc_discovery` entry's destination and a `kubernetes_token_review`
/// source on an enabled `token_review` entry's, each applied at once (exit
/// 0, revision 1). Each refused, the ledger and the sources' list
/// unchanged: a `discovery_url` with no entry, with only a disabled entry,
/// or with only an enabled `jwks` or `token_review` entry of exactly that
/// destination, and a `token_review_endpoint` with no entry or with only an
/// `oidc_discovery` one, each exit 1 `conflict` with the create's hint;
/// each of `a05_wire`'s non-canonical destinations as either member, exit
/// 1 `invalid_request` with no hint; the listed create without
/// `--acknowledge-widening`, exit 1 `widening_not_acknowledged` with its
/// hint. An entry check that took an entry of another purpose, or a
/// disabled one, would apply the refused create.
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_trust_source_create_without_an_enabled_matching_egress_entry_is_refused_with_the_gate_off()
 {
    creates(Gate::Off).await;
}

/// The same creates with `widening_second_approver` on: the controls are
/// pending and approved by a distinct instance `security_admin`; each
/// refused create is the same exit 1 at the request (the entry check runs
/// "pending or not"), never pending: no operation, no event.
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_trust_source_create_without_an_enabled_matching_egress_entry_is_refused_with_the_gate_on()
 {
    creates(Gate::On).await;
}

// ---------------------------------------------------------------------------
// The change

/// `OTHER`'s `egress-allowlist disable` of the entry `id` at `revision`:
/// applied at once whatever the gate (exit 0), the entry disabled at
/// `revision` plus one.
async fn disable_entry(tenancy: &Tenancy, id: &str, revision: i64) {
    let revision_text = revision.to_string();
    let flags = [
        "--entry",
        id,
        "--expected-revision",
        &revision_text,
        "--json",
    ];
    let run = tenancy.other.run(&["egress-allowlist", "disable"], &flags);
    let read = tenancy
        .raw(SECOND, &EGRESS_ENTRY.replace("{entry}", id))
        .await;
    let expected = Run {
        code: 0,
        stdout: printed_json(&read),
        stderr: String::new(),
    };
    assert_eq!(run, expected, "the disable of {id}");
    let entry: Value = serde_json::from_str(&read).unwrap();
    let state = (&entry["status"], &entry["revision"]);
    assert_eq!(state, (&json!("disabled"), &json!(revision + 1)), "{entry}");
}

async fn changes(gate: Gate) {
    let tenancy = stage(gate).await;
    let what = format!("the stored oidc_discovery source ({gate:?})");
    let stored = created(&tenancy, gate, &oidc("a05-change", DISCOVERY), &what).await;
    let what = format!("the stored kubernetes_token_review source ({gate:?})");
    let review = created(&tenancy, gate, &k8s("a05-change-k8s", TOKEN_REVIEW), &what).await;

    let conflict = refused("trust-sources update", "conflict");
    let invalid = refused("trust-sources update", "invalid_request");
    let mut table: Vec<(String, &Value, String, &Run)> = Vec::new();
    for (what, destination) in [
        ("no entry", UNLISTED),
        ("only a disabled entry", DISABLED_DISCOVERY),
        ("only an enabled jwks entry", JWKS_ONLY),
        ("only an enabled token_review entry", TOKEN_REVIEW),
    ] {
        let moved = ("discovery_url", json!(destination));
        for (how, more) in [
            ("alone", vec![]),
            ("with a rename", vec![("name", json!("a05-renamed"))]),
            ("with a disable", vec![("status", json!("disabled"))]),
        ] {
            let mut changes = vec![moved.clone()];
            changes.extend(more);
            let what = format!("a change to a discovery_url with {what}, {how}");
            table.push((what, &stored, change_text(&stored, &changes), &conflict));
        }
    }
    for (what, endpoint) in [
        ("no entry", UNLISTED_TOKEN_REVIEW),
        ("only an enabled oidc_discovery entry", DISCOVERY),
    ] {
        let changes = [("token_review_endpoint", json!(endpoint))];
        let what = format!("a change to a token_review_endpoint with {what}");
        table.push((what, &review, change_text(&review, &changes), &conflict));
    }
    for (what, destination) in UNSAFE {
        let changes = [("discovery_url", json!(destination))];
        let what = format!("a change to {what}");
        table.push((what, &stored, change_text(&stored, &changes), &invalid));
    }
    for (what, source, text, expected) in &table {
        let what = format!("{what} ({gate:?})");
        let uri = source_uri(source["id"].as_str().unwrap());
        let send = || update(&tenancy, source, text, &[ACK]);
        assert_refused(&tenancy, &what, (REQUESTER, &uri), send, expected).await;
    }
    let text = change_text(&stored, &[("discovery_url", json!(SECOND_DISCOVERY))]);
    let send = || update(&tenancy, &stored, &text, &[]);
    let what = format!("a change to a listed destination without the flag ({gate:?})");
    let uri = source_uri(stored["id"].as_str().unwrap());
    let expected = unacknowledged("trust-sources update");
    assert_refused(&tenancy, &what, (REQUESTER, &uri), send, &expected).await;

    // The controls: each member moved to another enabled entry's
    // destination of its purpose.
    let moved = [("discovery_url", json!(SECOND_DISCOVERY))];
    let what = format!("the move to the second oidc_discovery entry ({gate:?})");
    let moved = changed(&tenancy, gate, &stored, &moved, &what).await;
    let second = [("token_review_endpoint", json!(SECOND_TOKEN_REVIEW))];
    let what = format!("the move to the second token_review entry ({gate:?})");
    changed(&tenancy, gate, &review, &second, &what).await;

    // The second entry disabled (never gated): a rename that leaves
    // discovery_url unchanged still applies, and so does a disable-only
    // full replace, which applies at once whatever the gate (IR-152).
    disable_entry(&tenancy, "egr_second", 1).await;
    let renamed = [("name", json!("a05-renamed-on-disabled"))];
    let what = format!("a rename through the disabled entry ({gate:?})");
    let renamed = changed(&tenancy, gate, &moved, &renamed, &what).await;
    assert_eq!(renamed["discovery_url"], SECOND_DISCOVERY);
    let before = ledger(&tenancy.stage.pool).await;
    let text = change_text(&renamed, &[("status", json!("disabled"))]);
    let what = format!("a disable-only update through the disabled entry ({gate:?})");
    let off = applied(
        &tenancy,
        &update(&tenancy, &renamed, &text, &["--json"]),
        &what,
    )
    .await;
    let state = (&off["status"], &off["revision"]);
    let revision = renamed["revision"].as_i64().unwrap() + 1;
    assert_eq!(state, (&json!("disabled"), &json!(revision)), "{what}");
    let after = ledger(&tenancy.stage.pool).await;
    let expected = ["audit_chain_head", "audit_event", "trust_source"];
    assert_eq!(changed_tables(&before, &after), expected, "{what}");
    tenancy.finish().await;
}

/// The trust source change through the binary with the gate off, on an
/// `oidc_discovery` source on the stage's entry and a
/// `kubernetes_token_review` source on the `token_review` entry, each
/// created through the binary. Each refused, the ledger and the source's
/// read unchanged: its `discovery_url` changed to one with no entry, only a
/// disabled entry, or only a `jwks` or `token_review` entry (alone, with a
/// rename, with a disable), and its `token_review_endpoint` changed to one
/// with no entry or only an `oidc_discovery` one, each exit 1 `conflict`
/// with no hint; a non-canonical `discovery_url`, exit 1 `invalid_request`;
/// a change to a listed destination without the flag, exit 1
/// `widening_not_acknowledged` with its hint. The controls: the
/// `discovery_url` moved to the second enabled `oidc_discovery` entry's
/// destination and the `token_review_endpoint` to the second enabled
/// `token_review` entry's, each applied (exit 0).
/// With that second entry then disabled through the binary, a rename that
/// leaves `discovery_url` unchanged and a disable-only full replace each
/// apply (IR-152: neither is "rejected for a missing entry").
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_trust_source_change_without_an_enabled_matching_egress_entry_is_refused_with_the_gate_off()
 {
    changes(Gate::Off).await;
}

/// The same changes with `widening_second_approver` on: every refused
/// change is the same exit 1 at the request, never pending; the controls,
/// the rename through the disabled entry included, are pending and then
/// approved by a distinct instance `security_admin` (the approve checks no
/// destination the change leaves unchanged); the disable-only full replace
/// applies at once ("a disable-only update is never gated").
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_trust_source_change_without_an_enabled_matching_egress_entry_is_refused_with_the_gate_on()
 {
    changes(Gate::On).await;
}

// ---------------------------------------------------------------------------
// The approve

/// `SECOND`'s approve of `operation` is exit 1 after its review, `refused
/// by the server: conflict` and no hint, nothing on standard output; the
/// ledger and the operation as they were, still pending.
async fn assert_approve_conflict(tenancy: &Tenancy, operation: &Value, what: &str) {
    let before = ledger(&tenancy.stage.pool).await;
    let run = approve(&tenancy.approver, operation, &["--tenant", TENANT]);
    let expected = Run {
        code: 1,
        stdout: String::new(),
        stderr: format!(
            "{}{}",
            review(operation),
            refusal("operations approve", "conflict")
        ),
    };
    assert_eq!(run, expected, "{what}");
    assert_unchanged(what, &before, &ledger(&tenancy.stage.pool).await);
    let id = operation["id"].as_str().unwrap();
    assert_eq!(
        &tenancy.operation(Some(TENANT), id).await,
        operation,
        "{what}"
    );
    assert_eq!(outcome(&tenancy.stage, id).await, "pending", "{what}");
}

/// The pending write `run` of `kind` at `revision`: the operation.
async fn pending(tenancy: &Tenancy, run: &Run, kind: &str, revision: i64) -> Value {
    let pending = (REQUESTER, kind, revision);
    tenancy.pending(run, Some(TENANT), pending).await
}

/// With `widening_second_approver` on, the entries a pending write names
/// are disabled between its request and its approve, through the binary
/// (`egress-allowlist disable` by the instance `security_admin` `OTHER`).
/// Pending (exit 0): an `oidc_discovery` create on the second
/// `oidc_discovery` entry, a `kubernetes_token_review` create on the
/// `token_review` entry, an update moving a stored source's
/// `discovery_url` to the second entry, and a control create on the
/// stage's entry. With the second entry and the `token_review` entry then
/// disabled, `SECOND`'s approve of each of the first three is exit 1 after
/// its review, `refused by the server: conflict` (the contract: "the
/// egress allowlist refusals at the approve stay 409 `conflict`"; for the
/// update, "the other errors are the create's"), the ledger unchanged and
/// the operation still pending; the control's approve applies it. The
/// second entry enabled again through the binary (an acknowledged
/// `egress-allowlist enable`, pending, approved by `SECOND`: "an
/// instance-level entry change fixes them"), the same approves of the
/// update and of the `oidc_discovery` create apply, and the TokenReview
/// create, whose entry stays disabled, is still refused. An approve that
/// skipped the entry check would apply the three writes while their
/// entries are disabled.
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_approve_after_its_egress_entry_is_disabled_is_refused() {
    let tenancy = stage(Gate::On).await;
    let what = "the stored source";
    let stored = created(&tenancy, Gate::On, &oidc("a05-stored", DISCOVERY), what).await;
    let kind = "trust_source_create";
    let run = create(&tenancy, &oidc("a05-second", SECOND_DISCOVERY), &[ACK]);
    let oidc_create = pending(&tenancy, &run, kind, 0).await;
    let run = create(&tenancy, &k8s("a05-review", TOKEN_REVIEW), &[ACK]);
    let k8s_create = pending(&tenancy, &run, kind, 0).await;
    let text = change_text(&stored, &[("discovery_url", json!(SECOND_DISCOVERY))]);
    let run = update(&tenancy, &stored, &text, &[ACK]);
    let moved = pending(&tenancy, &run, "trust_source_update", 1).await;
    let run = create(&tenancy, &oidc("a05-control", DISCOVERY), &[ACK]);
    let control = pending(&tenancy, &run, kind, 0).await;

    disable_entry(&tenancy, "egr_second", 1).await;
    disable_entry(&tenancy, "egr_review", 1).await;
    for (what, operation) in [
        ("the oidc_discovery create", &oidc_create),
        ("the kubernetes_token_review create", &k8s_create),
        ("the update", &moved),
    ] {
        assert_approve_conflict(&tenancy, operation, what).await;
    }
    let uri = |operation: &Value| {
        let plan = plan(operation);
        let id = plan.get("id").or(plan.get("source_id")).unwrap();
        source_uri(id.as_str().unwrap())
    };
    let source = tenancy
        .approved(&control, Some(TENANT), &uri(&control))
        .await;
    assert_eq!(source["discovery_url"], DISCOVERY, "{source}");

    // The second entry enabled again: an acknowledged enable, pending
    // under the gate, approved by SECOND.
    let flags = ["--entry", "egr_second", "--expected-revision", "2", ACK];
    let run = tenancy.other.run(&["egress-allowlist", "enable"], &flags);
    let enable = (OTHER, "egress_allowlist_entry_enable", 2);
    let operation = tenancy.pending(&run, None, enable).await;
    let entry_uri = EGRESS_ENTRY.replace("{entry}", "egr_second");
    let entry = tenancy.approved(&operation, None, &entry_uri).await;
    let state = (&entry["status"], &entry["revision"]);
    assert_eq!(state, (&json!("enabled"), &json!(3)), "{entry}");

    let source = tenancy.approved(&moved, Some(TENANT), &uri(&moved)).await;
    let state = (&source["discovery_url"], &source["revision"]);
    assert_eq!(state, (&json!(SECOND_DISCOVERY), &json!(2)), "{source}");
    let source = tenancy
        .approved(&oidc_create, Some(TENANT), &uri(&oidc_create))
        .await;
    assert_eq!(source["discovery_url"], SECOND_DISCOVERY, "{source}");
    let what = "the kubernetes_token_review create, its entry still disabled";
    assert_approve_conflict(&tenancy, &k8s_create, what).await;
    tenancy.finish().await;
}
