//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: a tenant's remote keyset version writes of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 2b, the keyset-version
//! writes, as built"), the create and the enable pending under the gate and
//! approved with `remote operations approve --tenant`, the disable applied
//! at once, run as a process over real mutual TLS on the stage of
//! [`super::binary_tenant_fixture`] ([`tenancy`]): the requester is
//! `ten_a`'s `trust_admin` [`REQUESTER`], the approver the instance
//! `security_admin` `SECOND`, and the keyset [`KEYSET`] of `ten_a` is
//! seeded. The same writes applied at once with the gate off are
//! [`super::a22_binary_writes_direct`]'s.
//!
//! **What is asserted** is as in [`super::a22_binary_writes_tenant`]: a
//! pending write's standard output is the documented pending lines of the
//! operation `SECOND` then reads, whose digest the contract's preimage
//! reproduces; an approve's standard output the version byte for byte as
//! the listener serves its read afterwards and `result: applied`, at
//! revision 1 for the create (the operation's `expected_revision` 0) and
//! `expected_revision` plus one for the enable. Applied writes change the
//! tables they write and no other; every refusal leaves the tables and the
//! audit chain as they were (`super::ledger`), each with a positive
//! control.
//!
//! **What is not claimed.** The exits 5 and 6 of the writes and decisions
//! are the operator's own tests' (`operator/tests/cli/`); a real listener
//! does not give them. The keyset create's conflicts are
//! [`super::a22_binary_writes_conflicts`]'s, and its reads
//! [`super::a22_binary_keyset_reads`]'s.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use serde_json::{Value, json};

use super::{
    a22_binary::Run,
    binary_tenant_fixture::{
        KEYSET, REQUESTER, TENANT, plan, printed_json, tenancy, unacknowledged, version_text,
        version_uri,
    },
    ledger::{assert_unchanged, changed_tables, ledger},
};

// ---------------------------------------------------------------------------
// The tests

/// The keyset version writes through the binary. A create without
/// `--acknowledge-widening` and an enable without it are exit 1
/// `widening_not_acknowledged` with the hint (the proposal's PR 2b: "the
/// service gates every create and every enable as a widening"), each with
/// the ledger unchanged; acknowledged, each is pending (a create at
/// `expected_revision` 0, an enable at the version's 1), and `SECOND`'s
/// approve applies it: the disabled version at revision 1, then the
/// version enabled at 2, each printed byte for byte as the version's read.
/// The disable at 2 applies at once (200): `--json` prints the version as
/// read, `disabled` at revision 3.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_creates_enables_and_disables_a_keyset_version() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let body = tenancy.body(&version_text());
    let keyset = ["--tenant", TENANT, "--keyset", KEYSET];
    let create = ["keyset-versions", "create"];
    let before = ledger(&stage.pool).await;
    let mut flags = keyset.to_vec();
    flags.extend(["--body", body.as_str()]);
    let run = tenancy.requester.run(&create, &flags);
    assert_eq!(run, unacknowledged("keyset-versions create"));
    assert_unchanged(
        "the unacknowledged create",
        &before,
        &ledger(&stage.pool).await,
    );
    flags.push("--acknowledge-widening");
    let run = tenancy.requester.run(&create, &flags);
    let pending = (REQUESTER, "trust_keyset_version_create", 0);
    let operation = tenancy.pending(&run, Some(TENANT), pending).await;
    let id = plan(&operation)["version_id"].as_str().unwrap().to_owned();
    let uri = version_uri(&id);
    let requested = ledger(&stage.pool).await;
    let version = tenancy.approved(&operation, Some(TENANT), &uri).await;
    assert_eq!(
        (&version["status"], &version["revision"]),
        (&json!("disabled"), &json!(1))
    );
    let written = [
        "administrative_operation",
        "audit_chain_head",
        "audit_event",
        "trust_keyset_version",
    ];
    assert_eq!(
        changed_tables(&requested, &ledger(&stage.pool).await),
        written
    );

    let mut version_flags = keyset.to_vec();
    version_flags.extend(["--version", id.as_str(), "--expected-revision"]);
    let with = |more: &[&'static str]| [&version_flags[..], more].concat();
    let enable = ["keyset-versions", "enable"];
    let before = ledger(&stage.pool).await;
    let run = tenancy.requester.run(&enable, &with(&["1"]));
    assert_eq!(run, unacknowledged("keyset-versions enable"));
    assert_unchanged(
        "the unacknowledged enable",
        &before,
        &ledger(&stage.pool).await,
    );
    let run = tenancy
        .requester
        .run(&enable, &with(&["1", "--acknowledge-widening"]));
    let pending = (REQUESTER, "trust_keyset_version_enable", 1);
    let operation = tenancy.pending(&run, Some(TENANT), pending).await;
    assert_eq!(plan(&operation)["version_id"], json!(id));
    let version = tenancy.approved(&operation, Some(TENANT), &uri).await;
    assert_eq!(
        (&version["status"], &version["revision"]),
        (&json!("enabled"), &json!(2))
    );

    let before = ledger(&stage.pool).await;
    let run = tenancy
        .requester
        .run(&["keyset-versions", "disable"], &with(&["2", "--json"]));
    let body = tenancy.raw(REQUESTER, &uri).await;
    let object: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(3))
    );
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: printed_json(&body),
            stderr: String::new(),
        }
    );
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        ["audit_chain_head", "audit_event", "trust_keyset_version"]
    );
    tenancy.finish().await;
}
