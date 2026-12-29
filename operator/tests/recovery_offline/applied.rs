//! The chain's response applied at the carried clock: the helper's
//! `restore_operator` on a copy of the database the emit job dumped, at a
//! step after the sign job's `signed_at` (or at the challenge's expiry),
//! never at the run's real time. Each test clones the restored database,
//! so they share nothing and run in any order.
//!
//! Expected (A64: "offline recovery via the three-job chain on injected
//! clocks", "wrong-instance challenge"): the response the workstation
//! signed offline verifies with the enrolled recovery key and restores the
//! plan's replacement at epoch 2, revoking the bootstrap credential; the
//! same response again is refused (`Consumed`); a challenge for another
//! instance is refused by the workstation (`verify-challenge` and `sign`,
//! exit 1, no response written), and the response is refused by the
//! registry of another instance that issued a challenge of the same
//! operation ID at the same clock (`BadSignature`: its `M` names that
//! instance); and the response is refused from the challenge's
//! `expires_at` on (`Expired`) and restores a microsecond before it.

use std::ffi::OsString;

use serde_json::Value;

use super::{
    Chain, Database, TRUST_ANCHOR, TempDir, artifact, helper, identity, operator, read_json,
    test_key, var,
};

/// The flags of the workstation's checks of the chain's challenge: every
/// expectation, from the committed key file and the emit job's `instance`,
/// with `--now` at `now`, for the instance `instance_id`.
fn expectations(chain: &Chain, instance_id: &str, now: i64) -> Vec<OsString> {
    [
        "--challenge".into(),
        artifact("emit", "challenge").into_os_string(),
        "--instance-id".into(),
        instance_id.into(),
        "--epoch".into(),
        chain.recovery_key_epoch.to_string().into(),
        "--replacement-identity".into(),
        identity("rfc8032_test1").into(),
        "--trust-anchor".into(),
        TRUST_ANCHOR.into(),
        "--new-recovery-key".into(),
        test_key("other").1.into(),
        "--now".into(),
        now.to_string().into(),
    ]
    .into()
}

/// Asserts that `restored` is the plan's replacement at epoch 2, the
/// bootstrap credential revoked.
pub(super) fn assert_restored(chain: &Chain, restored: &super::Run) {
    assert_eq!(restored.code, 0, "{restored:?}");
    assert_eq!(restored.line("restored"), chain.operation_id);
    for (name, value) in [
        ("admin_id", "adm_a64_restored"),
        ("credential_id", "crd_a64_restored"),
        ("binding_id", "rb_a64_restored"),
        ("revoked_credential_ids", "crd_a64_first"),
        ("recovery_key_epoch", "2"),
    ] {
        assert_eq!(restored.line(name), value, "{restored:?}");
    }
}

pub(super) fn assert_refused(run: &super::Run, reason: &str) {
    assert_eq!(
        (run.code, run.stdout.as_str()),
        (1, format!("refused: NotRestorable({reason})\n").as_str()),
        "{run:?}"
    );
}

#[test]
fn a64_pos_the_offline_response_restores_at_the_carried_clock() {
    let chain = Chain::read();
    // The workstation's checks pass at the restore's clock too, and the
    // response verifies with the enrolled (epoch 1) recovery key.
    operator(
        &[
            &["verify-challenge".into()],
            &expectations(&chain, &chain.instance_id, chain.applied_at())[..],
        ]
        .concat(),
    )
    .ok("verify-challenge");
    let response = artifact("sign", "response");
    let verified = operator(&[
        OsString::from("verify-response"),
        "--challenge".into(),
        artifact("emit", "challenge").into_os_string(),
        "--response".into(),
        response.clone().into_os_string(),
        "--key".into(),
        test_key("recovery").1.into(),
    ])
    .ok("verify-response");
    assert_eq!(
        verified.line("operation_id"),
        format!("{:?}", chain.operation_id)
    );

    let database = Database::restored("pos");
    assert_restored(&chain, &database.restore(&response, chain.applied_at()));
}

#[test]
fn a64_neg_a_replayed_offline_response_is_refused() {
    let chain = Chain::read();
    let response = artifact("sign", "response");
    let database = Database::restored("replay");
    assert_restored(&chain, &database.restore(&response, chain.applied_at()));
    // The identical retry at once, and the same response later, still
    // inside the TTL.
    for at in [
        chain.applied_at(),
        chain.applied_at() + 1,
        chain.expires_at - 1,
    ] {
        assert_refused(&database.restore(&response, at), "Consumed");
    }
}

#[test]
fn a64_neg_the_offline_response_is_refused_for_another_instance() {
    let chain = Chain::read();
    let other_instance = "019a9f3c-5b2e-7c41-9d8e-0000000a6402";
    assert_ne!(other_instance, chain.instance_id);

    // The workstation: the challenge names the chain's instance, so the
    // check for another one refuses it, and `sign` writes no response.
    let flags = expectations(&chain, other_instance, chain.signed_at);
    let checked = operator(&[&["verify-challenge".into()], &flags[..]].concat());
    assert_eq!(checked.code, 1, "{checked:?}");
    assert_eq!(checked.line("result"), "refused (OtherInstance)");
    let dir = TempDir::new();
    let (seed, _) = test_key("recovery");
    let seed_file = dir.file("seed", format!("{seed}\n").as_bytes(), 0o600);
    let out = dir.path("response");
    let signed = operator(
        &[
            &[
                "sign".into(),
                "--seed-file".into(),
                seed_file.into_os_string(),
                "--out".into(),
                out.clone().into_os_string(),
            ],
            &flags[..],
        ]
        .concat(),
    );
    assert_eq!(signed.code, 1, "{signed:?}");
    assert!(signed.stderr.contains("(OtherInstance)"), "{signed:?}");
    assert!(!out.exists(), "a refused sign writes no response");

    // The registry: another instance issued a challenge of the same
    // operation ID, plan and clock, but its `M` names that instance, so the
    // chain's response does not verify over it.
    let ours = read_json(&artifact("emit", "challenge"));
    let response = artifact("sign", "response");
    let (database, theirs) = issued_again(&chain, "other", other_instance);
    assert_eq!(theirs["operation_id"], ours["operation_id"]);
    assert_ne!(theirs["challenge"], ours["challenge"]);
    assert_refused(
        &database.restore(&response, chain.applied_at()),
        "BadSignature",
    );

    // The control: the same steps for the chain's own instance issue the
    // same `M`, and the response restores there, so the instance is what
    // was refused.
    let (database, same) = issued_again(&chain, "same", &chain.instance_id);
    assert_eq!(same["challenge"], ours["challenge"]);
    assert_restored(&chain, &database.restore(&response, chain.applied_at()));
}

/// A new database in which the instance `instance_id` issued a challenge of
/// the chain's operation ID and clock, and that challenge.
fn issued_again(chain: &Chain, tag: &str, instance_id: &str) -> (Database, Value) {
    let name = Database::name_for(tag);
    let emitted = TempDir::new();
    let issued = emit(chain, &name, instance_id, &emitted).ok("emit again");
    let database = Database { name, fresh: false };
    assert_eq!(issued.line("expires_at"), chain.expires_at.to_string());
    let challenge = read_json(&emitted.path("challenge"));
    (database, challenge)
}

#[test]
fn a64_neg_the_offline_response_is_refused_from_its_expiry() {
    let chain = Chain::read();
    let response = artifact("sign", "response");
    let database = Database::restored("expiry");
    for at in [
        chain.expires_at,
        chain.expires_at + 1,
        chain.expires_at + 60_000_000,
    ] {
        assert_refused(&database.restore(&response, at), "Expired");
    }
    // A refusal writes nothing, so the same copy restores a microsecond
    // before the expiry.
    assert_restored(&chain, &database.restore(&response, chain.expires_at - 1));
}

/// The helper's `emit` into the database `name` for the instance
/// `instance_id`, with the chain's operation ID and clock.
fn emit(chain: &Chain, name: &str, instance_id: &str, out: &TempDir) -> super::Run {
    helper(&[
        OsString::from("emit"),
        "--database".into(),
        name.into(),
        "--instance-id".into(),
        instance_id.into(),
        "--operation-id".into(),
        chain.operation_id.clone().into(),
        "--issued-at".into(),
        chain.issued_at.to_string().into(),
        "--out".into(),
        out.0.clone().into_os_string(),
    ])
}

// The fixture's own guard, not a scenario test: a setup under a name that
// is taken fails and drops nothing. The sentinel is the consumed challenge,
// which only that database holds.
#[test]
fn a_setup_under_a_taken_name_leaves_the_database_alone() {
    let chain = Chain::read();
    let response = artifact("sign", "response");
    let database = Database::restored("taken");
    assert_restored(&chain, &database.restore(&response, chain.applied_at()));

    let out = TempDir::new();
    let template = var("SKYOAUTH_RECOVERY_OFFLINE_DATABASE");
    for refused in [
        helper(&[
            "clone",
            "--template",
            &template,
            "--database",
            &database.name,
        ]),
        helper(&["fresh", "--database", &database.name]),
        emit(&chain, &database.name, &chain.instance_id, &out),
    ] {
        assert_eq!(refused.code, 2, "{refused:?}");
        assert!(refused.stderr.contains("(SQLSTATE 42P04)"), "{refused:?}");
    }
    let name = database.name.clone();
    assert!(std::panic::catch_unwind(|| Database::cloned(name)).is_err());

    assert_refused(&database.restore(&response, chain.applied_at()), "Consumed");
}
