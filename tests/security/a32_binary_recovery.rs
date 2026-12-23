//! A32's replayed and expired recovery with the built `skyoauth-operator`
//! binary as the client of the deployment-local transport.
//!
//! The binary, the stage and the stored-state checks are
//! [`super::binary_local_fixture`]'s: the transport on a socket of this
//! process's UID and the admin listener over mutual TLS, on one fresh
//! database per test; every refusal is checked against the shared ledger
//! (`security::ledger`), taken before it. The binary is the file
//! `SKYOAUTH_OPERATOR_BIN` names, which must be set: the tests fail, never
//! skip, without it.
//!
//! - A replayed restore, and a challenge of the retired epoch, through the
//!   binary (`a32_neg_a_replayed_recovery_through_the_binary_is_not_restorable`).
//! - A challenge at its expiry and after it, through the binary, with the
//!   transport's own clock; a microsecond before it restores
//!   (`a32_neg_an_expired_recovery_through_the_binary_is_not_restorable`).

use std::time::Duration;

use skyoauth_operator::local::OperationState;

use super::{
    binary_local_fixture::{
        Issue, NEW_LEAF, NEW_SEED, SEED, STRANGER, THIRD_SEED, TTL, stage, t0_micros,
    },
    local_fixture::recovery_key,
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};

// ---------------------------------------------------------------------------
// Replayed and expired recovery

/// Through the binary: two challenges issued at epoch 1 (for [`NEW_LEAF`]
/// and [`STRANGER`]), the first signed, restored. Then the same response
/// again, the same challenge signed by the rotated key (outside the
/// workstation), and the second challenge, of the retired epoch, signed by
/// the old key with `sign` and by the new one, are each `not_restorable`
/// at the preview and the restore and write nothing; the reconcile of the
/// first is `committed` and of the second `never_commits` (`retired`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_replayed_recovery_through_the_binary_is_not_restorable() {
    let stage = stage().await;
    let first = stage.first_bootstrap();
    let ids = stage.bootstrap(&first).await;
    let issue = stage.issue(&stage.leaf_spki(NEW_LEAF), CLIENT_CA_2_REF, NEW_SEED, 1);
    // A third recovery key: the first restore makes NEW_SEED the current key.
    // That restore advances the epoch and the expected revision together, so
    // this challenge is stale in both; the test does not say which refuses it.
    let stale = stage.issue(&stage.leaf_spki(STRANGER), CLIENT_CA_REF, THIRD_SEED, 1);
    let response = stage.sign(&issue, SEED);
    stage.restore(
        &issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );

    let stale_by_old = stage.sign(&stale, SEED);
    for (what, replay) in [
        ("the same response", response.clone()),
        (
            "the same challenge signed by the rotated key",
            stage.raw_response(&issue, NEW_SEED),
        ),
        (
            "a challenge of the retired epoch signed by the old key",
            stale_by_old,
        ),
        (
            "a challenge of the retired epoch signed by the new key",
            stage.raw_response(&stale, NEW_SEED),
        ),
    ] {
        stage.assert_not_restorable(&replay, what).await;
    }
    for (issue, state, verdict) in [
        (&issue, OperationState::Restored, "committed"),
        (&stale, OperationState::Retired, "never_commits"),
    ] {
        assert_eq!(
            stage.status_of(&issue.issued.operation_id).operation_state,
            Some(state)
        );
        let run = stage.local.online(
            "status",
            stage.server.path(),
            vec![
                "--reconcile".into(),
                "restore".into(),
                "--challenge".into(),
                issue.file.clone().into(),
            ],
        );
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.contains(&format!("\nverdict: {verdict}\n")),
            "{run:?}"
        );
    }
    let state = stage.state();
    assert_eq!(
        (
            state.recovery_key_epoch,
            state.recovery_public_key.as_deref()
        ),
        (Some(2), Some(&recovery_key(NEW_SEED).as_bytes()[..]))
    );
    stage.finish().await;
}

/// Through the binary, with the transport's own clock (an injected test
/// clock, the service's `now`, never the caller's): a challenge issued at
/// [`T0`] and signed by `sign` within its TTL is `not_restorable` at the
/// preview and the restore once the transport's clock is at its
/// `expires_at` (`now < expires_at` restores, identity-registry 5.2), and
/// after it, beyond the transport's transaction timeout, writing nothing;
/// its reconcile is `ask_again_after` at the expiry and `expired` after
/// it, and its state stays unconsumed (`expiring`, then `expired`). A
/// second challenge, issued and signed the same way, restores a
/// microsecond before its expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_an_expired_recovery_through_the_binary_is_not_restorable() {
    let stage = stage().await;
    let first = stage.first_bootstrap();
    let ids = stage.bootstrap(&first).await;
    let late = stage.issue(&stage.leaf_spki(STRANGER), CLIENT_CA_REF, NEW_SEED, 1);
    assert_eq!(
        late.issued.expires_at,
        t0_micros() + i64::try_from(TTL.as_micros()).unwrap()
    );
    let late_response = stage.sign(&late, SEED);

    stage.clock.advance(TTL);
    assert_eq!(stage.now_micros(), late.issued.expires_at);
    stage
        .assert_not_restorable(&late_response, "at the expiry")
        .await;
    let reconcile = |issue: &Issue| {
        stage.local.online(
            "status",
            stage.server.path(),
            vec![
                "--reconcile".into(),
                "restore".into(),
                "--challenge".into(),
                issue.file.clone().into(),
            ],
        )
    };
    assert_eq!(
        stage.status_of(&late.issued.operation_id).operation_state,
        Some(OperationState::Expiring)
    );
    let run = reconcile(&late);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(
        run.stdout.contains("\nverdict: ask_again_after\n"),
        "{run:?}"
    );

    // Beyond the transport's transaction timeout (the fixture's
    // `default_limits`: 60 seconds).
    stage.clock.advance(Duration::from_secs(61));
    stage
        .assert_not_restorable(&late_response, "after the expiry")
        .await;
    assert_eq!(
        stage.status_of(&late.issued.operation_id).operation_state,
        Some(OperationState::Expired)
    );
    let run = reconcile(&late);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(
        run.stdout
            .contains("\nverdict: expired\nnext: issue a new challenge; not final\n"),
        "{run:?}"
    );
    let state = stage.state();
    assert_eq!(state.recovery_key_epoch, Some(1));

    // The control: a microsecond before its expiry, a challenge restores.
    let issue = stage.issue(&stage.leaf_spki(NEW_LEAF), CLIENT_CA_2_REF, NEW_SEED, 1);
    let response = stage.sign(&issue, SEED);
    stage.clock.advance(TTL - Duration::from_micros(1));
    assert_eq!(stage.now_micros(), issue.issued.expires_at - 1);
    stage.restore(
        &issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    stage.finish().await;
}
