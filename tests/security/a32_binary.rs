//! A32 with the built `skyoauth-operator` binary as the client of both
//! served surfaces, the deployment-local transport on its Unix socket and
//! the admin listener over mutual TLS: one bootstrap and a signed recovery
//! that restores, and the key that restore revoked. `security::a32` tests
//! the registry functions behind the transport, `security::a32_local` the
//! transport with the library's client; these tests and those of
//! `security::a32_binary_bootstrap`, `security::a32_binary_recovery` and
//! `security::a32_binary_forged` add the OP harness component (T13.10).
//!
//! The binary, the stage and the stored-state checks are
//! [`super::binary_local_fixture`]'s: the transport on a socket of this
//! process's UID and the admin listener over mutual TLS, on one fresh
//! database per test; every refusal is checked against the shared ledger
//! (`security::ledger`), taken before it. The binary is the file
//! `SKYOAUTH_OPERATOR_BIN` names, which must be set: the tests fail, never
//! skip, without it. As in [`super::a32_local`], a mutation of the
//! registry's closure check or of its replay guard alone is not visible
//! over the wire, since its second line refuses with the same code;
//! `security::a32` tells those reasons apart.
//!
//! - One bootstrap through the binary, then an operator that reads over
//!   mTLS; a repeat `conflict`; the recovery's `issue-challenge`,
//!   `verify-challenge`, `sign`, `preview` and `restore`, which enrolls the
//!   plan's replacement, revokes the bootstrapped credential and rotates
//!   the recovery key; the replacement reads over mTLS
//!   (`a32_pos_the_binary_bootstraps_once_and_a_signed_recovery_restores`).
//! - The key the restore revoked: at the admin listener the binary's
//!   `unauthenticated`; on the socket a replacement naming it is
//!   `conflict`, and a bootstrap naming it is `conflict` as any bootstrap
//!   is (closure, not revocation); the rotated-away recovery key's signature is
//!   `not_restorable`; each writes nothing
//!   (`a32_neg_a_restored_away_key_is_refused_by_both_served_surfaces`).

use std::{
    ffi::OsString,
    fs,
    time::{Duration, UNIX_EPOCH},
};

use skyoauth_operator::{
    identity::public_identity_of_spki,
    local::{CallError, ErrorCode, OperationState, RestoreVerdict, StatusRequest},
};
use skyoauth_service::persistence::registry::{self, AdminRole, AuthorizedOperator, ChainVerdict};

use super::{
    a22_binary::Run,
    binary_local_fixture::{
        BOOT_LEAF, INSTANCE, NEW_LEAF, NEW_SEED, SEED, STRANGER, THIRD_SEED, assert_only_bootstrap,
        authorize, chain, stage,
    },
    ledger::{assert_unchanged, ledger},
    local_fixture::{ROLES, T0, call, recovery_key},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};

// ---------------------------------------------------------------------------
// One bootstrap, signed recovery restores

/// Through the binary, on one database served by the transport and the
/// admin listener: before the bootstrap, [`BOOT_LEAF`] is the listener's
/// `unauthenticated` (no operator exists); the bootstrap of its key prints
/// the IDs the service wrote, which are the only rows written; the
/// operator then reads over mTLS through the binary's remote commands; a
/// repeat of the bootstrap is `conflict` and writes nothing. The
/// recovery: `issue-challenge` for [`NEW_LEAF`]'s key, `verify-challenge`
/// and `sign` offline with the bootstrap's recovery seed, `preview`
/// (writing nothing), then `restore`, which enrolls exactly the plan's
/// replacement as the instance `security_admin`, revokes the bootstrapped
/// credential at the transport's time, rotates the recovery key to epoch 2
/// with the plan's key, and leaves bootstrap closed; its reconcile is
/// `committed`. [`NEW_LEAF`] then reads over mTLS through the binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_pos_the_binary_bootstraps_once_and_a_signed_recovery_restores() {
    let stage = stage().await;
    stage.assert_unauthenticated(BOOT_LEAF).await;
    let first = stage.first_bootstrap();
    let empty = ledger(&stage.pool).await;
    let ids = stage.bootstrap(&first).await;
    assert_only_bootstrap(&stage.pool, &empty, &ids, &first).await;
    stage.assert_reads(BOOT_LEAF);
    stage.assert_bootstrap_conflict(&first, "a repeat").await;

    let new_spki = stage.leaf_spki(NEW_LEAF);
    let issue = stage.issue(&new_spki, CLIENT_CA_2_REF, NEW_SEED, 1);
    let plan = issue.challenge.plan().clone();
    assert_eq!(
        (&plan.instance_id[..], plan.recovery_key_epoch),
        (INSTANCE, 1)
    );
    let response = stage.sign(&issue, SEED);
    let before = ledger(&stage.pool).await;
    let run = stage.local.online(
        "preview",
        stage.server.path(),
        vec!["--response".into(), response.clone().into()],
    );
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: format!(
                "admin_id: \"{}\"\ncredential_id: \"{}\"\nbinding_id: \"{}\"\n\
                 new_recovery_key_epoch: 2\nexpires_at: {}\nresult: ok; the service previewed \
                 the restore of this response; nothing was written\n",
                plan.admin_id, plan.credential_id, plan.binding_id, issue.issued.expires_at
            ),
            stderr: String::new(),
        }
    );
    assert_unchanged("the preview", &before, &ledger(&stage.pool).await);

    stage.restore(
        &issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    assert_eq!(
        authorize(&stage.pool, &new_spki, AdminRole::SecurityAdmin).await,
        Some(AuthorizedOperator {
            admin_id: plan.admin_id.clone(),
            credential_id: plan.credential_id.clone(),
            binding_id: plan.binding_id.clone(),
            role: AdminRole::SecurityAdmin,
        })
    );
    let enrolled = registry::get_admin_credential(&stage.pool, &plan.credential_id)
        .await
        .unwrap();
    assert_eq!(
        (&enrolled.public_identity, &enrolled.trust_anchor_ref[..]),
        (
            &public_identity_of_spki(&new_spki).unwrap(),
            CLIENT_CA_2_REF
        )
    );
    let old = registry::get_admin_credential(&stage.pool, &ids.credential_id)
        .await
        .unwrap();
    assert_eq!(old.revoked_at, Some(UNIX_EPOCH + T0));
    let state = registry::get_recovery_state(&stage.pool)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            &state.instance_id[..],
            &state.recovery_public_key[..],
            state.recovery_key_epoch,
            state.bootstrap_closed
        ),
        (INSTANCE, recovery_key(NEW_SEED).as_bytes(), 2, true)
    );
    let client = stage.server.client();
    let status = call(|| {
        client.status(&StatusRequest {
            operation_id: Some(issue.issued.operation_id.clone()),
            ..StatusRequest::default()
        })
    })
    .unwrap();
    assert_eq!(RestoreVerdict::of(&status), RestoreVerdict::Committed);
    assert!(matches!(
        chain(&stage.pool).await,
        ChainVerdict::Intact { .. }
    ));

    stage.assert_reads(NEW_LEAF);
    stage.finish().await;
}

// ---------------------------------------------------------------------------
// Revoked key

/// After a restore through the binary, the keys it replaced are refused
/// where each is presented, and nothing is written: the bootstrapped
/// operator's mTLS key, which the restore revoked, is the admin listener's
/// `unauthenticated` through the binary's remote commands (the 401 of no
/// peer) and authorizes no role, while the replacement reads; on the socket
/// a challenge naming the revoked key as the replacement is `conflict`
/// (the replacement key is already registered: a revoked key is never
/// registered again, the `0005` rule, inferred), leaving `--out` empty,
/// and a bootstrap naming it is `conflict` (bootstrap is closed: closure,
/// not revocation); and the
/// recovery key the restore rotated away no longer authorizes a
/// restoration: `sign` with the old seed refuses a challenge issued at
/// epoch 2, whose `M` names the current key (`KeyMismatch`), and the old
/// key's signature over it, made outside the workstation, is
/// `not_restorable` at the preview and the restore, while the same
/// challenge signed by `sign` with the current seed restores (the
/// control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_restored_away_key_is_refused_by_both_served_surfaces() {
    let stage = stage().await;
    let first = stage.first_bootstrap();
    let ids = stage.bootstrap(&first).await;
    let new_spki = stage.leaf_spki(NEW_LEAF);
    let issue = stage.issue(&new_spki, CLIENT_CA_2_REF, NEW_SEED, 1);
    let response = stage.sign(&issue, SEED);
    stage.restore(
        &issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );

    // The revoked mTLS key, at the admin listener.
    stage.assert_unauthenticated(BOOT_LEAF).await;
    for role in ROLES {
        assert_eq!(
            authorize(&stage.pool, &first.credential_spki, role).await,
            None,
            "{role}"
        );
    }
    stage.assert_reads(NEW_LEAF);

    // The revoked mTLS key, on the socket: as a replacement and as a
    // bootstrap.
    let before = ledger(&stage.pool).await;
    let spki_file = stage.local.file(&first.credential_spki);
    let out = stage.local.fresh("challenge");
    let run = stage.local.online(
        "issue-challenge",
        stage.server.path(),
        vec![
            "--credential-spki".into(),
            spki_file.into(),
            "--trust-anchor".into(),
            CLIENT_CA_REF.into(),
            "--new-recovery-key".into(),
            recovery_key(THIRD_SEED).to_hex().into(),
            "--out".into(),
            out.clone().into(),
        ],
    );
    assert_eq!((run.code, run.stdout.as_str()), (1, ""), "{run:?}");
    assert!(
        run.stderr.starts_with(&format!(
            "skyoauth-operator: refused (conflict): {}; if a restore of an earlier challenge for \
             this replacement key may have committed, run status --reconcile restore on the \
             original response\n",
            CallError::Refused(ErrorCode::Conflict)
        )),
        "{run:?}"
    );
    assert!(
        run.stderr
            .ends_with("--out was created and is left empty: remove it\n"),
        "{run:?}"
    );
    assert_eq!(fs::read(&out).unwrap(), b"");
    assert_unchanged(
        "a replacement of the revoked key",
        &before,
        &ledger(&stage.pool).await,
    );
    stage
        .assert_bootstrap_conflict(&first, "a bootstrap naming the revoked key, closed")
        .await;

    // The rotated-away recovery key. The clock moves on first: a restore
    // lists the credentials revoked at its own microsecond, so a second
    // restore at the first one's would list the first one's too
    // (identity-registry 5.2, "Restoration").
    stage.clock.advance(Duration::from_secs(1));
    let third = stage.leaf_spki(STRANGER);
    let next = stage.issue(&third, CLIENT_CA_REF, THIRD_SEED, 2);
    let mut arguments: Vec<OsString> = vec![
        "sign".into(),
        "--challenge".into(),
        next.file.clone().into(),
        "--seed-file".into(),
        stage.local.seed_file(SEED).into(),
        "--out".into(),
        stage.local.fresh("response").into(),
    ];
    arguments.extend(next.expect.flags());
    assert_eq!(
        stage.local.run(arguments),
        Run {
            code: 1,
            stdout: String::new(),
            stderr: "skyoauth-operator: refused (KeyMismatch): the challenge is for another \
                     recovery key than the signer's\n"
                .into(),
        }
    );
    let by_old = stage.raw_response(&next, SEED);
    stage
        .assert_not_restorable(
            &by_old,
            "a challenge of epoch 2 signed by the old recovery key",
        )
        .await;
    assert_eq!(
        stage.status_of(&next.issued.operation_id).operation_state,
        Some(OperationState::Issued)
    );
    let by_current = stage.sign(&next, NEW_SEED);
    let revoked = {
        let enrolled = issue.challenge.plan().credential_id.clone();
        vec![enrolled]
    };
    stage.restore(&next, &by_current, &revoked, 3);
    stage.finish().await;
}
