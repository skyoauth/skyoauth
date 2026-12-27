//! A32 with the hybrid recovery pair (`mldsa87+p384`,
//! docs/proposals/recovery-hybrid-key.md, sections 4 to 8): a restore
//! signed by the pair and the move from an Ed25519 key to the pair, run
//! end to end with the built `skyoauth-operator` as the client of the
//! deployment-local transport; and every other case refused, writing
//! nothing.
//!
//! The binary, the stage and the stored-state checks are
//! [`super::binary_local_fixture`]'s: the transport on a socket of this
//! process's UID and the admin listener over mutual TLS, on one fresh
//! database per test, the transport's clock fixed until a test advances
//! it. The binary is the file `SKYOAUTH_OPERATOR_BIN` names, which must be
//! set: the tests fail, never skip, without it. Every refusal is checked
//! against the shared ledger (`security::ledger`: every table and the
//! audit chain's head), taken before it.
//!
//! **The keys** are the TEST-ONLY pairs `a`, `b` and `c` of
//! `tests/conformance/fixtures/_recovery/recovery_pair.test-key.json`
//! (their public encodings and identities computed outside the build, so
//! the stored identity is checked against an independent value), and the
//! Ed25519 seeds of the fixture; the helpers are
//! [`super::a32_pair_fixture`]'s. `sign` reads a pair from its key file
//! (section 1, mode 0600) and a public key from its public key file.
//!
//! **The wire.** Every refusal of a restore is the one code
//! `not_restorable` (section 4, "Constant error behaviour"; section 7, "The
//! service"), so these tests cannot tell `BadSignature` from `NotBound` or
//! `Consumed`: the library's reasons for the pair's signatures are
//! asserted by `harness::recovery_signature_fixture` (`signature.v2.json`)
//! and the service's own tests. Signatures the workstation does not send (a single
//! half, 4627 or 96 bytes) go to the service through the library's client
//! as well, after the binary's own `refused (Length)`.
//!
//! - A pair restores, and a later rotation from the pair to a pair
//!   (`a32_pos_a_pair_signed_recovery_restores_through_the_binary`).
//! - The move from an Ed25519 key to the pair, then a pair-signed rotation
//!   (`a32_pos_an_ed25519_key_moves_to_the_pair_through_the_binary`).
//! - `(r, n - s)`: verifies as `(r, s)` does, by design (section 4,
//!   "Malleability"), so an unused challenge restores with it
//!   (`a32_pos_the_r_n_minus_s_variant_restores_an_unused_challenge`); its
//!   replay is refused below.
//! - A single half (`a32_neg_a_single_half_of_the_pair_signature_is_refused`),
//!   a tampered half (`a32_neg_a_tampered_half_of_the_pair_signature_is_refused`).
//! - A downgrade: an Ed25519 replacement of a pair, at the issue, and an
//!   Ed25519 signature for a pair (`a32_neg_a_downgrade_from_the_pair_is_refused`).
//! - A retired key, or a half of one, enrolled again
//!   (`a32_neg_a_retired_key_or_half_is_not_enrolled_again`) or used again
//!   (`a32_neg_a_retired_key_is_not_used_again`).
//! - A v1 challenge and a v1 response after the cutover
//!   (`a32_neg_a_v1_challenge_or_response_after_the_cutover_is_refused`).
//! - A replayed pair response and its `(r, n - s)` variant
//!   (`a32_neg_a_replayed_pair_response_or_its_variant_is_refused`).

use std::{ffi::OsString, fs, time::Duration};

use skyoauth_operator::{
    local::{ErrorCode, OperationState},
    recovery::{CHALLENGE_PREFIX_V1, RestorationPlan, challenge_message},
};

use super::{
    a22_binary::Run,
    a32_pair_fixture::{
        ED25519, Key, MLDSA_AT, PAIR, PAIR_SIGNATURE, R_AT, S_AT, Signer, assert_issue_refused,
        assert_recovery_key, assert_wrong_length, bootstrap, expectations, issue, malleated, pair,
        response_with, sign, sign_run, signature_of, spliced,
    },
    binary_local_fixture::{NEW_LEAF, NEW_SEED, SEED, assert_only_bootstrap, hex, stage},
    ledger::{assert_unchanged, ledger},
    local_fixture::{recovery_key, spki},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};

// ---------------------------------------------------------------------------
// The pair restores, and the move to it

/// Through the binary: the bootstrap of the pair `a` (`--recovery-key-file`)
/// writes only the bootstrap's rows, the state and the history at epoch 1
/// holding `a` with the file's identity; `issue-challenge` to the pair `b`
/// (`--new-recovery-key-file`), `verify-challenge` (both algorithms and
/// identities), `sign --key-file` (a 4729-byte signature), `preview`
/// (writing nothing) and `restore`, which rotates to `b` at epoch 2 and
/// enrolls [`NEW_LEAF`], which then reads over mTLS; then a rotation from
/// `b` to `c`, signed by `b`, restores at epoch 3, the history holding `a`,
/// `b` and `c`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_pos_a_pair_signed_recovery_restores_through_the_binary() {
    let stage = stage().await;
    let (a, b, c) = (pair("a"), pair("b"), pair("c"));
    let empty = ledger(&stage.pool).await;
    let (request, ids) = bootstrap(&stage, Key::Pair(&a.public)).await;
    assert_only_bootstrap(&stage.pool, &empty, &ids, &request).await;
    assert_recovery_key(
        &stage,
        Key::Pair(&a.public),
        &a.identity,
        1,
        &[(PAIR, &a.identity)],
    )
    .await;

    let flow = issue(
        &stage,
        &stage.leaf_spki(NEW_LEAF),
        CLIENT_CA_2_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let response = sign(&stage, &flow, Signer::Pair(&a));
    assert_eq!(signature_of(&response).len(), PAIR_SIGNATURE);
    let before = ledger(&stage.pool).await;
    let run = stage.local.online(
        "preview",
        stage.server.path(),
        vec!["--response".into(), response.clone().into()],
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    assert!(
        run.stdout.contains("\nnew_recovery_key_epoch: 2\n"),
        "{run:?}"
    );
    assert_unchanged("the preview", &before, &ledger(&stage.pool).await);
    stage.restore(
        &flow.issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    assert_recovery_key(
        &stage,
        Key::Pair(&b.public),
        &b.identity,
        2,
        &[(PAIR, &a.identity), (PAIR, &b.identity)],
    )
    .await;
    stage.assert_reads(NEW_LEAF);

    // A second rotation, from the pair to a pair. The clock moves on: a
    // restore lists the credentials revoked at its own microsecond.
    stage.clock.advance(Duration::from_secs(1));
    let next = issue(
        &stage,
        &spki(0x51),
        CLIENT_CA_REF,
        Key::Pair(&b.public),
        Key::Pair(&c.public),
        2,
    );
    let response = sign(&stage, &next, Signer::Pair(&b));
    let enrolled = flow.issue.challenge.plan().credential_id.clone();
    stage.restore(&next.issue, &response, &[enrolled], 3);
    assert_recovery_key(
        &stage,
        Key::Pair(&c.public),
        &c.identity,
        3,
        &[
            (PAIR, &a.identity),
            (PAIR, &b.identity),
            (PAIR, &c.identity),
        ],
    )
    .await;
    stage.finish().await;
}

/// Through the binary (section 6, "A move from Ed25519 to a pair"): the
/// bootstrap of the Ed25519 key of [`SEED`], a challenge whose
/// `recovery_key_algorithm` is `ed25519` and `new_recovery_key_algorithm`
/// `mldsa87+p384` (the pair `a`), signed by `sign --seed-file` with
/// `--new-recovery-key-file` (64 bytes), restores: the state holds `a` at
/// epoch 2 and the history the Ed25519 key at 1 and `a` at 2, and
/// [`NEW_LEAF`] reads over mTLS; the moved-to pair then signs a rotation to
/// `b` that restores at epoch 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_pos_an_ed25519_key_moves_to_the_pair_through_the_binary() {
    let stage = stage().await;
    let (a, b) = (pair("a"), pair("b"));
    let ed25519 = recovery_key(SEED).identity();
    let (_, ids) = bootstrap(&stage, Key::Ed25519(SEED)).await;
    assert_recovery_key(
        &stage,
        Key::Ed25519(SEED),
        &ed25519,
        1,
        &[(ED25519, &ed25519)],
    )
    .await;

    let flow = issue(
        &stage,
        &stage.leaf_spki(NEW_LEAF),
        CLIENT_CA_2_REF,
        Key::Ed25519(SEED),
        Key::Pair(&a.public),
        1,
    );
    let response = sign(&stage, &flow, Signer::Seed(SEED));
    assert_eq!(signature_of(&response).len(), 64);
    stage.restore(
        &flow.issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    assert_recovery_key(
        &stage,
        Key::Pair(&a.public),
        &a.identity,
        2,
        &[(ED25519, &ed25519), (PAIR, &a.identity)],
    )
    .await;
    stage.assert_reads(NEW_LEAF);

    stage.clock.advance(Duration::from_secs(1));
    let next = issue(
        &stage,
        &spki(0x52),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        2,
    );
    let response = sign(&stage, &next, Signer::Pair(&a));
    let enrolled = flow.issue.challenge.plan().credential_id.clone();
    stage.restore(&next.issue, &response, &[enrolled], 3);
    assert_recovery_key(
        &stage,
        Key::Pair(&b.public),
        &b.identity,
        3,
        &[
            (ED25519, &ed25519),
            (PAIR, &a.identity),
            (PAIR, &b.identity),
        ],
    )
    .await;
    stage.finish().await;
}

/// Section 4, "Malleability": `(r, n - s)` verifies as `(r, s)` does, for
/// every ECDSA, and the proposal accepts it by design (the challenge is
/// single use and bound by its row; a signature is never an identifier).
/// So the pair signature of `sign` with its P-384 `s` replaced by `n - s`
/// restores a challenge not yet used; its replay is refused
/// (`a32_neg_a_replayed_pair_response_or_its_variant_is_refused`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_pos_the_r_n_minus_s_variant_restores_an_unused_challenge() {
    let stage = stage().await;
    let (a, b) = (pair("a"), pair("b"));
    let (_, ids) = bootstrap(&stage, Key::Pair(&a.public)).await;
    let flow = issue(
        &stage,
        &spki(0x53),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let signed = signature_of(&sign(&stage, &flow, Signer::Pair(&a)));
    let variant = response_with(&stage, &flow, &malleated(&signed));
    stage.restore(
        &flow.issue,
        &variant,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    assert_recovery_key(
        &stage,
        Key::Pair(&b.public),
        &b.identity,
        2,
        &[(PAIR, &a.identity), (PAIR, &b.identity)],
    )
    .await;
    stage.finish().await;
}

// ---------------------------------------------------------------------------
// A single or tampered half

/// On a challenge of the pair `a`, a single half of `sign`'s signature is
/// refused and writes nothing (section 4, "No downgrade"): the ML-DSA-87
/// signature alone (4627 bytes), the P-384 `r || s` alone (96), the
/// encoding cut after the ML-DSA-87 half (4631) and the encoding of the
/// P-384 half with an empty ML-DSA-87 field (102) are `refused (Length)`
/// by the binary and `not_restorable` from the library's client; the full
/// encoding with either half zeroed is `not_restorable` through the
/// binary. The challenge stays issued, and the untouched signature then
/// restores (the control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_single_half_of_the_pair_signature_is_refused() {
    let stage = stage().await;
    let (a, b) = (pair("a"), pair("b"));
    let (_, ids) = bootstrap(&stage, Key::Pair(&a.public)).await;
    let flow = issue(
        &stage,
        &spki(0x54),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let path = sign(&stage, &flow, Signer::Pair(&a));
    let signed = signature_of(&path);
    let mut p384_field = vec![signed[0], signed[1], 0, 0];
    p384_field.extend_from_slice(&signed[R_AT - 2..]);
    for (what, single) in [
        ("the ML-DSA-87 signature alone", &signed[MLDSA_AT..R_AT - 2]),
        ("the P-384 signature alone", &signed[R_AT..]),
        (
            "the encoding cut after the ML-DSA-87 half",
            &signed[..R_AT - 2],
        ),
        (
            "the P-384 half with an empty ML-DSA-87 field",
            &p384_field[..],
        ),
    ] {
        assert_wrong_length(&stage, &flow, single, what).await;
    }
    let mut no_p384 = signed.clone();
    no_p384[R_AT..].fill(0);
    let mut no_mldsa = signed.clone();
    no_mldsa[MLDSA_AT..R_AT - 2].fill(0);
    for (what, zeroed) in [
        ("the P-384 half zeroed", no_p384),
        ("the ML-DSA-87 half zeroed", no_mldsa),
    ] {
        stage
            .assert_not_restorable(&response_with(&stage, &flow, &zeroed), what)
            .await;
    }
    assert_eq!(
        stage
            .status_of(&flow.issue.issued.operation_id)
            .operation_state,
        Some(OperationState::Issued)
    );
    stage.restore(
        &flow.issue,
        &path,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    stage.finish().await;
}

/// On a challenge of the pair `a`, `sign`'s signature with one bit flipped
/// in either half (the first and last byte of the ML-DSA-87 signature, of
/// `r` and of `s`), or with one half taken from `a`'s signature of another
/// challenge, is `not_restorable` at the preview and the restore through
/// the binary and writes nothing (section 4, "Verification": both halves
/// must verify). The untouched signature then restores (the control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_tampered_half_of_the_pair_signature_is_refused() {
    let stage = stage().await;
    let (a, b, c) = (pair("a"), pair("b"), pair("c"));
    let (_, ids) = bootstrap(&stage, Key::Pair(&a.public)).await;
    let flow = issue(
        &stage,
        &spki(0x55),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let other = issue(
        &stage,
        &spki(0x56),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&c.public),
        1,
    );
    let path = sign(&stage, &flow, Signer::Pair(&a));
    let signed = signature_of(&path);
    let elsewhere = signature_of(&sign(&stage, &other, Signer::Pair(&a)));
    for (what, at) in [
        ("the ML-DSA-87 half's first byte", MLDSA_AT),
        ("the ML-DSA-87 half's last byte", R_AT - 3),
        ("r's first byte", R_AT),
        ("r's last byte", S_AT - 1),
        ("s's first byte", S_AT),
        ("s's last byte", PAIR_SIGNATURE - 1),
    ] {
        let mut flipped = signed.clone();
        flipped[at] ^= 0x01;
        stage
            .assert_not_restorable(&response_with(&stage, &flow, &flipped), what)
            .await;
    }
    let mut mldsa_elsewhere = elsewhere[..R_AT].to_vec();
    mldsa_elsewhere.extend_from_slice(&signed[R_AT..]);
    let mut p384_elsewhere = signed[..R_AT].to_vec();
    p384_elsewhere.extend_from_slice(&elsewhere[R_AT..]);
    for (what, mixed) in [
        (
            "the ML-DSA-87 half of another challenge's signature",
            mldsa_elsewhere,
        ),
        (
            "the P-384 half of another challenge's signature",
            p384_elsewhere,
        ),
    ] {
        stage
            .assert_not_restorable(&response_with(&stage, &flow, &mixed), what)
            .await;
    }
    stage.restore(
        &flow.issue,
        &path,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    stage.finish().await;
}

// ---------------------------------------------------------------------------
// Downgrade

/// No downgrade (section 6): with the pair `a` enrolled, an issue whose
/// new key is an Ed25519 key is `invalid_request` and writes nothing;
/// `sign --seed-file` refuses the pair's challenge before reading the seed
/// (`refused (KeyAlgorithm)`, no `--out`); and an Ed25519 signature over
/// its `M`, by the bootstrap's Ed25519 seed (made outside the workstation),
/// is `not_restorable` and writes nothing, since the service verifies by
/// the stored algorithm. After a move from Ed25519 to `a`, an Ed25519 new
/// key, the retired one or a fresh one, is `invalid_request` likewise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_downgrade_from_the_pair_is_refused() {
    let (a, b) = (pair("a"), pair("b"));
    let stage = stage().await;
    bootstrap(&stage, Key::Pair(&a.public)).await;
    assert_issue_refused(
        &stage,
        &spki(0x57),
        CLIENT_CA_REF,
        Key::Ed25519(NEW_SEED),
        ErrorCode::InvalidRequest,
        "an Ed25519 replacement of the pair",
    )
    .await;
    let flow = issue(
        &stage,
        &spki(0x58),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let out = stage.local.fresh("response");
    assert_eq!(
        sign_run(&stage, &flow, Signer::Seed(SEED), &out),
        Run {
            code: 1,
            stdout: String::new(),
            stderr: "skyoauth-operator: refused (KeyAlgorithm): the signing key is not of the \
                     challenge's recovery_key_algorithm\n"
                .into(),
        }
    );
    assert!(!out.exists());
    stage
        .assert_not_restorable(
            &stage.raw_response(&flow.issue, SEED),
            "an Ed25519 signature of the pair's challenge",
        )
        .await;
    assert_recovery_key(
        &stage,
        Key::Pair(&a.public),
        &a.identity,
        1,
        &[(PAIR, &a.identity)],
    )
    .await;
    stage.finish().await;

    let moved = super::binary_local_fixture::stage().await;
    let (_, ids) = bootstrap(&moved, Key::Ed25519(SEED)).await;
    let flow = issue(
        &moved,
        &spki(0x59),
        CLIENT_CA_REF,
        Key::Ed25519(SEED),
        Key::Pair(&a.public),
        1,
    );
    let response = sign(&moved, &flow, Signer::Seed(SEED));
    moved.restore(
        &flow.issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    for (what, seed) in [
        ("the retired Ed25519 key as the pair's replacement", SEED),
        ("a fresh Ed25519 key as the pair's replacement", NEW_SEED),
    ] {
        assert_issue_refused(
            &moved,
            &spki(0x5a),
            CLIENT_CA_REF,
            Key::Ed25519(seed),
            ErrorCode::InvalidRequest,
            what,
        )
        .await;
    }
    moved.finish().await;
}

// ---------------------------------------------------------------------------
// A retired key or half

/// After a restore from the pair `a` to `b` (epoch 2), an issue whose new
/// key is `a`, or a pair holding either half of `a` with a half of `c`, is
/// `conflict` (`RecoveryKeyRetired`, section 7), and so are `b` itself
/// (`NotIssuable`) and a pair holding either half of `b`; each writes
/// nothing and leaves `--out` empty (sections 3 and 5, "Half reuse",
/// "Database"). The control: `c` itself is issued, and restores at epoch 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_retired_key_or_half_is_not_enrolled_again() {
    let stage = stage().await;
    let (a, b, c) = (pair("a"), pair("b"), pair("c"));
    let (_, ids) = bootstrap(&stage, Key::Pair(&a.public)).await;
    let flow = issue(
        &stage,
        &spki(0x5b),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let response = sign(&stage, &flow, Signer::Pair(&a));
    stage.restore(
        &flow.issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );

    for (what, key) in [
        ("the retired pair", a.public.clone()),
        (
            "the retired pair's ML-DSA-87 half",
            spliced(&a.public, &c.public),
        ),
        (
            "the retired pair's P-384 half",
            spliced(&c.public, &a.public),
        ),
        ("the current pair", b.public.clone()),
        (
            "the current pair's ML-DSA-87 half",
            spliced(&b.public, &c.public),
        ),
        (
            "the current pair's P-384 half",
            spliced(&c.public, &b.public),
        ),
    ] {
        assert_issue_refused(
            &stage,
            &spki(0x5c),
            CLIENT_CA_REF,
            Key::Pair(&key),
            ErrorCode::Conflict,
            what,
        )
        .await;
    }
    stage.clock.advance(Duration::from_secs(1));
    let next = issue(
        &stage,
        &spki(0x5c),
        CLIENT_CA_REF,
        Key::Pair(&b.public),
        Key::Pair(&c.public),
        2,
    );
    let response = sign(&stage, &next, Signer::Pair(&b));
    let enrolled = flow.issue.challenge.plan().credential_id.clone();
    stage.restore(&next.issue, &response, &[enrolled], 3);
    stage.finish().await;
}

/// A retired key signs nothing the service accepts. Two challenges issued
/// at epoch 1 for the pair `a`, both signed by `a`; the first restores to
/// `b`, and the second's response, the retired key's signature of its
/// retired epoch, is `not_restorable`, writing nothing. A challenge of
/// epoch 2: `sign --key-file` with `a`'s key file refuses it
/// (`refused (KeyMismatch)`, no `--out`), and `a`'s signature of another
/// challenge presented for it is `not_restorable`; it stays issued, and `b`
/// signs it to a restore. After a move from Ed25519 to `a`, the retired
/// Ed25519 key's signature of a challenge of epoch 2 is `not_restorable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_retired_key_is_not_used_again() {
    let (a, b, c) = (pair("a"), pair("b"), pair("c"));
    let stage = stage().await;
    let (_, ids) = bootstrap(&stage, Key::Pair(&a.public)).await;
    let first = issue(
        &stage,
        &spki(0x5d),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let stale = issue(
        &stage,
        &spki(0x5e),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&c.public),
        1,
    );
    let response = sign(&stage, &first, Signer::Pair(&a));
    let stale_response = sign(&stage, &stale, Signer::Pair(&a));
    stage.restore(
        &first.issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    stage
        .assert_not_restorable(
            &stale_response,
            "the retired key's signature of its own epoch",
        )
        .await;

    stage.clock.advance(Duration::from_secs(1));
    let next = issue(
        &stage,
        &spki(0x5f),
        CLIENT_CA_REF,
        Key::Pair(&b.public),
        Key::Pair(&c.public),
        2,
    );
    let out = stage.local.fresh("response");
    assert_eq!(
        sign_run(&stage, &next, Signer::Pair(&a), &out),
        Run {
            code: 1,
            stdout: String::new(),
            stderr: "skyoauth-operator: refused (KeyMismatch): the challenge is for another \
                     recovery key than the signer's\n"
                .into(),
        }
    );
    assert!(!out.exists());
    stage
        .assert_not_restorable(
            &response_with(&stage, &next, &signature_of(&stale_response)),
            "the retired key's signature of another challenge",
        )
        .await;
    assert_eq!(
        stage
            .status_of(&next.issue.issued.operation_id)
            .operation_state,
        Some(OperationState::Issued)
    );
    let by_current = sign(&stage, &next, Signer::Pair(&b));
    let enrolled = first.issue.challenge.plan().credential_id.clone();
    stage.restore(&next.issue, &by_current, &[enrolled], 3);
    stage.finish().await;

    let moved = super::binary_local_fixture::stage().await;
    let (_, ids) = bootstrap(&moved, Key::Ed25519(SEED)).await;
    let move_flow = issue(
        &moved,
        &spki(0x60),
        CLIENT_CA_REF,
        Key::Ed25519(SEED),
        Key::Pair(&a.public),
        1,
    );
    let response = sign(&moved, &move_flow, Signer::Seed(SEED));
    moved.restore(
        &move_flow.issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    let next = issue(
        &moved,
        &spki(0x61),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        2,
    );
    moved
        .assert_not_restorable(
            &moved.raw_response(&next.issue, SEED),
            "the retired Ed25519 key's signature after the move",
        )
        .await;
    moved.finish().await;
}

// ---------------------------------------------------------------------------
// The format v1 after the cutover

/// The service issues v2 only, and a v1 challenge or response is refused
/// (sections 5 and 8, "Version skew"). On an issued challenge of the
/// Ed25519 key of [`SEED`] (to [`NEW_SEED`], a plan v1 can carry): the
/// challenge artifact with the v1 `M` of the same plan in place of the v2
/// one is refused by `verify-challenge` and `sign` (`refused (Version)`,
/// no `--out`); a signature by the right key over that v1 `M` is
/// `not_restorable` at the preview and the restore and writes nothing. The
/// v2 signature then restores (the control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_v1_challenge_or_response_after_the_cutover_is_refused() {
    use ed25519_dalek::{Signer as _, SigningKey};
    let stage = stage().await;
    let (_, ids) = bootstrap(&stage, Key::Ed25519(SEED)).await;
    let mut flow = issue(
        &stage,
        &spki(0x62),
        CLIENT_CA_REF,
        Key::Ed25519(SEED),
        Key::Ed25519(NEW_SEED),
        1,
    );
    let issued = &flow.issue.issued;
    let plan = flow.issue.challenge.plan();
    let v1 = challenge_message(
        &issued.operation_id,
        issued.expected_revision,
        issued.expires_at,
        &RestorationPlan {
            instance_id: plan.instance_id.clone(),
            recovery_key_epoch: plan.recovery_key_epoch,
            admin_id: plan.admin_id.clone(),
            credential_id: plan.credential_id.clone(),
            binding_id: plan.binding_id.clone(),
            public_identity: plan.public_identity.clone(),
            trust_anchor_ref: plan.trust_anchor_ref.clone(),
            new_recovery_public_key: recovery_key(NEW_SEED),
        },
    );
    assert!(v1.starts_with(CHALLENGE_PREFIX_V1));
    let v2_file = flow.issue.file.clone();
    let line = String::from_utf8(fs::read(&v2_file).unwrap()).unwrap();
    let v2_hex = hex(flow.issue.challenge.message());
    assert_eq!(line.matches(&v2_hex).count(), 1);
    flow.issue.file = stage
        .local
        .file(line.replace(&v2_hex, &hex(&v1)).as_bytes());
    let version = Run {
        code: 1,
        stdout: String::new(),
        stderr: "skyoauth-operator: refused (Version): the challenge is of the format v1, which \
                 this build does not read; issue a new challenge\n"
            .into(),
    };
    let mut arguments: Vec<OsString> = vec![
        "verify-challenge".into(),
        "--challenge".into(),
        flow.issue.file.clone().into(),
    ];
    arguments.extend(expectations(&flow));
    assert_eq!(stage.local.run(arguments), version, "verify-challenge");
    let out = stage.local.fresh("response");
    assert_eq!(
        sign_run(&stage, &flow, Signer::Seed(SEED), &out),
        version,
        "sign"
    );
    assert!(!out.exists());

    let v1_signature = SigningKey::from_bytes(&SEED).sign(&v1).to_bytes();
    stage
        .assert_not_restorable(
            &response_with(&stage, &flow, &v1_signature),
            "a signature over the v1 M",
        )
        .await;
    flow.issue.file = v2_file;
    let response = sign(&stage, &flow, Signer::Seed(SEED));
    stage.restore(
        &flow.issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    stage.finish().await;
}

// ---------------------------------------------------------------------------
// Replay

/// A consumed pair response gives no second use (section 8, "Replay"):
/// after the restore from `a` to `b`, the same response again and its
/// `(r, n - s)` variant are each `not_restorable` at the preview and the
/// restore and write nothing; the challenge stays restored and the key
/// stays `b` at epoch 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_replayed_pair_response_or_its_variant_is_refused() {
    let stage = stage().await;
    let (a, b) = (pair("a"), pair("b"));
    let (_, ids) = bootstrap(&stage, Key::Pair(&a.public)).await;
    let flow = issue(
        &stage,
        &spki(0x63),
        CLIENT_CA_REF,
        Key::Pair(&a.public),
        Key::Pair(&b.public),
        1,
    );
    let path = sign(&stage, &flow, Signer::Pair(&a));
    stage.restore(
        &flow.issue,
        &path,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    let variant = response_with(&stage, &flow, &malleated(&signature_of(&path)));
    for (what, replay) in [
        ("the same pair response", path),
        ("its (r, n - s) variant", variant),
    ] {
        stage.assert_not_restorable(&replay, what).await;
    }
    assert_eq!(
        stage
            .status_of(&flow.issue.issued.operation_id)
            .operation_state,
        Some(OperationState::Restored)
    );
    assert_recovery_key(
        &stage,
        Key::Pair(&b.public),
        &b.identity,
        2,
        &[(PAIR, &a.identity), (PAIR, &b.identity)],
    )
    .await;
    stage.finish().await;
}
