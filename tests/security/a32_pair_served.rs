//! A32 with the hybrid recovery pair between the two built binaries: the
//! built `skyoauth-service`, started as a deployment starts it
//! (`security::a48_server_start`'s start: a login of the runtime role, its
//! deployment-local socket in a private directory, the admin listener with
//! the TLS fixture), and the built `skyoauth-operator` as the client of
//! that socket. [`super::a32_pair`] runs the same flow against the
//! service's transport served in the test's process, at a fixed clock;
//! here the clock, the IDs and the socket are the server's own, and `sign`
//! reads the workstation's clock.
//!
//! `SKYOAUTH_SERVICE_BIN` and `SKYOAUTH_OPERATOR_BIN` must both be set:
//! the test fails, never skips, without them. The keys are the TEST-ONLY
//! pairs `a` and `b` of `recovery_pair.test-key.json`
//! ([`super::a32_pair_fixture`]); the refusal is checked against the shared
//! ledger (`security::ledger`), taken before it.
//!
//! - The bootstrap of the pair `a`, a challenge to `b` signed by `a`, its
//!   restore, and the replay of the same response, `not_restorable` at the
//!   preview and the restore, writing nothing
//!   (`a32_pos_a_pair_restores_between_the_built_binaries`).

use std::{ffi::OsString, fs, os::unix::fs::MetadataExt as _, path::Path, sync::atomic::AtomicU32};

use skyoauth_operator::{identity::public_identity_of_spki, local::ErrorCode};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::{PgPool, registry};

use super::{
    a22_binary::Run,
    a32_pair_fixture::{PAIR, key_file, pair, public_file},
    a48_server_start::serve,
    binary_local_fixture::{BOOT_LEAF, Dir, Local, refusal, value},
    ledger::{assert_unchanged, ledger},
    local_fixture::spki,
    tls_fixture::{CLIENT_CA_REF, DEFAULT_BUNDLES, PrivateDir, listener_variables},
};
use crate::harness::{
    admin_tls::{Fixture, spki as leaf_spki},
    local_client_round_trip::operator_bin,
};

/// The algorithm, identity and epoch of the stored current recovery key,
/// and the history's (algorithm, identity) by epoch.
async fn recovery_keys(pool: &PgPool) -> ((String, String, i64), Vec<(i64, String, String)>) {
    let state = registry::get_recovery_state(pool).await.unwrap().unwrap();
    let history = sqlx::query_as(
        "SELECT epoch, recovery_key_algorithm, recovery_key_identity \
         FROM recovery_key_history ORDER BY epoch",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    (
        (
            state.recovery_key_algorithm,
            state.recovery_key_identity,
            state.recovery_key_epoch,
        ),
        history,
    )
}

/// The online `command` of `local` at `socket`: exit 0, nothing on
/// standard error; its output.
fn online_ok(local: &Local, socket: &Path, command: &str, rest: Vec<OsString>) -> String {
    let run = local.online(command, socket, rest);
    assert_eq!(
        (run.code, run.stderr.as_str()),
        (0, ""),
        "{command}: {run:?}"
    );
    run.stdout
}

/// Between the built binaries: the server's `status` names its instance;
/// `bootstrap --recovery-key-file` of the pair `a` stores `a` (the file's
/// identity) at epoch 1, in the state and the history; `issue-challenge
/// --new-recovery-key-file` of `b`, `sign --key-file` with `a`'s key file
/// at the workstation's clock, and `restore` rotate to `b` at epoch 2, the
/// history holding `a` and `b`. The same response again is
/// `not_restorable` at the preview and the restore, with the proposal's
/// hint for the restore, and writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a32_pos_a_pair_restores_between_the_built_binaries() {
    let (a, b) = (pair("a"), pair("b"));
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let url = db.runtime_login_url().await;
    let tls = Fixture::load();
    let files = PrivateDir::new();
    let socket = files.file("local.sock", "");
    fs::remove_file(&socket).unwrap();
    let mut variables = listener_variables(&tls, &files, DEFAULT_BUNDLES);
    variables.extend([
        ("SKYOAUTH_DATABASE_URL", OsString::from(url)),
        ("SKYOAUTH_ADDR", OsString::from("127.0.0.1:0")),
        ("SKYOAUTH_LOCAL_SOCKET", socket.clone().into_os_string()),
        ("RUST_LOG", OsString::from("info")),
        ("NO_COLOR", OsString::from("1")),
    ]);
    let (server, _) = tokio::task::spawn_blocking(move || serve(&variables))
        .await
        .unwrap();
    let local = Local {
        bin: operator_bin(),
        dir: Dir::new("served"),
        service_uid: fs::symlink_metadata(&socket).unwrap().uid(),
        files: AtomicU32::new(0),
    };

    let status = online_ok(&local, &socket, "status", vec![]);
    let instance = value(&status, "instance_id").to_owned();
    let bootstrapped = online_ok(
        &local,
        &socket,
        "bootstrap",
        vec![
            "--instance-id".into(),
            instance.clone().into(),
            "--credential-spki".into(),
            local.file(leaf_spki(&tls, BOOT_LEAF).as_ref()).into(),
            "--trust-anchor".into(),
            CLIENT_CA_REF.into(),
            "--recovery-key-file".into(),
            public_file(&local, &a.public).into(),
        ],
    );
    assert_eq!(value(&bootstrapped, "recovery_key_epoch"), "1");
    assert_eq!(
        recovery_keys(&pool).await,
        (
            (PAIR.to_owned(), a.identity.clone(), 1),
            vec![(1, PAIR.to_owned(), a.identity.clone())]
        )
    );

    let replacement = spki(0x64);
    let challenge = local.fresh("challenge");
    let new_key = public_file(&local, &b.public);
    online_ok(
        &local,
        &socket,
        "issue-challenge",
        vec![
            "--credential-spki".into(),
            local.file(&replacement).into(),
            "--trust-anchor".into(),
            CLIENT_CA_REF.into(),
            "--new-recovery-key-file".into(),
            new_key.clone().into(),
            "--out".into(),
            challenge.clone().into(),
        ],
    );
    let response = local.fresh("response");
    let run = local.run(vec![
        "sign".into(),
        "--challenge".into(),
        challenge.into(),
        "--key-file".into(),
        key_file(&local, &a).into(),
        "--out".into(),
        response.clone().into(),
        "--instance-id".into(),
        instance.into(),
        "--epoch".into(),
        "1".into(),
        "--replacement-identity".into(),
        public_identity_of_spki(&replacement).unwrap().into(),
        "--trust-anchor".into(),
        CLIENT_CA_REF.into(),
        "--new-recovery-key-file".into(),
        new_key.into(),
    ]);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let flags = || -> Vec<OsString> { vec!["--response".into(), response.clone().into()] };
    let restored = online_ok(&local, &socket, "restore", flags());
    assert_eq!(value(&restored, "recovery_key_epoch"), "2");
    assert!(
        restored.ends_with("\nresult: ok; the restore committed; do not repeat it\n"),
        "{restored}"
    );
    assert_eq!(
        recovery_keys(&pool).await,
        (
            (PAIR.to_owned(), b.identity.clone(), 2),
            vec![
                (1, PAIR.to_owned(), a.identity.clone()),
                (2, PAIR.to_owned(), b.identity.clone())
            ]
        )
    );

    let before = ledger(&pool).await;
    let run: Run = local.online("preview", &socket, flags());
    assert_eq!(run, refusal(ErrorCode::NotRestorable, ""), "preview");
    let run = local.online("restore", &socket, flags());
    assert_eq!(
        run,
        refusal(
            ErrorCode::NotRestorable,
            "; if an earlier restore of this challenge may have committed, run status \
             --reconcile restore on the original response",
        ),
        "restore"
    );
    assert_unchanged("the replayed response", &before, &ledger(&pool).await);
    drop(server);
    db.drop([pool]).await;
}
