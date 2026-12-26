//! A53 across restarts of the server binary: the dormant impersonation
//! grant created over mutual TLS through the built `skyoauth-service`'s
//! admin listener, run as a process on the A48 grant stage's database
//! ([`super::a48_grants_fixture`]), then the server stopped and started
//! again (tasks §8 row A53; layout §5 Q4: "unchanged across restart").
//! [`super::a53_wire`] drives the same routes on the in-process listener and
//! says what the record and its twin are.
//!
//! **A53 partial: A53's M1a stage stays planned.** This test is registered
//! on that stage, so it is no evidence for it: the reporter lists its result
//! as not counted.
//!
//! **The binary.** `SKYOAUTH_SERVICE_BIN` names the built
//! `skyoauth-service`; it must be set, so the test fails, never skips,
//! without it. The server is started as `security::a48_server_start` starts
//! it ([`serve`]), with no variable of the test's environment: a login of the
//! stage database's runtime role, `127.0.0.1:0` for both TCP listeners, a
//! socket in a private directory and the TLS fixture's server certificate,
//! key and the stage's trust anchors ([`BUNDLES`]); it is stopped with
//! `SIGTERM`, exit 0 ([`stop`]), as `security::a65_server_start` stops it.
//! The stage's own requests are then sent to the server's admin listener
//! ([`Stage::serve_at`]). The instance, tenants, operators and the chain's
//! objects up to the bindings are the stage's, written before the first
//! start (the bindings through the stage's in-process listener, which is
//! then stopped, so that only the server can answer).
//!
//! **Not covered here.** A start that refuses a stored active
//! impersonation record (no such check exists, and the `0004` checks
//! refuse such a row on every insert, so a restore fixture cannot seed it
//! as stored rows: docs/testing/conformance-layout.md, "Restore-state
//! cases"); export and import; the M1b forward migration.

use std::{collections::HashMap, ffi::OsString, fs, net::SocketAddr};

use serde_json::json;

use super::{
    a48_grants_fixture::{BUNDLES, Stage, TRUST_A, grant_uri, grants_uri, id, provision, stage},
    a48_server_start::{Server, serve},
    a53_wire::{bindings, created, created_dormant, dormant_body, page, replace, twin_body},
    a65_server_start::stop,
    ledger::{Ledger, assert_unchanged, ledger},
    tls_fixture::{PrivateDir, listener_variables},
};
use crate::harness::admin_tls::Fixture;

/// The server's whole environment on the database of `url`, with its files
/// in `files` and its socket at `files`' `local.sock`.
fn variables(url: &str, files: &PrivateDir) -> HashMap<&'static str, OsString> {
    let socket = files.file("local.sock", "");
    fs::remove_file(&socket).unwrap();
    let mut variables = listener_variables(&Fixture::load(), files, BUNDLES);
    variables.extend([
        ("SKYOAUTH_DATABASE_URL", OsString::from(url)),
        ("SKYOAUTH_ADDR", OsString::from("127.0.0.1:0")),
        ("SKYOAUTH_LOCAL_SOCKET", socket.into_os_string()),
        ("RUST_LOG", OsString::from("info")),
        ("NO_COLOR", OsString::from("1")),
    ]);
    variables
}

/// A start of the built server that serves, every later request of `stage`
/// sent to its admin listener; the start writes nothing (the whole ledger as
/// `before`, taken before the previous server was stopped). The server.
async fn start(
    stage: &mut Stage,
    variables: &HashMap<&'static str, OsString>,
    before: &Ledger,
    what: &str,
) -> Server {
    let variables = variables.clone();
    let (server, address) = tokio::task::spawn_blocking(move || serve(&variables))
        .await
        .unwrap();
    let address: SocketAddr = address.parse().unwrap();
    stage.serve_at(Some(address));
    assert_unchanged(what, before, &ledger(&stage.pool).await);
    server
}

/// The dormant record unchanged across restarts of the built server. The
/// first start serves the stage's database and writes nothing; through its
/// admin listener `adm_trust_a`'s dormant create (both bindings, the
/// resource server) is 201 at once with outcome `success`, and its twin's
/// create (`delegation`, `not_required`, disabled) 201 with
/// `success_widening`. The server is stopped (exit 0) and started again:
/// neither the stop nor the start writes anything, so every table and the
/// audit chain's head are as before the stop, and the record's single `GET` and the list serve both
/// grants exactly as their creates answered them. On the restarted server
/// the enabling replace of the record (`enabled`, `requires_reapproval`,
/// acknowledged) is 409 `conflict` and writes nothing, and its control, the
/// same replace of the twin with `not_required`, is 200 with the twin
/// enabled at revision 2. A third start again writes nothing; the record
/// reads back as created and the twin as enabled.
#[tokio::test(flavor = "multi_thread")]
async fn a53_pos_a_dormant_impersonation_grant_is_unchanged_across_restarts_of_the_built_server() {
    let mut stage = stage().await;
    let chain = provision(&stage).await;
    let [first, second] = bindings(&stage, &chain).await;
    let url = stage.runtime_login_url().await;
    let files = PrivateDir::new();
    let variables = variables(&url, &files);

    stage.stop_listener().await;

    let before = ledger(&stage.pool).await;
    let server = start(&mut stage, &variables, &before, "the first start").await;
    let body = dormant_body("a53-dormant", &chain, &[&first, &second], &[&chain.server]);
    let dormant = created_dormant(&stage, &body, "the dormant create, built server").await;
    let mut twin = twin_body(&body);
    twin["name"] = json!("a53-twin");
    let twin = created(&stage, &twin, "success_widening", "the twin, built server").await;
    let before = ledger(&stage.pool).await;
    stop(server);

    let server = start(&mut stage, &variables, &before, "the restart").await;
    assert_eq!(
        stage.read(TRUST_A, &grant_uri(&id(&dormant))).await,
        dormant,
        "after the restart"
    );
    assert_eq!(
        stage.read(TRUST_A, &grants_uri()).await,
        page(&[&dormant, &twin])
    );
    let what = "the enabling replace of the record after the restart";
    let request = replace(&dormant, "enabled", "requires_reapproval");
    stage
        .assert_refused(TRUST_A, request, "conflict", what)
        .await;
    let mut enabled = twin.clone();
    enabled["status"] = json!("enabled");
    enabled["revision"] = json!(2);
    let tables = ["audit_chain_head", "audit_event", "service_grant"];
    let applied = stage
        .applied(
            TRUST_A,
            replace(&twin, "enabled", "not_required"),
            axum::http::StatusCode::OK,
            &grant_uri(&id(&twin)),
            &tables,
            "the control",
        )
        .await;
    assert_eq!(applied, enabled, "the control");
    let before = ledger(&stage.pool).await;
    stop(server);

    let server = start(&mut stage, &variables, &before, "the third start").await;
    assert_eq!(
        stage.read(TRUST_A, &grants_uri()).await,
        page(&[&dormant, &enabled]),
        "after the third start"
    );
    stop(server);
    stage.finish().await;
}
