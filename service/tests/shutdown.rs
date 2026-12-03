#![cfg(unix)]

//! The server's graceful stop. The server starts only after its start
//! checks pass on `SKYOAUTH_DATABASE_URL` (T10.1 PR 5), so this test gives
//! it a migrated database and a runtime login (`runtime_server/mod.rs`);
//! it needs `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE`.

mod common;
mod runtime_server;

use std::process::Command;
use std::time::Duration;

use runtime_server::{RuntimeDb, server_command, spawn_until_listening};

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn sigterm_shuts_the_service_down_gracefully() {
    let runtime = RuntimeDb::create().await;
    // The signal handlers are installed before the listening line is logged.
    let (mut child, _) = spawn_until_listening(server_command(Some(&runtime.url)));

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());

    // Success (rather than death by signal) means the graceful path ran. A
    // stop that never arrives fails after a deadline instead of hanging.
    // A server still running at the deadline is killed, so its status is
    // death by signal and the assertion fails.
    let output = child.wait_with_output_within(Duration::from_secs(60));
    runtime.drop().await;
    assert!(
        output.status.success(),
        "the server did not stop gracefully within 60 seconds of SIGTERM: {:?}",
        output.status
    );
}
