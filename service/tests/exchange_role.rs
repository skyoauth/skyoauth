//! The exchange role (Q-roles; M2 PR 3): what `migrate`'s exchange grants
//! step gives it and refuses, and the server's start with
//! `SKYOAUTH_DATABASE_EXCHANGE_URL`, which a token-issuing replica needs.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE`
//! (see `common/mod.rs`).
//!
//! No test here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`.

#![cfg(unix)]

mod common;
mod runtime_server;

use std::process::Stdio;

use runtime_server::{RuntimeDb, login_url, server_command, spawn_until_listening};
use skyoauth_service::persistence;
use sqlx::{AssertSqlSafe, Connection as _, PgConnection};

const DIR_VAR: &str = "SKYOAUTH_SIGNING_KEY_DIR";
const EXCHANGE_VAR: &str = "SKYOAUTH_DATABASE_EXCHANGE_URL";

/// The output of a server that refuses to start as a token-issuing replica
/// of `runtime`, with `exchange` as its exchange URL.
fn refusal(runtime: &RuntimeDb, exchange: Option<&str>) -> String {
    let mut command = server_command(Some(&runtime.url));
    command.env(DIR_VAR, "/nonexistent/keys");
    if let Some(url) = exchange {
        command.env(EXCHANGE_VAR, url);
    }
    let output = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    runtime_server::all_output(&output)
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_token_issuing_replica_needs_a_login_held_to_the_exchange_matrix() {
    let mut runtime = RuntimeDb::create().await;
    let text = refusal(&runtime, None);
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_URL is not set"),
        "{text}"
    );
    // The runtime login holds far more than the matrix.
    let text = refusal(&runtime, Some(&runtime.url));
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_URL") && text.contains("UPDATE"),
        "{text}"
    );
    // A login without the grants lacks them.
    let (login, _) = runtime.db.create_login_role().await;
    let (_, bare) = login_url(&runtime.db, &runtime.pool, &login).await;
    let text = refusal(&runtime, Some(&bare));
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_URL") && text.contains("permission denied"),
        "{text}"
    );

    let exchange = runtime.exchange_url().await;
    let mut command = server_command(Some(&runtime.url));
    command
        .env(DIR_VAR, "/nonexistent/keys")
        .env(EXCHANGE_VAR, &exchange);
    let (_server, lines) = spawn_until_listening(command);
    assert!(!lines.contains("exchange role:"), "{lines}");
    runtime.drop().await;
}

/// The exchange role inserts a consumed assertion and reads authority rows;
/// it reads no consumed assertion and changes nothing. The grants step
/// refuses the runtime role, a member of it and a missing role, and leaves
/// the runtime role's grants as they were.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_exchange_grants_are_the_matrix_and_separate_from_the_runtime_role() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let mut connection = PgConnection::connect(&exchange).await.unwrap();
    sqlx::query("SELECT count(*) FROM trust_source")
        .execute(&mut connection)
        .await
        .unwrap();
    for sql in [
        "SELECT count(*) FROM consumed_assertion",
        "UPDATE trust_source SET name = name",
        "DELETE FROM principal_binding",
        "SELECT count(*) FROM audit_event",
    ] {
        let error = sqlx::query(AssertSqlSafe(sql))
            .execute(&mut connection)
            .await
            .expect_err(sql);
        let code = error.as_database_error().and_then(|err| err.code());
        assert_eq!(code.as_deref(), Some("42501"), "{sql}: {error}");
    }
    connection.close().await.unwrap();

    for (role, reason) in [
        (runtime.runtime_role.clone(), "must be separate"),
        (runtime.login.clone(), "must be separate"),
        ("skyoauth_no_such_role".to_owned(), "does not exist"),
    ] {
        let error =
            persistence::apply_exchange_privileges(&runtime.pool, &role, &runtime.runtime_role)
                .await
                .expect_err(&role);
        assert!(error.to_string().contains(reason), "{error}");
    }
    persistence::apply_runtime_privileges(&runtime.pool, &runtime.runtime_role)
        .await
        .unwrap();
    runtime.drop().await;
}
