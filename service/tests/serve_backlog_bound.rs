//! The server's start with the issuance backlog bound's variables (M2 WP19):
//! a value that is not a number in range refuses the start before the server
//! connects, naming the variable and never the value.
//!
//! No test here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`.

#![cfg(unix)]

#[allow(dead_code, reason = "this test needs no database")]
mod common;
#[allow(dead_code, reason = "this test needs no database")]
mod runtime_server;

use std::process::Stdio;

use runtime_server::server_command;

#[test]
fn a_bad_backlog_bound_refuses_the_start_naming_its_variable_only() {
    for variable in [
        "SKYOAUTH_ISSUANCE_MAX_BACKLOG_RECORDS",
        "SKYOAUTH_ISSUANCE_MAX_BACKLOG_SECONDS",
    ] {
        // Refused before the database is reached: nothing listens on port 1.
        let output = server_command(Some("postgres://nobody@127.0.0.1:1/none"))
            .env(variable, "many-secret")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let text = runtime_server::all_output(&output);
        assert!(
            text.contains(&format!("{variable} must be a whole number from 1 to ")),
            "{text}"
        );
        assert!(!text.contains("many-secret"), "{text}");
    }
}
