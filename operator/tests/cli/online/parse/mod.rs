//! The socket flags as the binary parses them: its command line parser,
//! `operator/src/bin/skyoauth-operator/args.rs`, is compiled here, beside
//! the one `Failure` variant it builds, so `--socket`'s default is read
//! from what `parse` returns. No command is run: an online command run
//! without `--socket` would check, and connect to, whatever listens at the
//! default path on the machine that runs the test.
//!
//! Without `--socket`, every online command parses to the fixture's
//! `default_socket_path` (`tests/conformance/fixtures/_wire/socket_path.v1.json`,
//! whose member the `pg` target's harness compares with the service's own
//! default), with the other socket flags as given or at their defaults; a
//! `--socket` given wins over it; `--service-uid` stays required. Portable:
//! the parse is the same on every platform, Windows included, where the
//! online commands then exit 2 before any file is read
//! (`online_commands_exit_2_without_unix_sockets`). And `remote status`'s
//! connection flags, as given and at their defaults, which no run of the
//! binary shows yet.

use std::{ffi::OsString, path::PathBuf, time::Duration};

use crate::support::{socket_path_fixture, text};

/// The binary's `Failure`, as far as its parser builds one.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Usage(String),
}

/// The binary's command line parser. Most of what it declares is the
/// binary's to read, not this module's. (A `mod.rs`, so that the path is
/// relative to this file's directory both for rustc and for the root
/// step's self-test, `scripts/ci/root-transport-run.test.mjs`.)
#[allow(dead_code)]
#[path = "../../../../src/bin/skyoauth-operator/args.rs"]
mod args;

use args::{Command, SocketFlags, TrustAncestors, parse};

/// A recovery public key that parses.
const KEY: &str = "c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445a";

/// Each online command with the flags of its own it needs, none of them a
/// socket flag.
fn commands() -> [Vec<&'static str>; 7] {
    [
        vec![
            "bootstrap",
            "--instance-id",
            "019a9f3c-5b2e-7c41-9d8e-0000000c1001",
            "--credential-spki",
            "spki",
            "--trust-anchor",
            "deployment/operator-ca",
            "--recovery-key",
            KEY,
        ],
        vec![
            "issue-challenge",
            "--credential-spki",
            "spki",
            "--trust-anchor",
            "deployment/operator-ca",
            "--new-recovery-key",
            KEY,
            "--out",
            "challenge",
        ],
        vec!["preview", "--response", "response"],
        vec!["restore", "--response", "response"],
        vec!["status"],
        vec![
            "status",
            "--reconcile",
            "restore",
            "--challenge",
            "challenge",
        ],
        vec![
            "status",
            "--reconcile",
            "bootstrap",
            "--instance-id",
            "019a9f3c-5b2e-7c41-9d8e-0000000c1001",
            "--credential-spki",
            "spki",
            "--trust-anchor",
            "deployment/operator-ca",
            "--recovery-key",
            KEY,
        ],
    ]
}

/// The socket flags `arguments` parse to; panics on a usage error or a
/// command that is not online.
fn socket_flags(arguments: &[&str]) -> SocketFlags {
    match parse(arguments.iter().map(OsString::from)) {
        Ok(Command::Bootstrap(command)) => command.socket,
        Ok(Command::IssueChallenge(command)) => command.socket,
        Ok(Command::Preview(command)) => command.socket,
        Ok(Command::Restore(command)) => command.socket,
        Ok(Command::Status(command)) => command.socket,
        Ok(_) => panic!("not an online command: {arguments:?}"),
        Err(failure) => panic!("{failure:?}: {arguments:?}"),
    }
}

/// `arguments`: the command, `flags`, then the rest of `command`.
fn with(command: &[&'static str], flags: &[&'static str]) -> Vec<&'static str> {
    let mut arguments = vec![command[0]];
    arguments.extend(flags);
    arguments.extend(&command[1..]);
    arguments
}

/// The fixture's `default_socket_path`.
fn default_socket_path() -> PathBuf {
    PathBuf::from(text(&socket_path_fixture(), "default_socket_path"))
}

/// Without `--socket`, each online command's socket is the fixture's
/// default socket path, and the other socket flags are unchanged by it:
/// as given, or at their own defaults.
#[test]
fn without_socket_the_socket_is_the_fixtures_default() {
    let default = default_socket_path();
    for command in commands() {
        let flags = socket_flags(&with(&command, &["--service-uid", "1000"]));
        assert_eq!(flags.socket, default, "{command:?}");
        assert_eq!(flags.service_uid, 1000, "{command:?}");
        assert!(
            flags.trust_ancestors == TrustAncestors::ServiceOrRoot,
            "{command:?}"
        );
        assert_eq!(flags.total_wait, Duration::from_secs(100), "{command:?}");
        assert_eq!(flags.idle_wait, Duration::from_secs(10), "{command:?}");
        let flags = socket_flags(&with(
            &command,
            &[
                "--service-uid",
                "0",
                "--trust-ancestors",
                "root-only",
                "--total-wait",
                "7",
                "--idle-wait",
                "3",
            ],
        ));
        assert_eq!(flags.socket, default, "{command:?}");
        assert_eq!(flags.service_uid, 0, "{command:?}");
        assert!(
            flags.trust_ancestors == TrustAncestors::RootOnly,
            "{command:?}"
        );
        assert_eq!(flags.total_wait, Duration::from_secs(7), "{command:?}");
        assert_eq!(flags.idle_wait, Duration::from_secs(3), "{command:?}");
    }
}

/// A `--socket` given is the socket, whatever its place among the flags,
/// absolute or relative (a relative one is joined to the working
/// directory when it is checked, not here).
#[test]
fn a_socket_given_wins_over_the_default() {
    let default = default_socket_path();
    for command in commands() {
        for socket in ["/run/other/local.sock", "local.sock", "/run/skyoauth/x"] {
            let given = socket_flags(&with(
                &command,
                &["--socket", socket, "--service-uid", "1000"],
            ));
            assert_eq!(given.socket, PathBuf::from(socket), "{command:?}");
            assert_ne!(given.socket, default, "{command:?}");
            let mut arguments = command.clone();
            arguments.extend(["--service-uid", "1000", "--socket", socket]);
            assert_eq!(
                socket_flags(&arguments).socket,
                PathBuf::from(socket),
                "{arguments:?}"
            );
        }
        // The default's own path, given, is the same path.
        let given = socket_flags(&with(
            &command,
            &[
                "--socket",
                "/run/skyoauth/local.sock",
                "--service-uid",
                "1000",
            ],
        ));
        assert_eq!(given.socket, default, "{command:?}");
    }
}

/// `--service-uid` stays required, with or without `--socket`, and a
/// `--socket` without a value is still a usage error.
#[test]
fn the_service_uid_stays_required() {
    for command in commands() {
        for flags in [&[][..], &["--socket", "s"][..]] {
            let arguments = with(&command, flags);
            assert_eq!(
                parse(arguments.iter().map(OsString::from)).err(),
                Some(Failure::Usage("--service-uid is required".into())),
                "{arguments:?}"
            );
        }
        let mut arguments = with(&command, &["--service-uid", "1000"]);
        arguments.push("--socket");
        assert_eq!(
            parse(arguments.iter().map(OsString::from)).err(),
            Some(Failure::Usage("--socket needs a value".into())),
            "{arguments:?}"
        );
    }
}

/// `remote status`'s connection flags (CONN,
/// docs/proposals/operator-cli-remote.md) as parsed, which no run of the
/// binary shows before its TLS client is built: each value as given, in
/// any order, and without the optional ones their defaults: the server
/// name the endpoint's host, a total wait of 300 seconds, an idle wait of
/// 60 (a read's), no `--json`, no `--verbose`.
// Mutants: a default wait changed or swapped; the server name not
// defaulted to the endpoint's host, or a given one ignored; a switch read
// as always on or off; two flags' values swapped.
#[test]
fn remote_status_parses_conn_with_its_defaults() {
    use skyoauth_operator::remote::{Endpoint, InstanceId, ServerName};
    let conn = |arguments: &[&str]| {
        let mut all = vec!["remote", "status"];
        all.extend(arguments);
        match parse(all.iter().map(OsString::from)) {
            Ok(Command::RemoteStatus(command)) => command.conn,
            Ok(_) => panic!("not remote status: {all:?}"),
            Err(failure) => panic!("{failure:?}: {all:?}"),
        }
    };
    let required = [
        "--endpoint",
        "admin.example:8443",
        "--ca",
        "ca.pem",
        "--cert",
        "cert.pem",
        "--key",
        "key.pem",
        "--instance-id",
        "019a9f3c-5b2e-7c41-9d8e-0000000c1001",
    ];
    let defaults = conn(&required);
    assert!(defaults.endpoint == Endpoint::parse("admin.example:8443").unwrap());
    assert!(defaults.server_name == ServerName::parse("admin.example").unwrap());
    assert!(
        defaults.instance_id == InstanceId::parse("019a9f3c-5b2e-7c41-9d8e-0000000c1001").unwrap()
    );
    assert_eq!(
        [defaults.ca, defaults.cert, defaults.key],
        ["ca.pem", "cert.pem", "key.pem"].map(PathBuf::from)
    );
    assert_eq!(
        (defaults.total_wait, defaults.idle_wait),
        (Duration::from_secs(300), Duration::from_secs(60))
    );
    assert_eq!((defaults.json, defaults.verbose), (false, false));
    let v6 = conn(&[
        "--verbose",
        "--idle-wait",
        "57",
        "--key",
        "k",
        "--instance-id",
        "019a9f3c-5b2e-7c41-9d8e-0000000c1002",
        "--cert",
        "c",
        "--endpoint",
        "[::1]:443",
        "--total-wait",
        "111",
        "--ca",
        "a",
    ]);
    assert!(v6.server_name == ServerName::parse("::1").unwrap());
    assert_eq!([v6.ca, v6.cert, v6.key], ["a", "c", "k"].map(PathBuf::from));
    assert_eq!(
        (v6.total_wait, v6.idle_wait),
        (Duration::from_secs(111), Duration::from_secs(57))
    );
    assert_eq!((v6.json, v6.verbose), (false, true));
    let mut given = required.to_vec();
    given.extend(["--json", "--server-name", "192.0.2.1"]);
    let given = conn(&given);
    assert!(given.server_name == ServerName::parse("192.0.2.1").unwrap());
    assert_eq!((given.json, given.verbose), (true, false));
}
