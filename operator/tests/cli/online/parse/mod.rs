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

use args::{Command, KeySource, Pkcs11Flags, SocketFlags, TrustAncestors, parse};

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
        [defaults.ca, defaults.cert],
        ["ca.pem", "cert.pem"].map(PathBuf::from)
    );
    assert_eq!(defaults.key, KeySource::File(PathBuf::from("key.pem")));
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
    assert_eq!([v6.ca, v6.cert], ["a", "c"].map(PathBuf::from));
    assert_eq!(v6.key, KeySource::File(PathBuf::from("k")));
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

/// `--key-source pkcs11`'s flags as parsed (docs/proposals/operator-cli-pkcs11.md),
/// in any order and in the `=` form, each value as given; `--key-source
/// file` the same as no `--key-source`.
// Mutants: two of the four values swapped; `file` read as another source.
#[test]
fn remote_status_parses_the_pkcs11_key_source() {
    let parsed = |arguments: &[&str]| {
        let mut all = vec![
            "remote",
            "status",
            "--endpoint",
            "admin.example:8443",
            "--ca",
            "ca.pem",
            "--cert",
            "cert.pem",
            "--instance-id",
            "019a9f3c-5b2e-7c41-9d8e-0000000c1001",
        ];
        all.extend(arguments);
        match parse(all.iter().map(OsString::from)) {
            Ok(Command::RemoteStatus(command)) => command.conn.key,
            Ok(_) => panic!("not remote status: {all:?}"),
            Err(failure) => panic!("{failure:?}: {all:?}"),
        }
    };
    assert_eq!(
        parsed(&[
            "--pkcs11-pin-file",
            "pin",
            "--pkcs11-object=client key",
            "--key-source",
            "pkcs11",
            "--pkcs11-token",
            "operator token",
            "--pkcs11-module=/usr/lib/module.so",
        ]),
        KeySource::Pkcs11(Pkcs11Flags {
            module: PathBuf::from("/usr/lib/module.so"),
            token: "operator token".to_owned(),
            object: "client key".to_owned(),
            pin_file: PathBuf::from("pin"),
        })
    );
    assert_eq!(
        parsed(&["--key-source=file", "--key", "key.pem"]),
        KeySource::File(PathBuf::from("key.pem"))
    );
}

/// CONN for the remote commands below, its files not read by the parse.
const CONN: [&str; 10] = [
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

/// `remote operations COMMAND` with CONN, then `more`, parsed.
fn remote_operations(command: &str, more: &[&str]) -> Result<Command, Failure> {
    let mut arguments = vec!["remote", "operations", command];
    arguments.extend(CONN);
    arguments.extend(more);
    parse(arguments.iter().map(OsString::from))
}

/// A digest of 43 characters of unpadded base64url that begins with `--`.
const DASH_DIGEST: &str = "--RIPPAwz6Nhe--aT7k-buCc5Et3a6-AfTh09zH3pEg";

/// A flag's value given in its own argument, `--flag=VALUE` (lead ruling,
/// 2026-12-18): for every flag that takes a value, split at the first
/// `=`, the value kept whole (an `=` in it, a leading `--`), the argument
/// counted as one; refused as a value given apart is (empty, twice); a
/// name before the `=` that is no flag of the command is refused as
/// before; and a value given as the next argument still may not begin
/// with `--`.
// Mutants: the argument split at its last `=`; the `--` refusal applied to
// the value after the `=`; a next argument that begins with `--` taken as
// a value; the `=` form taken for a switch or a flag of another command,
// or not counted once against "given more than once".
#[test]
fn a_value_may_follow_its_flag_after_an_equals_sign() {
    use args::{Decide, Read};
    let usage = |message: &str| Some(Failure::Usage(message.to_owned()));
    // The socket flags and a file of the online commands, `=` in a value
    // kept, a value that begins with `--` taken after the `=`.
    let flags = socket_flags(&[
        "preview",
        "--response",
        "r",
        "--socket=/run/a=b/local.sock",
        "--service-uid=1000",
        "--total-wait=7",
    ]);
    assert_eq!(flags.socket, PathBuf::from("/run/a=b/local.sock"));
    assert_eq!(
        (flags.service_uid, flags.total_wait),
        (1000, Duration::from_secs(7))
    );
    for (value, path) in [("--response=a=b", "a=b"), ("--response=--r", "--r")] {
        match parse(
            ["preview", "--service-uid", "1", value]
                .iter()
                .map(OsString::from),
        ) {
            Ok(Command::Preview(preview)) => assert_eq!(preview.response, PathBuf::from(path)),
            Ok(_) => panic!("not preview: {value}"),
            Err(failure) => panic!("{failure:?}: {value}"),
        }
    }
    // The approve of a digest that begins with `--`, CONN and the IDs in
    // either form.
    let joined = format!("--request-digest={DASH_DIGEST}");
    match remote_operations(
        "approve",
        &[
            "--tenant=ten_a",
            "--operation=op_1",
            &joined,
            "--expected-revision=7",
        ],
    ) {
        Ok(Command::RemoteDecide(decide)) => {
            assert_eq!(decide.tenant.unwrap().as_str(), "ten_a");
            assert_eq!(decide.operation.as_str(), "op_1");
            let Decide::Approve {
                request_digest,
                expected_revision,
            } = decide.decide
            else {
                panic!("not an approve");
            };
            assert_eq!(request_digest.as_str(), DASH_DIGEST);
            assert_eq!(expected_revision.get(), 7);
        }
        Ok(_) => panic!("not a decision"),
        Err(failure) => panic!("{failure:?}"),
    }
    match remote_operations("list", &["--after=op_9", "--json"]) {
        Ok(Command::RemoteRead(read)) => {
            let Read::Operations { tenant, after } = read.read else {
                panic!("not the operations list");
            };
            assert!(tenant.is_none());
            assert_eq!(after.unwrap().as_str(), "op_9");
            assert!(read.conn.json);
        }
        Ok(_) => panic!("not a read"),
        Err(failure) => panic!("{failure:?}"),
    }
    // CONN's own flags, in the `=` form.
    match parse(
        [
            "remote",
            "status",
            "--endpoint=admin.example:8443",
            "--ca=c=a.pem",
            "--cert",
            "cert.pem",
            "--key=key.pem",
            "--instance-id=019a9f3c-5b2e-7c41-9d8e-0000000c1001",
            "--idle-wait=57",
        ]
        .iter()
        .map(OsString::from),
    ) {
        Ok(Command::RemoteStatus(status)) => {
            assert_eq!(status.conn.ca, PathBuf::from("c=a.pem"));
            assert_eq!(status.conn.key, KeySource::File(PathBuf::from("key.pem")));
            assert_eq!(status.conn.idle_wait, Duration::from_secs(57));
        }
        Ok(_) => panic!("not remote status"),
        Err(failure) => panic!("{failure:?}"),
    }

    let refused = |command: &str, more: &[&str]| remote_operations(command, more).err();
    let approve = |more: &[&str]| {
        let mut all = vec!["--operation", "op_1", "--expected-revision", "7"];
        all.extend(more);
        refused("approve", &all)
    };
    // The value after the first `=` is the flag's, an `=` in it included.
    let Some(Failure::Usage(message)) = approve(&["--request-digest=a=b"]) else {
        panic!("a digest of a=b");
    };
    assert!(
        message.starts_with("--request-digest is refused: "),
        "{message}"
    );
    // A digest that begins with `--`, as the next argument: a flag.
    assert_eq!(
        approve(&["--request-digest", DASH_DIGEST]),
        usage("--request-digest needs a value")
    );
    assert_eq!(
        refused(
            "approve",
            &[
                "--operation",
                "op_1",
                "--request-digest",
                "--expected-revision",
                "7"
            ]
        ),
        usage("--request-digest needs a value")
    );
    assert_eq!(
        refused("get", &["--operation", "--x"]),
        usage("--operation needs a value")
    );
    // Empty after the `=`, as an empty value given apart.
    assert_eq!(
        approve(&["--request-digest="]),
        usage("--request-digest has an empty value")
    );
    assert_eq!(
        refused("get", &["--operation="]),
        usage("--operation has an empty value")
    );
    // At most once, whichever the forms.
    for twice in [
        ["--operation=op_1", "--operation", "op_2"],
        ["--operation", "op_1", "--operation=op_2"],
    ] {
        assert_eq!(
            refused("get", &twice),
            usage("--operation is given more than once"),
            "{twice:?}"
        );
    }
    assert_eq!(
        refused("get", &["--operation=op_1", "--operation=op_2"]),
        usage("--operation is given more than once")
    );
    // No flag of the command before the `=`: refused as before, the `=`
    // form counted as one argument (`remote operations get` and CONN are
    // arguments 1 to 13, `--operation=op_1` 14).
    for argument in [
        "--bogus=1",
        "--json=1",
        "--operation-x=1",
        "=op_1",
        "--request-digest=x",
        "x",
    ] {
        assert_eq!(
            refused("get", &["--operation=op_1", argument]),
            usage("argument 15 is not a flag of remote operations get"),
            "{argument}"
        );
    }
    // The help where a flag is expected, never as the `=` form's value.
    match remote_operations("get", &["--operation=-h"]) {
        Ok(Command::RemoteRead(read)) => {
            let Read::Operation { tenant, operation } = read.read else {
                panic!("not the operation get");
            };
            assert!(tenant.is_none());
            assert_eq!(operation.as_str(), "-h");
        }
        Ok(_) => panic!("not an operation read"),
        Err(failure) => panic!("{failure:?}"),
    }
    assert!(matches!(
        remote_operations("get", &["--operation=op_1", "-h"]),
        Ok(Command::Help)
    ));
}

/// The value after the `=` is kept exactly, a space before or after it
/// included, as a value given as the next argument is.
// Mutant: the value after the `=` trimmed.
#[test]
fn a_value_after_an_equals_sign_keeps_its_spaces() {
    match parse(
        ["preview", "--service-uid", "1", "--response= r "]
            .iter()
            .map(OsString::from),
    ) {
        Ok(Command::Preview(preview)) => assert_eq!(preview.response, PathBuf::from(" r ")),
        Ok(_) => panic!("not preview"),
        Err(failure) => panic!("{failure:?}"),
    }
    let mut arguments = vec!["remote", "status"];
    arguments.extend(CONN);
    arguments.push("--server-name= ");
    // A server name of one space: refused by the name's own check, not
    // taken as empty.
    let Err(Failure::Usage(message)) = parse(arguments.iter().map(OsString::from)) else {
        panic!("a server name of one space");
    };
    assert_ne!(message, "--server-name has an empty value");
}

/// A `--flag=VALUE` argument that is not UTF-8 is refused, naming the
/// flag: the value is split from the argument's text.
// Mutant: such an argument taken for an unknown flag, or its bytes split.
#[cfg(unix)]
#[test]
fn a_joined_value_that_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStringExt as _;
    let mut arguments: Vec<OsString> = ["preview", "--service-uid", "1"]
        .iter()
        .map(OsString::from)
        .collect();
    arguments.push(OsString::from_vec(b"--response=\xff".to_vec()));
    assert_eq!(
        parse(arguments).err(),
        Some(Failure::Usage("--response=VALUE is not UTF-8".to_owned()))
    );
}
