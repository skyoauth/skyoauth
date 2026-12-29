//! `remote status` (docs/proposals/operator-cli-remote.md, S9a), run as a
//! process: its connection flags (CONN) and, on Unix, the reading of its
//! credential files, with the TLS fixture's certificates and keys
//! (`tests/conformance/fixtures/_tls/tls.test-key.json`), and its read of
//! the instance identity from an in-process TLS server on 127.0.0.1
//! (`crate::remote::exchange`'s), the binary on the system clock.
//!
//! Portable: every usage error (exit 2, before any file is read: the files
//! named do not exist, and a read would be exit 3). Unix (the first release
//! is Linux only): each credential outcome, exit 3 or 1 (a key that is not
//! the certificate's before any connection); the read's outcomes, exit 0
//! (its output, `--json`, `--verbose`), 1 and 6. Every run is checked as
//! `super::run` checks one (exit codes 0 to 6 here) and for what it must
//! never print: the endpoint, the server name, a path, another instance ID,
//! or a byte of a key file. Each test names, in a comment, the mutants it
//! kills.

use std::ffi::{OsStr, OsString};

use super::{HINT, Run, run_up_to};

/// The endpoint and server name given: never printed.
pub(super) const ENDPOINT: &str = "sentinel-7f3a.example:8443";
const SERVER_NAME: &str = "name-sentinel-7f3a.example";

/// An instance ID that parses.
pub(super) const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000c1001";

/// The line after the message of exit 6.
#[cfg(unix)]
pub(super) const UNCHANGED_NEXT: &str =
    "Nothing was changed by this command: it may be run again.\n";

/// Runs the binary with `arguments`, checks it as [`super::run`] does with
/// the exit codes 0 to 6, and that it prints none of `hidden`, the
/// endpoint or the server name.
pub(super) fn remote<S: AsRef<OsStr>>(arguments: &[S], hidden: &[String]) -> Run {
    let run = run_up_to(None, arguments, 6);
    let mut needles = vec!["sentinel".to_owned(), "7f3a".to_owned()];
    needles.extend_from_slice(hidden);
    for needle in &needles {
        assert!(
            !run.stdout.contains(needle.as_str()) && !run.stderr.contains(needle.as_str()),
            "{needle:?} is printed: {run:?}"
        );
    }
    run
}

/// `remote status` with every required flag, the files at `ca`, `cert`
/// and `key`, then `more`.
fn status(ca: &OsStr, cert: &OsStr, key: &OsStr, more: &[&str]) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = ["remote", "status", "--endpoint", ENDPOINT]
        .iter()
        .map(OsString::from)
        .collect();
    for (flag, path) in [("--ca", ca), ("--cert", cert), ("--key", key)] {
        arguments.push(flag.into());
        arguments.push(path.to_owned());
    }
    arguments.extend(["--instance-id", INSTANCE].iter().map(OsString::from));
    arguments.extend(more.iter().map(OsString::from));
    arguments
}

/// A file that does not exist: a usage error comes before it is read.
pub(super) const NONE: &str = "no-such-file";

/// `remote FAMILY COMMAND` (a read, a write or a decision) with CONN at
/// `endpoint` and the files `ca`, `cert` and `key`, then `more`.
pub(super) fn remote_command<S: AsRef<OsStr>>(
    family: &str,
    command: &str,
    endpoint: &str,
    files: [&OsString; 3],
    more: &[S],
) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = ["remote", family, command, "--endpoint", endpoint]
        .iter()
        .map(OsString::from)
        .collect();
    for (flag, path) in ["--ca", "--cert", "--key"].into_iter().zip(files) {
        arguments.push(flag.into());
        arguments.push(path.clone());
    }
    arguments.extend(["--instance-id", INSTANCE].iter().map(OsString::from));
    arguments.extend(more.iter().map(|value| value.as_ref().to_owned()));
    arguments
}

/// `remote FAMILY COMMAND` ([`remote_command`]) at [`ENDPOINT`] with
/// files that do not exist ([`NONE`]), then `more`.
pub(super) fn unread(family: &str, command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    remote_command(family, command, ENDPOINT, [&none, &none, &none], more)
}

/// The run of `remote FAMILY COMMAND` whose flags parse: off Unix exit 2
/// with its fixed text; on Unix exit 3, the first file read and missing.
pub(super) fn parsed(family: &str, command: &str) -> Run {
    if cfg!(unix) {
        Run {
            code: 3,
            stdout: String::new(),
            stderr: "skyoauth-operator: --ca: the file cannot be read (entity not found)\n"
                .to_owned(),
        }
    } else {
        Run {
            code: 2,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote {family} {command} needs a Unix system: the first \
                 release is Linux only\n{HINT}"
            ),
        }
    }
}

/// A usage error: exit 2, `message` and the usage hint, nothing on
/// standard output.
pub(super) fn usage(message: &str) -> Run {
    Run {
        code: 2,
        stdout: String::new(),
        stderr: format!("skyoauth-operator: {message}\n{HINT}"),
    }
}

// Mutants: a required flag made optional; the "more than once" check
// dropped for a flag or a switch; a switch taking a value; an unknown flag
// taken; the remote command's position off by one in a message.
#[test]
fn remote_status_takes_each_conn_flag_once() {
    let none = OsStr::new("no-such-file");
    let full = status(none, none, none, &[]);
    let full: Vec<&str> = full
        .iter()
        .map(|argument| argument.to_str().unwrap())
        .collect();
    // Each required flag missing: its flag and its value removed.
    for flag in ["--endpoint", "--ca", "--cert", "--key", "--instance-id"] {
        let at = full.iter().position(|argument| *argument == flag).unwrap();
        let mut arguments = full.clone();
        arguments.drain(at..at + 2);
        assert_eq!(
            remote(&arguments, &[]),
            usage(&format!("{flag} is required")),
            "{flag}"
        );
    }
    // Each flag twice, the values valid.
    for (flag, value) in [
        ("--endpoint", ENDPOINT),
        ("--ca", "no-such-file"),
        ("--cert", "no-such-file"),
        ("--key", "no-such-file"),
        ("--instance-id", INSTANCE),
        ("--server-name", SERVER_NAME),
        ("--total-wait", "5"),
        ("--idle-wait", "5"),
        ("--key-source", "file"),
    ] {
        let mut arguments = full.clone();
        arguments.extend([flag, value, flag, value]);
        assert_eq!(
            remote(&arguments, &[]),
            usage(&format!("{flag} is given more than once")),
            "{flag}"
        );
    }
    for switch in ["--json", "--verbose"] {
        let mut arguments = full.clone();
        arguments.extend([switch, switch]);
        assert_eq!(
            remote(&arguments, &[]),
            usage(&format!("{switch} is given more than once")),
            "{switch}"
        );
        // A switch takes no value: what follows it is the next flag.
        let mut arguments = full.clone();
        arguments.extend([switch, "yes"]);
        let position = arguments.len();
        assert_eq!(
            remote(&arguments, &[]),
            usage(&format!(
                "argument {position} is not a flag of remote status"
            )),
            "{switch}"
        );
    }
    for (extra, message) in [
        (&["--bogus", "x"][..], "remote status has no flag --bogus"),
        // The flags of the local commands are not CONN's.
        (&["--socket", "x"], "remote status has no flag --socket"),
        (
            &["--service-uid", "0"],
            "remote status has no flag --service-uid",
        ),
        (
            &["--seed-file", "x"],
            "remote status has no flag --seed-file",
        ),
        (&["-k", "x"], "argument 13 is not a flag of remote status"),
        (&["--endpoint"], "--endpoint is given more than once"),
    ] {
        let mut arguments = full.clone();
        arguments.extend(extra);
        assert_eq!(remote(&arguments, &[]), usage(message), "{extra:?}");
    }
    // A flag without its value, or followed by another flag.
    assert_eq!(
        remote(&["remote", "status", "--key"], &[]),
        usage("--key needs a value")
    );
    assert_eq!(
        remote(&["remote", "status", "--key", "--ca", "x"], &[]),
        usage("--key needs a value")
    );
    assert_eq!(
        remote(&["remote", "status", "--key", ""], &[]),
        usage("--key has an empty value")
    );
}

/// The PKCS#11 flags, each with a value that parses.
const PKCS11: [(&str, &str); 4] = [
    ("--pkcs11-module", "/no/such/module.so"),
    ("--pkcs11-token", "token"),
    ("--pkcs11-object", "object"),
    ("--pkcs11-pin-file", NONE),
];

/// `remote status` at [`ENDPOINT`] with `--key-source pkcs11`, files that
/// do not exist ([`NONE`]), no `--key`, the [`PKCS11`] flags but `skip`,
/// then `more`.
fn pkcs11_status(skip: &str, more: &[&str]) -> Vec<String> {
    let mut arguments: Vec<String> = [
        "remote",
        "status",
        "--endpoint",
        ENDPOINT,
        "--ca",
        NONE,
        "--cert",
        NONE,
        "--instance-id",
        INSTANCE,
        "--key-source",
        "pkcs11",
    ]
    .map(String::from)
    .to_vec();
    for (flag, value) in PKCS11 {
        if flag != skip {
            arguments.extend([flag.to_owned(), value.to_owned()]);
        }
    }
    arguments.extend(more.iter().map(|value| (*value).to_owned()));
    arguments
}

// Mutants: a key source other than file or pkcs11 taken; `--key` taken
// beside pkcs11 (a fallback to the file), or a `--pkcs11-*` flag beside the
// file; either refusal made after a required flag or a file is read; the
// default changed.
#[test]
fn a_key_source_takes_its_own_flags_before_any_file_is_read() {
    let source = |family, command, more: &[&str]| remote(&unread(family, command, more), &[]);
    let no_key = usage("--key is not taken with --key-source pkcs11: the key stays on the token");
    // `unread` gives `--key`: with pkcs11 it is refused first.
    for (family, command) in [("tenants", "list"), ("tenants", "create")] {
        assert_eq!(source(family, command, &["--key-source", "pkcs11"]), no_key);
    }
    assert_eq!(
        source("tenants", "list", &["--key-source", "file"]),
        parsed("tenants", "list")
    );
    for value in [
        "PKCS11",
        "macos-keychain",
        "windows-cng",
        "softhsm",
        "files",
    ] {
        assert_eq!(
            source("tenants", "list", &["--key-source", value]),
            usage("--key-source is not file or pkcs11"),
            "{value}"
        );
    }
    for (flag, value) in PKCS11 {
        let only = usage(&format!("{flag} is taken only with --key-source pkcs11"));
        assert_eq!(source("tenants", "list", &[flag, value]), only, "{flag}");
        assert_eq!(
            source("tenants", "list", &["--key-source", "file", flag, value]),
            only,
            "{flag}"
        );
        // With no other flag at all, so before any of them is asked for.
        assert_eq!(remote(&["remote", "status", flag, value], &[]), only);
    }
    assert_eq!(
        remote(
            &["remote", "status", "--key", NONE, "--key-source=pkcs11"],
            &[]
        ),
        no_key
    );
}

// Mutants: a pkcs11 flag made optional, or required in another order; a
// relative module path taken (a search of the library path); a token
// label over 32 bytes taken; the pkcs11 flags read before `--endpoint`;
// a file read before the flags are all checked.
#[test]
fn the_pkcs11_flags_are_each_required_and_checked_before_any_file_is_read() {
    for (flag, _) in PKCS11 {
        assert_eq!(
            remote(&pkcs11_status(flag, &[]), &[]),
            usage(&format!("{flag} is required")),
            "{flag}"
        );
        let mut twice = pkcs11_status("", &[]);
        let value = PKCS11.iter().find(|(given, _)| *given == flag).unwrap().1;
        twice.extend([flag.to_owned(), value.to_owned()]);
        assert_eq!(
            remote(&twice, &[]),
            usage(&format!("{flag} is given more than once")),
            "{flag}"
        );
    }
    // The first flag missing is named in CONN's order.
    assert_eq!(
        remote(&["remote", "status", "--key-source", "pkcs11"], &[]),
        usage("--endpoint is required")
    );
    for module in ["libsofthsm2.so", "./module.so", "lib/module.so"] {
        assert_eq!(
            remote(
                &pkcs11_status("--pkcs11-module", &["--pkcs11-module", module]),
                &[]
            ),
            usage("--pkcs11-module is not an absolute path: the module is never searched for"),
            "{module}"
        );
    }
    let label = "t".repeat(32);
    let long = "t".repeat(33);
    let over = remote(
        &pkcs11_status("--pkcs11-token", &["--pkcs11-token", &long]),
        &[],
    );
    assert_eq!(
        over,
        usage("--pkcs11-token is longer than 32 bytes, a token label's most")
    );
    // Every flag as required: the files are then read, the first missing.
    for arguments in [
        pkcs11_status("", &[]),
        pkcs11_status("--pkcs11-token", &["--pkcs11-token", &label]),
    ] {
        let run = remote(&arguments, &[]);
        #[cfg(unix)]
        assert_eq!(
            run,
            Run {
                code: 3,
                stdout: String::new(),
                stderr: "skyoauth-operator: --ca: the file cannot be read (entity not found)\n"
                    .to_owned(),
            }
        );
        #[cfg(not(unix))]
        assert_eq!(run.code, 2);
    }
}

// Mutants: `Endpoint::parse`, `InstanceId::parse`, `ServerName::parse` or
// the waits' parse not called (a bad value taken, then exit 3 on the
// missing files); a message that repeats the value.
#[test]
fn remote_status_refuses_a_bad_value_before_any_file_is_read() {
    let none = OsStr::new("no-such-file");
    let endpoint = |value: &str| {
        let mut arguments = status(none, none, none, &[]);
        arguments[3] = value.into();
        arguments
    };
    let refused_endpoint = "--endpoint is refused: not HOST:PORT, HOST a DNS name, an IPv4 \
                            address or an IPv6 address in brackets";
    let refused_port =
        "--endpoint is refused: the port is not from 1 to 65535 in its shortest decimal form";
    for (value, message) in [
        ("sentinel-7f3a.example", refused_endpoint),
        ("::1:443", refused_endpoint),
        ("[fe80::7f3a%eth0]:443", refused_endpoint),
        ("https://sentinel-7f3a.example:443", refused_endpoint),
        ("sentinel_7f3a.example:443", refused_endpoint),
        ("sentinel-7f3a.example:0", refused_port),
        ("sentinel-7f3a.example:65536", refused_port),
        ("[::7f3a]:080", refused_port),
    ] {
        assert_eq!(remote(&endpoint(value), &[]), usage(message), "{value}");
    }
    let refused_instance =
        "--instance-id is refused: not a UUID in lowercase hexadecimal with its four hyphens";
    for value in [
        "019A9F3C-5B2E-7C41-9D8E-0000000C1001",
        "019a9f3c5b2e7c419d8e0000000c1001",
        "7f3a",
        "{019a9f3c-5b2e-7c41-9d8e-0000000c1001}",
    ] {
        let mut arguments = status(none, none, none, &[]);
        let at = arguments.len() - 1;
        arguments[at] = value.into();
        assert_eq!(remote(&arguments, &[]), usage(refused_instance), "{value}");
    }
    for value in [
        "sentinel_7f3a.example",
        "[::1]",
        "sentinel-7f3a.example:443",
    ] {
        assert_eq!(
            remote(&status(none, none, none, &["--server-name", value]), &[]),
            usage("--server-name is refused: not a DNS name or an IP address"),
            "{value}"
        );
    }
    for flag in ["--total-wait", "--idle-wait"] {
        for value in ["0", "-1", "01", "1.5", "x", "+5"] {
            assert_eq!(
                remote(&status(none, none, none, &[flag, value]), &[]),
                usage(&format!(
                    "{flag} is not a whole number of seconds over zero in its shortest decimal \
                     form"
                )),
                "{flag} {value}"
            );
        }
    }
}

// Mutants: the range check dropped (a wait under the read's 51 s minimum,
// or over `MAX_WAIT`, taken, then exit 3 on the missing files, or a panic
// on the clock); a bound off by one; the check made after the files are
// read.
#[test]
fn remote_status_refuses_a_wait_out_of_range_before_any_file_is_read() {
    let none = OsStr::new("no-such-file");
    for flag in ["--total-wait", "--idle-wait"] {
        for value in ["1", "50", "1000000001", "9223372036854775807"] {
            assert_eq!(
                remote(&status(none, none, none, &[flag, value]), &[]),
                usage(&format!(
                    "{flag} is out of range: 51 to 1000000000 seconds for this command"
                )),
                "{flag} {value}"
            );
        }
        // Past what a whole number of seconds is parsed as.
        assert_eq!(
            remote(
                &status(none, none, none, &[flag, "9223372036854775808"]),
                &[]
            ),
            usage(&format!(
                "{flag} is not a whole number of seconds over zero in its shortest decimal form"
            )),
            "{flag}"
        );
        // Each bound is taken: the files are then read, and the first is
        // missing (off Unix, the fixed refusal comes first).
        for value in ["51", "1000000000"] {
            let run = remote(&status(none, none, none, &[flag, value]), &[]);
            #[cfg(unix)]
            assert_eq!(
                run,
                Run {
                    code: 3,
                    stdout: String::new(),
                    stderr: "skyoauth-operator: --ca: the file cannot be read (entity not found)\n"
                        .to_owned(),
                },
                "{flag} {value}"
            );
            #[cfg(not(unix))]
            assert_eq!(run.code, 2, "{flag} {value}");
        }
    }
}

// Mutants: the remote command's help or usage arms dropped; `remote`
// alone taken; the help's wipe claim widened past the buffers the client
// owns, or its revocation residual dropped; the `--flag=VALUE` lines
// dropped from after CONN.
#[test]
fn remote_takes_a_command_and_the_help_where_one_is_expected() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote status CONN",
        "CONN is: --endpoint HOST:PORT --ca FILE --cert FILE --key FILE\n      --instance-id \
         UUID [--server-name NAME]\n      [--total-wait SECONDS] [--idle-wait SECONDS] [--json] \
         [--verbose]\n  A flag's value may also be given in the flag's argument, --flag=VALUE,\n  \
         split at the first =. That is the one way to give a value that begins\n  with --, such \
         as a request digest that does: --request-digest=--...\n",
        "nothing was changed. It never exits 5.",
        "The key is\nnever taken from the command line or the environment and never printed.\nThe \
         buffers this client owns, the key file's bytes and the key's DER, are\nwiped before any \
         connection is made. Not wiped by the client: the TLS\nprovider's signing key, which holds \
         the key while the command runs, and\nthe copies the provider makes (whether it clears \
         them is not verified);\ncopies the system makes (swap, a core dump); and what a killed \
         process\nleaves. The client checks no CRL and no OCSP for the server's\ncertificate.",
        "--total-wait (default 300) and --idle-wait\n(default 60) are whole seconds from 51 (over \
         the server's 50 s deadline for\na read) to 1000000000.",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    // The key is not claimed wiped from the whole process.
    assert!(
        !help
            .stdout
            .contains("wiped from this process's memory once read")
    );
    for arguments in [
        vec!["remote", "--help"],
        vec!["remote", "-h"],
        vec!["remote", "help"],
        vec!["remote", "status", "--help"],
        vec!["remote", "status", "--endpoint", ENDPOINT, "-h"],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
    for (arguments, message) in [
        (vec!["remote"], "remote needs a command (argument 2)"),
        (
            vec!["remote", "bogus"],
            "unknown remote command (argument 2)",
        ),
        (
            vec!["remote", "--bogus"],
            "unknown remote command (argument 2)",
        ),
        (
            vec!["remote", "help", "-h"],
            "the help takes no other argument",
        ),
        (
            vec!["remote", "--help", "status"],
            "the help takes no other argument",
        ),
        // `-h` as a value is a value: here a missing one.
        (
            vec!["remote", "status", "--key", "--help"],
            "--key needs a value",
        ),
        (
            vec!["remote", "status", "help"],
            "argument 3 is not a flag of remote status",
        ),
        (
            vec!["status", "remote"],
            "argument 2 is not a flag of status",
        ),
    ] {
        assert_eq!(remote(&arguments, &[]), usage(message), "{arguments:?}");
    }
}

// Mutant: a non-UTF-8 path taken (the spec's arguments rule).
#[cfg(unix)]
#[test]
fn remote_status_refuses_a_value_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    let none = OsStr::new("no-such-file");
    let bad = OsStr::from_bytes(b"key-\xff");
    assert_eq!(
        remote(&status(none, none, bad, &[]), &[]),
        usage("--key is not UTF-8")
    );
    assert_eq!(
        remote(&status(bad, none, none, &[]), &[]),
        usage("--ca is not UTF-8")
    );
}

/// Off Unix, `remote status` is parsed with its flags, then refused with
/// exit 2 and its fixed text before any file is read.
#[cfg(not(unix))]
#[test]
fn remote_status_exits_2_off_unix() {
    let none = OsStr::new("no-such-file");
    assert_eq!(
        remote(&status(none, none, none, &[]), &[]),
        Run {
            code: 2,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote status needs a Unix system: the first release is \
                 Linux only\n{HINT}"
            ),
        }
    );
}

#[cfg(unix)]
pub(super) mod unix {
    use std::{
        fs, io,
        net::TcpListener,
        os::unix::fs::{MetadataExt as _, PermissionsExt as _, lchown, symlink},
        path::PathBuf,
    };

    use serde_json::Value;

    use super::*;
    use crate::{
        cli::TempDir,
        remote::exchange::{
            ClientAuth, OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, identity,
            kept_identity, response, server_config,
        },
        support::{fixtures_dir, list, text},
    };

    /// The TLS fixture, parsed.
    pub(in crate::cli) fn tls_fixture() -> Value {
        let path = fixtures_dir().join("_tls").join("tls.test-key.json");
        let text = fs::read_to_string(&path).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// The member `member` of the fixture's certificate entry `name`.
    fn entry<'a>(fixture: &'a Value, name: &str, member: &str) -> &'a str {
        let entry = list(fixture, "certificates")
            .iter()
            .chain(list(fixture, "key_files"))
            .find(|entry| text(entry, "name") == name)
            .unwrap_or_else(|| panic!("no entry {name}"));
        text(entry, member)
    }

    /// A directory with the server's CA, the client's certificate and key
    /// of `client` (mode 0600), and what must never be printed: the
    /// directory's path, the key file's text and each of its lines.
    pub(in crate::cli) struct Files {
        dir: TempDir,
        pub(in crate::cli) ca: PathBuf,
        pub(in crate::cli) cert: PathBuf,
        pub(in crate::cli) key: PathBuf,
        pub(in crate::cli) hidden: Vec<String>,
    }

    impl Files {
        pub(in crate::cli) fn new(fixture: &Value, client: &str) -> Self {
            let dir = TempDir::new();
            let ca = dir.file(
                "ca.pem",
                entry(fixture, "server_ca", "certificate").as_bytes(),
            );
            let cert = dir.file("cert.pem", entry(fixture, client, "certificate").as_bytes());
            let key_pem = entry(fixture, client, "private_key");
            let key = dir.file("key.pem", key_pem.as_bytes());
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            let mut hidden = vec![dir.0.display().to_string(), key_pem.to_owned()];
            hidden.extend(
                key_pem
                    .lines()
                    .filter(|line| !line.starts_with("-----"))
                    .map(str::to_owned),
            );
            Self {
                dir,
                ca,
                cert,
                key,
                hidden,
            }
        }

        /// Replaces the key file with `pem`, of mode 0600.
        fn key(&mut self, pem: &str) {
            fs::write(&self.key, pem).unwrap();
            fs::set_permissions(&self.key, fs::Permissions::from_mode(0o600)).unwrap();
            self.hidden.push(pem.to_owned());
            self.hidden.extend(
                pem.lines()
                    .filter(|line| !line.starts_with("-----") && line.len() > 8)
                    .map(str::to_owned),
            );
        }

        fn run(&self, more: &[&str]) -> Run {
            remote(
                &status(
                    self.ca.as_os_str(),
                    self.cert.as_os_str(),
                    self.key.as_os_str(),
                    more,
                ),
                &self.hidden,
            )
        }

        /// Runs `remote status` at `endpoint`, the endpoint hidden too.
        fn run_at(&self, endpoint: &str, more: &[&str]) -> Run {
            let mut arguments = status(
                self.ca.as_os_str(),
                self.cert.as_os_str(),
                self.key.as_os_str(),
                more,
            );
            arguments[3] = endpoint.into();
            let mut hidden = self.hidden.clone();
            hidden.push(endpoint.to_owned());
            remote(&arguments, &hidden)
        }
    }

    pub(in crate::cli) fn failed(code: i32, message: &str) -> Run {
        Run {
            code,
            stdout: String::new(),
            stderr: format!("skyoauth-operator: {message}\n"),
        }
    }

    /// The exit 0 of `stdout`, nothing on standard error.
    pub(in crate::cli) fn ok(stdout: String) -> Run {
        Run {
            code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    /// `body` with `--json`'s `"result":"ok"`, its `é` escaped.
    pub(in crate::cli) fn json_ok(body: &str) -> Run {
        let escaped = body[..body.len() - 1].replace('\u{e9}', "\\u00e9");
        ok(format!("{escaped},\"result\":\"ok\"}}\n"))
    }

    /// The request line and headers of a read of `target`, the
    /// connection's last.
    pub(in crate::cli) fn request(host: &str, target: &str) -> Vec<u8> {
        format!(
            "GET {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: \
             close\r\n\r\n"
        )
        .into_bytes()
    }

    /// The body `name` of the shared bodies
    /// (`tests/fixtures/admin_bodies.v1.json`), the service's serializer's
    /// bytes (compared in its `the_shared_bodies_are_the_serializers_output`).
    pub(in crate::cli) fn shared(name: &str) -> String {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("admin_bodies.v1.json");
        let text = fs::read_to_string(path).unwrap();
        let fixture: Value = serde_json::from_str(&text).unwrap();
        fixture["bodies"][name].as_str().unwrap().to_owned()
    }

    /// Runs `remote FAMILY COMMAND` with `files` against `server`, `more`
    /// after CONN; none of the files' hidden values printed, nor the
    /// endpoint or another instance. The run, what the server saw and its
    /// endpoint.
    pub(in crate::cli) fn ask(
        files: &Files,
        server: Server,
        family: &str,
        command: &str,
        more: &[&str],
    ) -> (Run, Seen, String) {
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = remote_command(
            family,
            command,
            &host,
            [&paths[0], &paths[1], &paths[2]],
            more,
        );
        let mut needles = files.hidden.clone();
        needles.extend([host.clone(), OTHER_INSTANCE.to_owned()]);
        let run = remote(&arguments, &needles);
        (run, server.seen(), host)
    }

    /// [`ask`] of new files against a server answering the instance read,
    /// then `answer`; none of `hidden` printed either.
    pub(in crate::cli) fn ask_read(
        family: &str,
        command: &str,
        more: &[&str],
        answer: Vec<u8>,
        hidden: &[&str],
    ) -> (Run, Seen, String) {
        let fixture = tls_fixture();
        let mut files = Files::new(&fixture, "client_ed25519");
        files
            .hidden
            .extend(hidden.iter().map(|needle| (*needle).to_owned()));
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ));
        ask(&files, server, family, command, more)
    }

    /// The exit 6 of `message`, with its next line.
    fn unchanged(message: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!("skyoauth-operator: remote status: {message}\n{UNCHANGED_NEXT}"),
        }
    }

    /// A TLS server that answers `reply` as the admin listener would.
    fn serve(fixture: &Value, reply: Vec<u8>) -> Server {
        Server::start(Script::Tls(good_server(fixture), Reply::Whole(reply)))
    }

    /// The good answer: the instance ID of every run here.
    fn answer() -> Vec<u8> {
        identity(INSTANCE)
    }

    // Mutants: the result not printed, or printed in another form;
    // `--json` or `--verbose` ignored; a step line on standard output, or
    // a step left out.
    #[test]
    fn a_good_server_is_read_and_printed() {
        let fixture = tls_fixture();
        let printed = format!("instance_id: \"{INSTANCE}\"\nresult: ok\n");
        for client in ["client_ed25519", "client_p256"] {
            let files = Files::new(&fixture, client);
            let server = serve(&fixture, answer());
            assert_eq!(
                files.run_at(&server.endpoint(), &[]),
                Run {
                    code: 0,
                    stdout: printed.clone(),
                    stderr: String::new(),
                },
                "{client}"
            );
            assert!(server.seen().handshake, "{client}");
        }
        let files = Files::new(&fixture, "client_ed25519");
        let server = serve(&fixture, answer());
        assert_eq!(
            files.run_at(&server.endpoint(), &["--json"]),
            Run {
                code: 0,
                stdout: format!("{{\"instance_id\":\"{INSTANCE}\",\"result\":\"ok\"}}\n"),
                stderr: String::new(),
            }
        );
        let server = serve(&fixture, answer());
        let steps: String = [
            "resolve",
            "connect",
            "handshake",
            "checks",
            "instance read",
            "response 200",
        ]
        .iter()
        .map(|step| format!("skyoauth-operator: step: {step}\n"))
        .collect();
        assert_eq!(
            files.run_at(
                &server.endpoint(),
                &[
                    "--verbose",
                    "--server-name",
                    "localhost",
                    "--total-wait",
                    "51",
                    "--idle-wait",
                    "51",
                ]
            ),
            Run {
                code: 0,
                stdout: printed,
                stderr: steps,
            }
        );
    }

    // Mutants: another instance ID taken, or printed; a catalogue error
    // not exit 1, or its code not printed.
    #[test]
    fn a_refusal_of_the_server_is_exit_1() {
        let fixture = tls_fixture();
        let mut files = Files::new(&fixture, "client_ed25519");
        files.hidden.push(OTHER_INSTANCE.to_owned());
        let server = serve(&fixture, identity(OTHER_INSTANCE));
        assert_eq!(
            files.run_at(&server.endpoint(), &[]),
            failed(
                1,
                "remote status: the server's instance_id is not --instance-id: this endpoint is \
                 not the expected installation, or --instance-id is wrong"
            )
        );
        for (status, code) in [
            ("401 Unauthorized", "unauthenticated"),
            ("403 Forbidden", "forbidden"),
            ("503 Service Unavailable", "auth_unavailable"),
        ] {
            let server = serve(
                &fixture,
                response(status, &format!("{{\"error\":\"{code}\"}}")),
            );
            assert_eq!(
                files.run_at(&server.endpoint(), &[]),
                failed(1, &format!("remote status: refused by the server: {code}")),
                "{code}"
            );
        }
    }

    // Mutants: a malformed or uncatalogued response, a server certificate
    // of another name, a server offering no scheme the key signs with or a
    // refused connection mapped to another exit than 6; the certificate's
    // name printed.
    #[test]
    fn every_other_failure_is_exit_6() {
        let fixture = tls_fixture();
        let mut files = Files::new(&fixture, "client_ed25519");
        files.hidden.push("teapot".to_owned());
        let server = serve(&fixture, [answer(), b"X".to_vec()].concat());
        assert_eq!(
            files.run_at(&server.endpoint(), &[]),
            unchanged(
                "the instance read was sent, but its response is malformed: bytes follow its body"
            )
        );
        let server = serve(&fixture, response("418 Teapot", "{\"error\":\"teapot\"}"));
        assert_eq!(
            files.run_at(&server.endpoint(), &[]),
            unchanged(
                "the instance read was sent, but its error response is outside the error catalogue"
            )
        );
        // The redaction case: a name holding the sentinel, never printed.
        let sentinel = server_config(
            &fixture,
            "server_sentinel",
            ClientAuth::Required,
            &[b"http/1.1"],
        );
        let server = Server::start(Script::Tls(sentinel, Reply::Whole(answer())));
        assert_eq!(
            files.run_at(&server.endpoint(), &["--verbose"]),
            Run {
                stderr: format!(
                    "skyoauth-operator: step: resolve\nskyoauth-operator: step: connect\n\
                     skyoauth-operator: step: handshake\n{}",
                    unchanged(
                        "nothing was sent: the server's certificate does not hold the server name"
                    )
                    .stderr
                ),
                ..unchanged("")
            }
        );
        assert!(server.seen().request.is_empty());
        // A server that takes an empty client certificate and offers no
        // scheme the key signs with: no request, exit 6.
        let rsa_only = server_config(
            &fixture,
            "server_localhost",
            ClientAuth::RsaSchemesOnly { required: false },
            &[b"http/1.1"],
        );
        let server = Server::start(Script::Tls(rsa_only, Reply::Whole(answer())));
        assert_eq!(
            files.run_at(&server.endpoint(), &[]),
            unchanged(
                "nothing was sent: the server offered no signature scheme the client's key can \
                 sign with: the client's certificate was not sent"
            )
        );
        assert!(server.seen().request.is_empty());
        // A port nothing accepts on: the refusal is this case's subject, so
        // no listener is kept. A test of another binary that binds this
        // ephemeral port between the drop and the connect would turn the
        // refusal into a connection; that race is accepted.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = listener.local_addr().unwrap().to_string();
        drop(listener);
        assert_eq!(
            files.run_at(&closed, &[]),
            unchanged("nothing was sent: the endpoint cannot be connected to (connection refused)")
        );
    }

    // Mutants: the key matched with the certificate after a connection is
    // made, or not at all; the mismatch mapped to another exit than 1.
    #[test]
    fn a_key_that_is_not_the_certificates_is_exit_1_before_any_connection() {
        let fixture = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut files = Files::new(&fixture, "client_ed25519");
        files.key(entry(
            &fixture,
            "client_ed25519_mismatched_key",
            "private_key",
        ));
        assert_eq!(
            files.run_at(&listener.local_addr().unwrap().to_string(), &[]),
            failed(
                1,
                "--key: the key is not the key of the first --cert certificate"
            )
        );
        // No connection was made: none is waiting to be accepted.
        assert_eq!(
            listener.accept().map(drop).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    // Mutants: the mode or link check of the binary's key path dropped;
    // `Io` mapped to another exit code than 3.
    #[test]
    fn a_key_file_not_read_as_required_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        for mode in [0o644, 0o640, 0o400, 0o700] {
            fs::set_permissions(&files.key, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                files.run(&[]),
                failed(3, "--key: the file's mode is not exactly 0600"),
                "{mode:o}"
            );
        }
        fs::set_permissions(&files.key, fs::Permissions::from_mode(0o600)).unwrap();
        let link = files.dir.0.join("link.pem");
        symlink(&files.key, &link).unwrap();
        let linked = remote(
            &status(
                files.ca.as_os_str(),
                files.cert.as_os_str(),
                link.as_os_str(),
                &[],
            ),
            &files.hidden,
        );
        assert_eq!(
            linked,
            failed(3, "--key: a symbolic link, not the file itself")
        );
        let large = files.dir.file("large.pem", &[b'x'; 4097]);
        fs::set_permissions(&large, fs::Permissions::from_mode(0o600)).unwrap();
        let too_large = remote(
            &status(
                files.ca.as_os_str(),
                files.cert.as_os_str(),
                large.as_os_str(),
                &[],
            ),
            &files.hidden,
        );
        assert_eq!(
            too_large,
            failed(3, "--key: the file is larger than 4096 bytes")
        );
        let missing = remote(
            &status(
                files.ca.as_os_str(),
                files.cert.as_os_str(),
                files.dir.0.join("missing.pem").as_os_str(),
                &[],
            ),
            &files.hidden,
        );
        assert_eq!(
            missing,
            failed(3, "--key: the file cannot be read (entity not found)")
        );
    }

    /// A key file of another owner, through the real binary: exit 3 before
    /// any connection, nothing printed on standard output and no byte of
    /// the key anywhere. Only root can give a file another owner, so the
    /// other-owner half runs as root (the `service-nextest` job's root
    /// step selects this test; its notice fails that step); it is reported
    /// as not tried, with a NOTICE, otherwise, and as the root of a user
    /// namespace that cannot give the file UID 65534. First the control:
    /// the same key, untouched (mode 0600, the effective user's), is read
    /// through a served handshake (exit 0, the instance ID printed), so the
    /// refusal is the owner's and not a key the binary refuses anyway, and
    /// no closed port is relied on, which a parallel test could bind. A
    /// symbolic link, owned by root, to that file is refused as a link.
    ///
    /// Mutants: the expected owner taken from the file's own metadata
    /// instead of the effective user (any file then passes); the owner
    /// check dropped. It does not cover a real UID other than the effective
    /// one: as root both are 0, so the effective user is not told apart
    /// from the real user here.
    #[test]
    fn a_key_file_of_another_owner_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = serve(&fixture, answer());
        assert_eq!(
            files.run_at(&server.endpoint(), &[]),
            Run {
                code: 0,
                stdout: format!("instance_id: \"{INSTANCE}\"\nresult: ok\n"),
                stderr: String::new(),
            }
        );
        assert!(server.seen().handshake);

        // EINVAL from the change of owner: the root of a user namespace
        // that maps no UID 65534 (a container's root, not the system's). It
        // is reported as not root, with the same notice, so that the root
        // step, which runs as the system's root and fails on that notice,
        // fails on it too; the line before it says why.
        let other_owner = fs::metadata(&files.key).unwrap().uid() == 0
            && match lchown(&files.key, Some(65_534), None) {
                Ok(()) => true,
                Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
                    eprintln!("lchown to UID 65534: {err}: this user namespace does not map it");
                    false
                }
                Err(err) => panic!("lchown to UID 65534: {err}"),
            };
        if !other_owner {
            eprintln!("NOTICE: not root: the other-owner case was NOT tried");
            return;
        }
        let key = fs::metadata(&files.key).unwrap();
        assert_eq!((key.uid(), key.mode() & 0o7777), (65_534, 0o600));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            files.run_at(&listener.local_addr().unwrap().to_string(), &[]),
            failed(3, "--key: the file is not owned by the effective user")
        );
        // No connection was made: none is waiting to be accepted.
        assert_eq!(
            listener.accept().map(drop).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // A link owned by root to that file is a link still.
        let link = files.dir.0.join("to_owned.pem");
        symlink(&files.key, &link).unwrap();
        assert_eq!(fs::symlink_metadata(&link).unwrap().uid(), 0);
        let linked = remote(
            &status(
                files.ca.as_os_str(),
                files.cert.as_os_str(),
                link.as_os_str(),
                &[],
            ),
            &files.hidden,
        );
        assert_eq!(
            linked,
            failed(3, "--key: a symbolic link, not the file itself")
        );
    }

    // Mutants: a key kind taken (P-384, P-521, RSA, ML-DSA); a PEM form
    // taken; `Refused` mapped to another exit code than 1.
    #[test]
    fn a_refused_key_is_exit_1() {
        let fixture = tls_fixture();
        let kind = "--key: the key is not Ed25519 or ECDSA P-256 (every other kind, P-384, \
                    P-521, RSA and ML-DSA included, is refused)";
        for (name, message) in [
            ("client_p384", kind),
            ("client_p521", kind),
            ("client_rsa2048", kind),
            ("client_mldsa44", kind),
            ("client_mldsa65", kind),
            ("client_mldsa87", kind),
            (
                "client_p256_sec1",
                "--key: an EC PRIVATE KEY section: only PKCS#8 (BEGIN PRIVATE KEY) is taken",
            ),
            (
                "client_rsa2048_pkcs1",
                "--key: an RSA PRIVATE KEY section: only PKCS#8 (BEGIN PRIVATE KEY) is taken",
            ),
            (
                "client_ed25519_encrypted",
                "--key: an ENCRYPTED PRIVATE KEY section: only an unencrypted PKCS#8 key (BEGIN \
                 PRIVATE KEY) is taken",
            ),
            (
                "client_ed25519_two_sections",
                "--key: more than one PEM section: the key file holds one PRIVATE KEY section",
            ),
            (
                "client_ed25519_text_before",
                "--key: text outside the PEM section, or a section that is not well formed",
            ),
            (
                "client_ed25519_text_after",
                "--key: text outside the PEM section, or a section that is not well formed",
            ),
        ] {
            let mut files = Files::new(&fixture, "client_ed25519");
            files.key(entry(&fixture, name, "private_key"));
            assert_eq!(files.run(&[]), failed(1, message), "{name}");
        }
    }

    // Mutants: the files read in another order than `--ca`, `--cert`,
    // `--key`; a certificate file's checks dropped.
    #[test]
    fn the_certificate_files_are_read_first() {
        let fixture = tls_fixture();
        let mut files = Files::new(&fixture, "client_ed25519");
        files.key(entry(&fixture, "client_p384", "private_key"));
        let key_pem = entry(&fixture, "client_ed25519", "private_key");
        fs::write(&files.cert, key_pem).unwrap();
        assert_eq!(
            files.run(&[]),
            failed(1, "--cert: a section other than CERTIFICATE")
        );
        fs::remove_file(&files.ca).unwrap();
        assert_eq!(
            files.run(&[]),
            failed(3, "--ca: the file cannot be read (entity not found)")
        );
    }
}
