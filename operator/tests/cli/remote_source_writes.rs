//! The trust source writes (docs/proposals/operator-cli-remote.md, S9b PR
//! 1b-b: `remote trust-sources create`, `update` and `disable`), run as a
//! process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags, the write class's shortest waits, and the help. Unix: the
//! `--body` file's refusals, before any connection (3 for the file, 1 for
//! its syntax, 2 for a member a flag gives, 3 when the flags' members take
//! it over 64 KiB), and a file of exactly 64 KiB sent as it is; against
//! `exchange`'s in-process TLS server, the applied source and `result:
//! applied`, the pending operation with `result: pending, not applied`
//! first (`--json` too), each failure's exit code and lines (1 with its
//! hint, 5 with the reads that reconcile it), and exit 3 when the output
//! cannot be written, its line never saying applied. Every run is checked
//! as `super::remote::remote` checks one: the endpoint, a path and the key
//! file never printed.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 3] = [
    ("create", &["--tenant", "ten_a", "--body", NONE]),
    (
        "update",
        &[
            "--tenant",
            "ten_a",
            "--source",
            "tsrc_1",
            "--body",
            NONE,
            "--expected-revision",
            "7",
        ],
    ),
    (
        "disable",
        &[
            "--tenant",
            "ten_a",
            "--source",
            "tsrc_1",
            "--expected-revision",
            "7",
        ],
    ),
];

/// `remote trust-sources WRITE` with CONN at `endpoint` and the files
/// `ca`, `cert` and `key`, then `more`.
fn write(command: &str, endpoint: &str, files: [&OsString; 3], more: &[&str]) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = ["remote", "trust-sources", command, "--endpoint", endpoint]
        .iter()
        .map(OsString::from)
        .collect();
    for (flag, path) in ["--ca", "--cert", "--key"].into_iter().zip(files) {
        arguments.push(flag.into());
        arguments.push(path.clone());
    }
    arguments.extend(["--instance-id", INSTANCE].iter().map(OsString::from));
    arguments.extend(more.iter().map(OsString::from));
    arguments
}

/// [`write`] at [`ENDPOINT`] with files that do not exist.
fn unread(command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    write(command, ENDPOINT, [&none, &none, &none], more)
}

/// The run of a write whose flags parse: off Unix exit 2 with its fixed
/// text; on Unix exit 3, the first file read and missing.
fn parsed(command: &str) -> Run {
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
                "skyoauth-operator: remote trust-sources {command} needs a Unix system: the \
                 first release is Linux only\n{HINT}"
            ),
        }
    }
}

/// The flags of `command` in [`WRITES`].
fn flags_of(command: &str) -> Vec<&'static str> {
    WRITES
        .iter()
        .find(|(name, _)| *name == command)
        .unwrap()
        .1
        .to_vec()
}

// Mutants: a required flag of a write made optional; a flag of another
// write taken (`--body` or `--acknowledge-widening` by a disable,
// `--expected-revision` or `--source` by a create); the switch taking a
// value or given twice; `ExpectedRevision::parse` not called; a path value
// not checked.
#[test]
fn a_write_takes_its_own_flags() {
    for (command, flags) in WRITES {
        assert_eq!(
            remote(&unread(command, flags), &[]),
            parsed(command),
            "{command}"
        );
        for pair in flags.chunks(2) {
            let more: Vec<&str> = flags
                .chunks(2)
                .filter(|other| other[0] != pair[0])
                .flatten()
                .copied()
                .collect();
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!("{} is required", pair[0])),
                "{command} {}",
                pair[0]
            );
        }
        let mut more = flags.to_vec();
        more.push("--acknowledge-widening");
        let expected = if command == "disable" {
            usage("remote trust-sources disable has no flag --acknowledge-widening")
        } else {
            parsed(command)
        };
        assert_eq!(remote(&unread(command, &more), &[]), expected, "{command}");
        if command != "disable" {
            more.push("--acknowledge-widening");
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage("--acknowledge-widening is given more than once"),
                "{command}"
            );
            let mut valued = flags.to_vec();
            valued.extend(["--acknowledge-widening", "true"]);
            assert_eq!(
                remote(&unread(command, &valued), &[]),
                usage(&format!(
                    "argument {} is not a flag of remote trust-sources {command}",
                    valued.len() + 13
                )),
                "{command}"
            );
            let mut joined = flags.to_vec();
            joined.push("--acknowledge-widening=true");
            assert_eq!(
                remote(&unread(command, &joined), &[]),
                usage(&format!(
                    "argument {} is not a flag of remote trust-sources {command}",
                    joined.len() + 13
                )),
                "{command}"
            );
        }
    }
    for (command, flag, value) in [
        ("disable", "--body", NONE),
        ("create", "--expected-revision", "7"),
        ("create", "--source", "tsrc_1"),
        ("update", "--operation", "op_1"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(&format!(
                "remote trust-sources {command} has no flag {flag}"
            )),
            "{command} {flag}"
        );
    }
    for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
        let more = [
            "--tenant",
            "ten_a",
            "--source",
            "tsrc_1",
            "--expected-revision",
            revision,
        ];
        let run = remote(&unread("disable", &more), &[]);
        assert_eq!(run.code, 2, "{revision}: {run:?}");
        assert!(
            run.stderr
                .starts_with("skyoauth-operator: --expected-revision is refused: "),
            "{revision}: {run:?}"
        );
    }
    for (flag, value) in [("--tenant", "Ten_a"), ("--source", "tsrc/1")] {
        let more = [
            "--tenant",
            if flag == "--tenant" { value } else { "ten_a" },
            "--source",
            if flag == "--source" { value } else { "tsrc_1" },
            "--expected-revision",
            "7",
        ];
        let run = remote(&unread("disable", &more), &[]);
        assert_eq!(run.code, 2, "{flag}: {run:?}");
        assert!(
            run.stderr
                .starts_with(&format!("skyoauth-operator: {flag} is refused: ")),
            "{flag}: {run:?}"
        );
    }
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "50"]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 51 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "51"]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                parsed(command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the writes' lines dropped from the help.
#[test]
fn the_help_shows_the_source_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote trust-sources create CONN --tenant ID\n      --body FILE \
         [--acknowledge-widening]",
        "skyoauth-operator remote trust-sources update CONN --tenant ID\n      --source ID \
         --body FILE --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote trust-sources disable CONN --tenant ID\n      --source ID \
         --expected-revision N",
        "result: pending, not applied: needs a\ndistinct security_admin's approval",
        "widening_not_acknowledged: review the write, then\nrepeat it with \
         --acknowledge-widening",
        "remote trust source write: applied, or pending and not applied",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "trust-sources", "create", "--help"],
        vec![
            "remote",
            "trust-sources",
            "disable",
            "--tenant",
            "ten_a",
            "-h",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs, os::unix::fs::symlink, path::Path, path::PathBuf};

    use serde_json::Value;

    use super::{ENDPOINT, HINT, INSTANCE, write};
    use crate::{
        cli::{
            Run,
            remote::{
                remote,
                unix::{Files, failed, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    /// A body of the shared bodies (`tests/fixtures/admin_bodies.v1.json`).
    fn shared(name: &str) -> String {
        let text = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/admin_bodies.v1.json"
        ))
        .unwrap();
        let fixture: Value = serde_json::from_str(&text).unwrap();
        fixture["bodies"][name].as_str().unwrap().to_owned()
    }

    /// The `--body` file's text: whitespace after it, which the appended
    /// members replace.
    const FILE: &str = "{\"name\":\"x\"}\n";

    /// The credential files and a `--body` file of `body` beside them.
    fn files(body: &[u8]) -> (Files, PathBuf) {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        let path = files.ca.with_file_name("body.json");
        fs::write(&path, body).unwrap();
        (files, path)
    }

    /// The arguments of `remote trust-sources COMMAND` at `endpoint` with
    /// `files`, its flags (`--tenant ten_a`, and `--source tsrc_1
    /// --expected-revision 7` but for a create), `more`, then the
    /// `--body` file at `body` (but for a disable).
    fn arguments(
        command: &str,
        endpoint: &str,
        files: &Files,
        body: &Path,
        more: &[&str],
    ) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags = vec!["--tenant", "ten_a"];
        if command != "create" {
            flags.extend(["--source", "tsrc_1", "--expected-revision", "7"]);
        }
        flags.extend(more);
        let mut arguments = write(command, endpoint, [&paths[0], &paths[1], &paths[2]], &flags);
        if command != "disable" {
            arguments.extend([OsString::from("--body"), body.into()]);
        }
        arguments
    }

    /// Runs `remote trust-sources COMMAND` (`more` after its flags) with the
    /// `--body` file `body` against a server answering the instance read,
    /// then `answer`: the run and what the server saw.
    fn run(command: &str, more: &[&str], body: &[u8], answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let (files, path) = files(body);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ));
        let host = server.endpoint();
        let mut hidden = files.hidden.clone();
        hidden.extend([host.clone(), OTHER_INSTANCE.to_owned()]);
        let run = remote(&arguments(command, &host, &files, &path, more), &hidden);
        (run, server.seen())
    }

    /// Runs `remote trust-sources COMMAND` with the `--body` file `body` at
    /// an endpoint never reached: the refusals before any connection.
    fn refused(command: &str, more: &[&str], body: &[u8]) -> Run {
        let (files, path) = files(body);
        remote(
            &arguments(command, ENDPOINT, &files, &path, more),
            &files.hidden,
        )
    }

    /// The pending output of the shared tenant operation.
    const PENDING_LINES: &str = "result: pending, not applied: needs a distinct \
                                 security_admin's approval\n\
                                 operation_id: \"op_tenant_1\"\n\
                                 request_digest: \"d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54\"\n\
                                 expected_revision: 7\nexpires_at: 1790086400123456\n";

    /// The shared tenant operation as a pending answer, its kind `kind`.
    fn pending(kind: &str) -> String {
        format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_tenant").replace("trust_source_update", kind)
        )
    }

    /// The shared trust source as an applied answer.
    fn applied() -> String {
        format!(
            r#"{{"result":"applied","object":{}}}"#,
            shared("trust_source")
        )
    }

    // Mutants: an applied answer printed in another form, `result` other
    // than `applied`, `--json` ignored; a pending answer printed as
    // applied, its result line not first, a member of the four missing or
    // another printed; the write's body, method or path wrong.
    #[test]
    fn each_write_prints_its_answer() {
        let (printed, seen) = run(
            "disable",
            &[],
            FILE.as_bytes(),
            response("200 OK", &applied()),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(printed.stderr.is_empty(), "{printed:?}");
        assert!(
            printed
                .stdout
                .starts_with("id: \"tsrc_1\"\ntenant_id: \"ten_a\"\n"),
            "{printed:?}"
        );
        assert!(
            printed
                .stdout
                .ends_with("status: \"disabled\"\nrevision: 4\nresult: applied\n"),
            "{printed:?}"
        );
        assert_eq!(printed.stdout.lines().count(), 22, "{printed:?}");
        assert_eq!(seen.requests.len(), 2);
        let request = &seen.requests[1];
        assert!(
            request.starts_with(b"PATCH /admin/v1/tenants/ten_a/trust-sources/tsrc_1 HTTP/1.1\r\n"),
            "{}",
            String::from_utf8_lossy(request)
        );
        assert!(request.ends_with(b"\r\n\r\n{\"status\":\"disabled\",\"expected_revision\":7}"));

        let (printed, seen) = run(
            "create",
            &["--json"],
            FILE.as_bytes(),
            response("201 Created", &applied()),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&shared("trust_source")).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected);
        assert!(printed.stdout.ends_with(",\"result\":\"applied\"}\n"));
        let request = &seen.requests[1];
        assert!(
            request.starts_with(b"POST /admin/v1/tenants/ten_a/trust-sources HTTP/1.1\r\n"),
            "{}",
            String::from_utf8_lossy(request)
        );
        assert!(request.ends_with(format!("\r\n\r\n{FILE}").as_bytes()));

        let (printed, seen) = run(
            "update",
            &["--acknowledge-widening"],
            FILE.as_bytes(),
            response("202 Accepted", &pending("trust_source_update")),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: PENDING_LINES.to_owned(),
                stderr: String::new(),
            }
        );
        let request = &seen.requests[1];
        assert!(request.starts_with(b"PATCH /admin/v1/tenants/ten_a/trust-sources/tsrc_1 "));
        assert!(request.ends_with(
            b"\r\n\r\n{\"name\":\"x\",\"expected_revision\":7,\"acknowledge_widening\":true}"
        ));
        let (printed, _) = run(
            "update",
            &["--json"],
            FILE.as_bytes(),
            response("202 Accepted", &pending("trust_source_update")),
        );
        assert_eq!(
            printed.stdout,
            "{\"operation_id\":\"op_tenant_1\",\"request_digest\":\
             \"d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54\",\"expected_revision\":7,\
             \"expires_at\":1790086400123456,\"result\":\"pending\"}\n"
        );
        let (printed, _) = run(
            "create",
            &[],
            FILE.as_bytes(),
            response("202 Accepted", &pending("trust_source_create")),
        );
        assert_eq!(printed.stdout, PENDING_LINES, "{printed:?}");
        assert!(!PENDING_LINES.contains("result: applied") && !PENDING_LINES.contains("created"));
    }

    // Mutants: the `--body` file read without its checks (a symbolic link
    // followed, its size not capped, the cap off by one); its syntax fault
    // not exit 1, a flag's member in it not exit 2, a body over 64 KiB
    // with the members not exit 3; anything sent before these checks.
    #[test]
    fn a_body_the_client_refuses_is_never_sent() {
        let cap = 65_536;
        // Exactly 64 KiB: read, and sent as it is.
        let mut exact = b"{\"a\":\"".to_vec();
        exact.resize(cap - 2, b'x');
        exact.extend_from_slice(b"\"}");
        let (printed, seen) = run("create", &[], &exact, response("201 Created", &applied()));
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(seen.requests[1].ends_with(&exact));
        let mut over = exact.clone();
        over.insert(1, b' ');
        assert_eq!(
            refused("create", &[], &over),
            failed(3, "--body: the file is larger than 65536 bytes")
        );
        // With the flag's member, over 64 KiB.
        assert_eq!(
            refused("create", &["--acknowledge-widening"], &exact),
            failed(
                3,
                "remote trust-sources create: --body: with the members its flags add, the body \
                 is larger than 65536 bytes"
            )
        );
        assert_eq!(
            refused("create", &[], b"{\"a\":1,\"a\":2}"),
            failed(
                1,
                "remote trust-sources create: --body: the file names a member twice in one \
                 object"
            )
        );
        assert_eq!(
            refused("update", &[], b"[]"),
            failed(
                1,
                "remote trust-sources update: --body: the file is not one JSON object"
            )
        );
        for (command, file, more, member) in [
            (
                "create",
                r#"{"acknowledge_widening":true}"#,
                &[][..],
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                "update",
                r#"{"acknowledge_widening":false}"#,
                &["--acknowledge-widening"][..],
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                "update",
                r#"{"expected_revision":7}"#,
                &[][..],
                "expected_revision, which --expected-revision gives",
            ),
        ] {
            assert_eq!(
                refused(command, more, file.as_bytes()),
                Run {
                    code: 2,
                    stdout: String::new(),
                    stderr: format!(
                        "skyoauth-operator: remote trust-sources {command}: --body: the file \
                         names {member}: take it out of the file\n{HINT}"
                    ),
                },
                "{command} {file}"
            );
        }
        // A symbolic link to a good file, and a missing file.
        let (files, path) = files(FILE.as_bytes());
        let link = path.with_file_name("link.json");
        symlink(&path, &link).unwrap();
        assert_eq!(
            remote(
                &arguments("create", ENDPOINT, &files, &link, &[]),
                &files.hidden
            ),
            failed(3, "--body: a symbolic link, not the file itself")
        );
        let missing = path.with_file_name("missing.json");
        assert_eq!(
            remote(
                &arguments("update", ENDPOINT, &files, &missing, &[]),
                &files.hidden
            ),
            failed(3, "--body: the file cannot be read (entity not found)")
        );
    }

    // Mutants: a refusal after the write printed without its hint, or with
    // another's; an unknown outcome without the reads that reconcile it, or
    // as exit 6; a 202 to a disable taken as pending; another instance
    // written to.
    #[test]
    fn each_failure_of_a_write_has_its_exit_and_lines() {
        let body = FILE.as_bytes();
        for (command, answer, hint) in [
            (
                "create",
                response(
                    "422 Unprocessable Entity",
                    r#"{"error":"widening_not_acknowledged"}"#,
                ),
                "refused by the server: widening_not_acknowledged\nthis write widens access: \
                 review it, then repeat with --acknowledge-widening",
            ),
            (
                "update",
                response("409 Conflict", r#"{"error":"stale_revision"}"#),
                "refused by the server: stale_revision\nif an earlier attempt of this write may \
                 have committed, read the object and compare its revision and values before \
                 writing again (remote trust-sources get)",
            ),
            (
                "create",
                response("409 Conflict", r#"{"error":"conflict"}"#),
                "refused by the server: conflict\nif an earlier create may have committed, find \
                 it by its natural key (its name, in remote trust-sources list --tenant)",
            ),
            (
                "update",
                response("409 Conflict", r#"{"error":"conflict"}"#),
                "refused by the server: conflict",
            ),
            (
                "disable",
                response(
                    "422 Unprocessable Entity",
                    r#"{"error":"widening_not_acknowledged"}"#,
                ),
                "refused by the server: widening_not_acknowledged",
            ),
        ] {
            let (printed, seen) = run(command, &[], body, answer);
            assert_eq!(
                printed,
                failed(1, &format!("remote trust-sources {command}: {hint}")),
                "{command}"
            );
            assert_eq!(seen.requests.len(), 2);
        }

        let (printed, seen) = run(
            "create",
            &[],
            body,
            response("500 Internal Server Error", r#"{"error":"server_error"}"#),
        );
        assert_eq!(printed.code, 5, "{printed:?}");
        assert_eq!(seen.requests.len(), 2);
        assert!(printed.stdout.is_empty());
        assert!(
            printed.stderr.contains(
                "\nReconcile first: list the tenant's open operations with remote operations \
                 list --tenant"
            ),
            "{printed:?}"
        );
        assert!(
            printed
                .stderr
                .contains("then find the source by its name in remote trust-sources list"),
            "{printed:?}"
        );
        // A 202 to a disable, which is never gated: unknown.
        let (printed, _) = run(
            "disable",
            &[],
            body,
            response("202 Accepted", &pending("trust_source_update")),
        );
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(
            printed.stderr.contains(
                "\nReconcile first: read the source with remote trust-sources get (the same \
                 --tenant and --source)"
            ),
            "{printed:?}"
        );
        assert!(printed.stdout.is_empty());
        // A 200 to a create: unknown, never printed as applied.
        let (printed, _) = run("create", &[], body, response("200 OK", &applied()));
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(printed.stdout.is_empty());

        let fixture = tls_fixture();
        let (files, path) = files(body);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(OTHER_INSTANCE),
                response("201 Created", &applied()),
            ]),
        ));
        let host = server.endpoint();
        let mut hidden = files.hidden.clone();
        hidden.extend([host.clone(), OTHER_INSTANCE.to_owned()]);
        let printed = remote(&arguments("create", &host, &files, &path, &[]), &hidden);
        assert_eq!(
            printed,
            failed(
                1,
                "remote trust-sources create: the server's instance_id is not --instance-id: \
                 this endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(server.seen().requests.len(), 1);
    }

    // Mutants: a write the server answered (applied or pending) whose
    // output cannot be written not exit 3, or without the line that says
    // what to read; that line saying applied or created.
    #[test]
    fn a_write_whose_output_fails_is_exit_3() {
        let fixture = tls_fixture();
        let (files, path) = files(FILE.as_bytes());
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(INSTANCE),
                response("202 Accepted", &pending("trust_source_create")),
            ]),
        ));
        let host = server.endpoint();
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(arguments("create", &host, &files, &path, &[]))
            .stdin(std::process::Stdio::null())
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(server.seen().requests.len(), 2);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert_eq!(
            stderr,
            format!(
                "skyoauth-operator: the output cannot be written ({})\nthe server answered the \
                 trust source write, but its output cannot be written: list the tenant's open \
                 operations (remote operations list) and read the trust source (remote \
                 trust-sources list or get) before writing again\n",
                std::io::ErrorKind::BrokenPipe
            )
        );
        assert!(!stderr.contains("applied") && !stderr.contains("created"));
    }
}
