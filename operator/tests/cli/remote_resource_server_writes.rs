//! The resource server writes (docs/proposals/operator-cli-remote.md,
//! S10b-1: `remote resource-servers create`, `update` and `disable`), run
//! as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags, no `--acknowledge-widening`, a stored `--expected-revision`, the
//! write class's shortest waits, and the help. Unix: the `--body` file's
//! refusals, before any connection (3 for the file, 1 for its syntax, 2
//! for a member a flag gives or that no flag here gives); against
//! `exchange`'s in-process TLS server, each write's exact request, the
//! applied resource server and `result: applied` (`--json` too); a 202
//! exit 5; each refusal's hint; each unknown outcome's reconcile; an
//! answer of another resource server or state exit 5; exit 3 when the
//! output cannot be written. Every run is checked as
//! `super::remote::remote` checks one: the endpoint, a path and the key
//! file never printed.

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "resource-servers";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 3] = [
    ("create", &["--body", NONE]),
    (
        "update",
        &[
            "--resource-server",
            "rsrv_1",
            "--body",
            NONE,
            "--expected-revision",
            "7",
        ],
    ),
    (
        "disable",
        &["--resource-server", "rsrv_1", "--expected-revision", "7"],
    ),
];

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
// write taken (`--body` by a disable, `--expected-revision` or
// `--resource-server` by a create); `--acknowledge-widening` taken by any;
// `ExpectedRevision::parse` not called; a path value not checked.
#[test]
fn a_resource_server_write_takes_its_own_flags() {
    for (command, flags) in WRITES {
        assert_eq!(
            remote(&unread(FAMILY, command, flags), &[]),
            parsed(FAMILY, command),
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
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("{} is required", pair[0])),
                "{command} {}",
                pair[0]
            );
        }
        let mut more = flags.to_vec();
        more.push("--acknowledge-widening");
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!(
                "remote resource-servers {command} has no flag --acknowledge-widening"
            )),
            "{command}"
        );
    }
    for (command, flag, value) in [
        ("disable", "--body", NONE),
        ("create", "--expected-revision", "7"),
        ("create", "--resource-server", "rsrv_1"),
        ("create", "--tenant", "ten_a"),
        ("update", "--tenant", "ten_a"),
        ("update", "--after", "rsrv_0"),
        ("disable", "--status", "disabled"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!(
                "remote resource-servers {command} has no flag {flag}"
            )),
            "{command} {flag}"
        );
    }
    for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
        let more = [
            "--resource-server",
            "rsrv_1",
            "--expected-revision",
            revision,
        ];
        let run = remote(&unread(FAMILY, "disable", &more), &[]);
        assert_eq!(run.code, 2, "{revision}: {run:?}");
        assert!(
            run.stderr
                .starts_with("skyoauth-operator: --expected-revision is refused: "),
            "{revision}: {run:?}"
        );
    }
    for command in ["update", "disable"] {
        let mut more = flags_of(command);
        more[1] = "rsrv/1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--resource-server is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
        let mut more = flags_of(command);
        let at = more.len() - 1;
        more[at] = "0";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(
                "--expected-revision must be at least 1 for an update, enable or disable: a \
                 stored object starts at revision 1"
            ),
            "{command}"
        );
        more[at] = "1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            parsed(FAMILY, command),
            "{command}"
        );
    }
}

// Mutant: a write's waits of another class than the write class's (91 s at
// least).
#[test]
fn a_resource_server_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "90"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 91 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "91"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                parsed(FAMILY, command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the writes' lines or their paragraph dropped from the help.
#[test]
fn the_help_shows_the_resource_server_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote resource-servers create CONN\n      \
         --body FILE                                                  (Unix only)",
        "skyoauth-operator remote resource-servers update CONN\n      \
         --resource-server ID --body FILE --expected-revision N       (Unix only)",
        "skyoauth-operator remote resource-servers disable CONN\n      \
         --resource-server ID --expected-revision N                   (Unix only)",
        "remote resource-servers create, update and disable write a resource\nserver",
        "None is ever gated, and none takes --acknowledge-widening.",
        "A 202, whole or failed after its status\nline, contradicts the service: exit 5.",
        "a resource\nserver, tenant assignment, action, checker, tenant, principal or service\nwrite: \
         applied;",
        "a credential add, an issuer key write, a\nresource server, tenant assignment, action, \
         checker, tenant, principal\nor service write)\nis unknown",
        "with --json to\ncompare an update's members with the body as JSON values",
        "any other unknown outcome of it, whose message asks for the file to be\nchecked",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "resource-servers", "create", "--help"],
        vec!["remote", "resource-servers", "disable", "-h"],
        vec![
            "remote",
            "resource-servers",
            "update",
            "--resource-server",
            "rsrv_1",
            "--help",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{
        ffi::OsString,
        fs,
        path::{Path, PathBuf},
    };

    use serde_json::Value;

    use super::FAMILY;
    use crate::{
        cli::{
            HINT, Run,
            remote::{
                ENDPOINT, INSTANCE, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `resource_server` (`rsrv_1`, enabled, at
    // revision 1, as a create answers it) and `resource_server_disabled`
    // (`rsrv_1`, disabled, at revision 2, its versions `null`, as the short
    // disable answers it).

    /// A create's file of the shared resource server: its audience, name
    /// (escaped otherwise than the service writes it), lists, status and
    /// three versions (the third written otherwise than the service
    /// renders it).
    const CREATE: &str = r#"{"audience":"https://api.example.com","name":"API \"one\" \u00e9","allowed_profiles":["human_session","wif"],"scopes":["read","write:all"],"constraint_versions":[{"v":1},null,18446744073709551616],"status":"enabled"}"#;

    /// An update's file: the shared resource server's name, lists, status
    /// and number of versions.
    const UPDATE: &str = r#"{"name":"API \"one\" \u00e9","allowed_profiles":["human_session","wif"],"scopes":["read","write:all"],"constraint_versions":[1,2,3],"status":"enabled"}"#;

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared resource server as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("resource_server")))
    }

    /// The shared resource server at revision 2, as an update at 1
    /// answers it.
    fn updated() -> Vec<u8> {
        let object = shared("resource_server").replace(r#""revision":1"#, r#""revision":2"#);
        response("200 OK", &applied(&object))
    }

    /// The shared disabled resource server, as the short disable at 1
    /// answers it.
    fn disabled() -> Vec<u8> {
        response("200 OK", &applied(&shared("resource_server_disabled")))
    }

    /// The credential files and a `--body` file of `body` beside them.
    fn files(body: &[u8]) -> (Files, PathBuf) {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        let path = files.ca.with_file_name("body.json");
        fs::write(&path, body).unwrap();
        (files, path)
    }

    /// The arguments of `remote resource-servers COMMAND` at `endpoint`
    /// with `files`: `--resource-server rsrv_1 --expected-revision 1` but
    /// for a create, `more`, then the `--body` file at `body` but for a
    /// disable.
    fn arguments(
        command: &str,
        endpoint: &str,
        files: &Files,
        body: &Path,
        more: &[&str],
    ) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags = Vec::new();
        if command != "create" {
            flags.extend(["--resource-server", "rsrv_1", "--expected-revision", "1"]);
        }
        flags.extend(more);
        let mut arguments = remote_command(
            FAMILY,
            command,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            &flags,
        );
        if command != "disable" {
            arguments.extend([OsString::from("--body"), body.into()]);
        }
        arguments
    }

    /// Runs `remote resource-servers COMMAND` (`more` after its flags) with
    /// the `--body` file `body` against a server answering the instance
    /// read of `instance`, then `answer`: the run and what the server saw.
    fn run_at(
        command: &str,
        more: &[&str],
        body: &str,
        instance: &str,
        answer: Vec<u8>,
    ) -> (Run, Seen) {
        let fixture = tls_fixture();
        let (files, path) = files(body.as_bytes());
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let mut hidden = files.hidden.clone();
        hidden.push(host.clone());
        if instance == INSTANCE {
            hidden.push(OTHER_INSTANCE.to_owned());
        }
        let run = remote(&arguments(command, &host, &files, &path, more), &hidden);
        (run, server.seen())
    }

    /// [`run_at`] of this instance with the command's own file.
    fn run(command: &str, more: &[&str], answer: Vec<u8>) -> (Run, Seen) {
        let body = if command == "create" { CREATE } else { UPDATE };
        run_at(command, more, body, INSTANCE, answer)
    }

    /// Runs `remote resource-servers COMMAND` with the `--body` file `body`
    /// at an endpoint never reached: the refusals before any connection.
    fn refused(command: &str, body: &[u8]) -> Run {
        let (files, path) = files(body);
        remote(
            &arguments(command, ENDPOINT, &files, &path, &[]),
            &files.hidden,
        )
    }

    /// The write's request, after the instance read: its start (method
    /// and path) and its body.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    /// The shared resource server's text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"rsrv_1\"\n\
        audience: \"https://api.example.com\"\n\
        name: \"API \\\"one\\\" \\u{e9}\"\n\
        allowed_profiles: [\"human_session\",\"wif\"]\n\
        scopes: [\"read\",\"write:all\"]\n\
        constraint_versions: [{\"v\":1},null,1.8446744073709552e+19]\n\
        status: \"enabled\"\n\
        revision: 1\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the file as given; an update not a
    // `PATCH` of `--resource-server`, its revision not appended; a disable
    // not exactly the short body; the applied resource server printed in
    // another form, `--json` ignored; an update's short disable not taken
    // with its `null` versions.
    #[test]
    fn each_resource_server_write_sends_its_body_and_prints_its_answer() {
        let (printed, seen) = run("create", &[], created());
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: CREATED_TEXT.to_owned(),
                stderr: String::new(),
            }
        );
        sent(
            &seen,
            "POST /admin/v1/resource-servers HTTP/1.1\r\n",
            CREATE,
        );

        let (printed, seen) = run("update", &["--json"], updated());
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(
            &shared("resource_server").replace(r#""revision":1"#, r#""revision":2"#),
        )
        .unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected, "{printed:?}");
        let full = format!("{},\"expected_revision\":1}}", &UPDATE[..UPDATE.len() - 1]);
        sent(
            &seen,
            "PATCH /admin/v1/resource-servers/rsrv_1 HTTP/1.1\r\n",
            &full,
        );

        let short = r#"{"status":"disabled","expected_revision":1}"#;
        let (printed, seen) = run("disable", &[], disabled());
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.ends_with(
                "constraint_versions: null\nstatus: \"disabled\"\nrevision: 2\nresult: applied\n"
            ),
            "{printed:?}"
        );
        sent(
            &seen,
            "PATCH /admin/v1/resource-servers/rsrv_1 HTTP/1.1\r\n",
            short,
        );
        let (printed, seen) = run_at(
            "update",
            &[],
            r#"{"status":"disabled"}"#,
            INSTANCE,
            disabled(),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        sent(
            &seen,
            "PATCH /admin/v1/resource-servers/rsrv_1 HTTP/1.1\r\n",
            short,
        );
    }

    // Mutants: a `--body` file's syntax fault sent, or not exit 1; a member
    // a flag gives (`expected_revision` on an update) or that no flag here
    // gives (`acknowledge_widening`) sent, or not exit 2; a file over 64
    // KiB read, or with the appended revision over it sent.
    #[test]
    fn a_body_the_client_refuses_is_never_sent() {
        assert_eq!(
            refused("create", b"{\"a\":1,\"a\":2}"),
            failed(
                1,
                "remote resource-servers create: --body: the file names a member twice in one \
                 object"
            )
        );
        assert_eq!(
            refused("update", b"[]"),
            failed(
                1,
                "remote resource-servers update: --body: the file is not one JSON object"
            )
        );
        for (command, file, member) in [
            (
                "create",
                r#"{"acknowledge_widening":true}"#,
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                "update",
                r#"{"acknowledge_widening":false}"#,
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                "update",
                r#"{"expected_revision":1}"#,
                "expected_revision, which --expected-revision gives",
            ),
        ] {
            assert_eq!(
                refused(command, file.as_bytes()),
                Run {
                    code: 2,
                    stdout: String::new(),
                    stderr: format!(
                        "skyoauth-operator: remote resource-servers {command}: --body: the file \
                         names {member}: take it out of the file\n{HINT}"
                    ),
                },
                "{command} {file}"
            );
        }
        let cap = 65_536;
        let mut exact = b"{\"a\":\"".to_vec();
        exact.resize(cap - 2, b'x');
        exact.extend_from_slice(b"\"}");
        let mut over = exact.clone();
        over.insert(1, b' ');
        assert_eq!(
            refused("create", &over),
            failed(3, "--body: the file is larger than 65536 bytes")
        );
        assert_eq!(
            refused("update", &exact),
            failed(
                3,
                "remote resource-servers update: --body: with the members its flags add, the \
                 body is larger than 65536 bytes"
            )
        );
    }

    /// The reconcile of a 202 to any resource server write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every resource server \
                           write at once), so its outcome is unknown. Do not run this command \
                           again now: read the resource servers with remote resource-servers \
                           list (every page) and the instance's open operations with remote \
                           operations list --json (every page), and get independent \
                           confirmation outside this command (from the instance's other \
                           operators and approvers) of what was applied or queued before any \
                           retry.";

    // Mutants: a 202 to any resource server write, whole or failed after its
    // status line, printed as pending or applied, or given no reconcile, or
    // a text naming --acknowledge-widening, which none takes.
    #[test]
    fn a_202_is_exit_5() {
        let queued = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_binding_enable")
        );
        let whole = response("202 Accepted", &queued);
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for command in ["create", "update", "disable"] {
            for answer in [whole.clone(), cut.clone()] {
                let (printed, seen) = run(command, &[], answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "remote resource-servers {command}: the write was sent, but it was \
                             answered with a pending (202) status, which the service never \
                             answers for this write\n{PENDING}"
                        )
                    ),
                    "{command}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }

    const CONFLICT: &str = "a resource server of this audience exists already, enabled or not; \
                            if an earlier create may have committed, find it by its natural key \
                            (its audience, in remote resource-servers list)";
    const STALE: &str = "if an earlier attempt of this write may have committed, read the \
                         resource server and compare its revision and values before writing \
                         again (remote resource-servers get)";
    const IN_USE: &str = "an enabled action of this resource server requires a dimension that \
                          version 1 of the new constraint_versions does not define (remote \
                          actions list --json)";

    // Mutants: a refusal printed without its hint, or with another's; a
    // hint on a refusal that has none (`not_found`, `forbidden`,
    // `invalid_request`); a refusal taken as exit 5 or 6; another instance
    // written to.
    #[test]
    fn each_refusal_of_a_resource_server_write_has_its_exit_and_hint() {
        for (command, (status, code), hint) in [
            ("create", ("409 Conflict", "conflict"), Some(CONFLICT)),
            ("update", ("409 Conflict", "stale_revision"), Some(STALE)),
            ("update", ("409 Conflict", "conflict"), Some(IN_USE)),
            ("disable", ("409 Conflict", "stale_revision"), Some(STALE)),
            ("create", ("400 Bad Request", "invalid_request"), None),
            ("update", ("404 Not Found", "not_found"), None),
            ("disable", ("404 Not Found", "not_found"), None),
            ("disable", ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(command, &[], error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote resource-servers {command}: refused by the server: {code}{line}"
                    )
                ),
                "{command} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, seen) = run_at("create", &[], CREATE, OTHER_INSTANCE, created());
        assert_eq!(
            printed,
            failed(
                1,
                "remote resource-servers create: the server's instance_id is not --instance-id: \
                 this endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The end of a disable's reconcile, and of an update's that sends the
    /// short disable.
    const DISABLE_RECONCILE: &str = "Then read the resource server with remote resource-servers \
                                     get (the same --resource-server): its revision still \
                                     --expected-revision means the disable was not applied and \
                                     may be run again; below it, --expected-revision was too \
                                     high, so the disable was not applied (the service refuses \
                                     it, stale_revision), but do not simply run it again: check \
                                     that --resource-server is the resource server intended, \
                                     review its current state and write afresh at its actual \
                                     revision; past it and disabled, the write committed \
                                     (this one or another): do not run it again; past it \
                                     otherwise, another write intervened: review before writing. \
                                     A disable is never gated: no pending operation is from it, \
                                     and a repeat of an applied disable is refused \
                                     (stale_revision), so this read is enough.\n";

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's; a full update's reconcile comparing fewer than
    // the five members it replaces, or naming a read without --json, whose
    // default output is not JSON; an update's or a disable's reconcile
    // without the case of a stored revision below --expected-revision (the
    // write refused, its answer lost: written afresh, never simply run
    // again); an update that sends the short disable not reconciled as a
    // disable; the settle wait dropped; an operations
    // list or a widening clause added; an answer of another resource
    // server or state taken, or with another number of versions than sent.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (90 s at";
        for (command, body, end) in [
            (
                "create",
                CREATE,
                "Then find the resource server by this body's audience in remote resource-servers \
                 list --json, every page, comparing each audience with the body's as a JSON value \
                 (the default output's escapes are not JSON): an audience is unique and never \
                 changes, so a resource server of that audience means a create committed (this \
                 one or another write's; its other values may have changed since): do not run it \
                 again; none means no create of it committed, and it may be run again. A create \
                 is never gated: no pending operation is from it.\n",
            ),
            (
                "update",
                UPDATE,
                "Then read the resource server with remote resource-servers get --json (the same \
                 --resource-server): its revision still --expected-revision means the update was \
                 not applied and may be run again; below it, --expected-revision was too high, so \
                 the update was not applied (the service refuses it, stale_revision), but do not \
                 simply run it again: check that --resource-server is the resource server \
                 intended, review its current state and write afresh at its actual revision; past \
                 it, compare its name, allowed_profiles, scopes, constraint_versions and status \
                 with the body sent, each as a JSON value: all five equal, it holds what was sent \
                 (this write or another committed it): do not run it again; \
                 any differing, another write intervened: review before writing. An update is \
                 never gated: no pending operation is from it, and a repeat of an applied update \
                 is refused (stale_revision), so this read is enough.\n",
            ),
            ("update", r#" {"status" : "disabled"} "#, DISABLE_RECONCILE),
            ("disable", UPDATE, DISABLE_RECONCILE),
        ] {
            let (printed, _) = run_at(command, &[], body, INSTANCE, server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote resource-servers {command}: "
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.contains(settle), "{printed:?}");
            assert!(printed.stderr.ends_with(end), "{body}: {printed:?}");
            assert!(
                !printed.stderr.contains("remote operations list"),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("acknowledge"), "{printed:?}");
            // No message repeats a value of the body.
            assert!(!printed.stderr.contains("api.example"), "{printed:?}");
        }
        let object = shared("resource_server");
        let versions = r#""constraint_versions":[{"v":1},null,1.8446744073709552e+19]"#;
        let two = object.replace(versions, r#""constraint_versions":[{"v":1},null]"#);
        assert_ne!(two, object);
        let two_at_2 = two.replace(r#""revision":1"#, r#""revision":2"#);
        for (command, answer) in [
            ("create", response("200 OK", &applied(&object))),
            (
                "create",
                response(
                    "201 Created",
                    &applied(&object.replace("https://api.example.com", "https://b.example")),
                ),
            ),
            ("create", response("201 Created", &applied(&two))),
            ("update", response("200 OK", &applied(&two_at_2))),
            ("update", response("200 OK", &applied(&object))),
            (
                "update",
                response("200 OK", &applied(&shared("resource_server_disabled"))),
            ),
            ("disable", updated()),
            (
                "disable",
                response(
                    "200 OK",
                    &applied(&shared("resource_server_disabled").replace("rsrv_1", "rsrv_2")),
                ),
            ),
        ] {
            let (printed, _) = run(command, &[], answer);
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote resource-servers {command}: the write was sent, \
                     but its response is not of the route's shape\nReconcile first: "
                )),
                "{printed:?}"
            );
        }
    }

    /// The reconcile of a 2xx to a body the service refuses.
    const UNACCEPTED: &str = "Reconcile first: the service answered this write with a 2xx \
                              (success) status, but its body lacks a member the service \
                              requires, or holds one in a form it refuses or one it does not \
                              take (it cannot apply such a body as sent), so its outcome \
                              is unknown. Do not run this command again now: read the resource \
                              servers with remote resource-servers list (every page) and the \
                              instance's open operations with remote operations list --json \
                              (every page), and get independent confirmation outside this \
                              command (from the instance's other operators and approvers) of \
                              what was applied or queued before any retry.";

    // Mutants: a create or full update whose body the service refuses not
    // sent as given, or its 400 not exit 1; a 2xx (success) to it printed
    // as applied, or given another write's reconcile; the short disable
    // taken for such a body.
    #[test]
    fn a_success_to_a_body_the_service_refuses_is_exit_5() {
        let without_scopes = CREATE.replace(r#""scopes":["read","write:all"],"#, "");
        let enable = r#"{"status":"enabled"}"#;
        let updated_enabled = response(
            "200 OK",
            &applied(&shared("resource_server").replace(r#""revision":1"#, r#""revision":2"#)),
        );
        for (command, body, answer) in [
            ("create", without_scopes.as_str(), created()),
            ("update", enable, updated_enabled.clone()),
            ("update", enable, response("202 Accepted", "{}")),
        ] {
            let (printed, seen) = run_at(command, &[], body, INSTANCE, answer);
            assert_eq!(
                printed,
                failed(
                    5,
                    &format!(
                        "remote resource-servers {command}: the write was sent, but it was \
                         answered with a 2xx (success) status although its body lacks a member \
                         the service requires, or holds one in a form it refuses or one it does \
                         not take, which the service never accepts\n{UNACCEPTED}"
                    )
                ),
                "{command} {body}"
            );
            assert_eq!(seen.requests.len(), 2);
            let invalid = error("400 Bad Request", "invalid_request");
            let (printed, seen) = run_at(command, &[], body, INSTANCE, invalid);
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote resource-servers {command}: refused by the server: \
                         invalid_request"
                    )
                ),
                "{command} {body}"
            );
            let start = if command == "create" {
                "POST /admin/v1/resource-servers HTTP/1.1\r\n".to_owned()
            } else {
                "PATCH /admin/v1/resource-servers/rsrv_1 HTTP/1.1\r\n".to_owned()
            };
            let sent_body = if command == "create" {
                body.to_owned()
            } else {
                format!("{},\"expected_revision\":1}}", &body[..body.len() - 1])
            };
            sent(&seen, &start, &sent_body);
        }
    }

    /// The reconcile of another unknown outcome of a body the service
    /// refuses.
    const REFUSED_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                                requires, or holds one in a form it refuses or one it does not \
                                take; the service cannot apply such a body as sent, so check and \
                                correct the body before writing again.\n";

    // Mutants: a create (its audience missing) or a full update (its
    // scopes missing) whose body the service refuses, its answer lost
    // before its first byte, given the reconcile of a write the service may
    // have applied (a create's by the audience it lacks), or the 2xx
    // contradiction's text, or another exit than 5, or its transport error
    // dropped; a body the service takes given that hint.
    #[test]
    fn a_lost_answer_to_a_body_the_service_refuses_asks_for_the_body() {
        let without_audience = CREATE.replace(r#""audience":"https://api.example.com","#, "");
        let without_scopes = UPDATE.replace(r#""scopes":["read","write:all"],"#, "");
        for (command, body) in [
            ("create", without_audience.as_str()),
            ("update", without_scopes.as_str()),
        ] {
            assert_ne!(body, CREATE);
            assert_ne!(body, UPDATE);
            let (printed, seen) = run_at(command, &[], body, INSTANCE, Vec::new());
            assert_eq!(seen.requests.len(), 2, "{command}");
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote resource-servers {command}: the write was sent, \
                     but the connection ended before its response was complete\n"
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(REFUSED_BODY), "{printed:?}");
            for absent in ["2xx", "audience", "remote resource-servers list"] {
                assert!(!printed.stderr.contains(absent), "{absent}: {printed:?}");
            }
        }
        // The bodies the service takes keep their reconcile.
        for command in ["create", "update"] {
            let (printed, _) = run(command, &[], Vec::new());
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(!printed.stderr.contains(REFUSED_BODY), "{printed:?}");
            assert!(
                printed.stderr.contains("\nReconcile first: wait"),
                "{printed:?}"
            );
        }
    }

    /// The line after an answered resource server write's output that
    /// cannot be written.
    const ANSWERED: &str = "the server answered the resource server write, but its output \
                            cannot be written: read the resource servers (remote \
                            resource-servers list or get) before writing again\n";

    // Mutants: a resource server write the server answered whose output
    // cannot be written not exit 3, or without the line that says what to
    // read.
    #[test]
    fn a_resource_server_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let (files, path) = files(CREATE.as_bytes());
        let read_only = files.ca.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), created()]),
        ));
        let host = server.endpoint();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(arguments("create", &host, &files, &path, &[]))
            .stdin(std::process::Stdio::null())
            .stdout(fs::File::open(&read_only).unwrap())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(server.seen().requests.len(), 2);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert!(stderr.ends_with(&format!(")\n{ANSWERED}")), "{stderr}");
        assert!(!stderr.contains(&host), "{stderr}");
    }
}
