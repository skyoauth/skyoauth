//! The tenant assignment writes (docs/proposals/operator-cli-remote.md,
//! S10b-2: `remote tenant-assignments create`, `update` and `disable`), run
//! as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--resource-server` always, `--assignment` but for a create, no
//! `--tenant`), no `--acknowledge-widening`, a stored
//! `--expected-revision`, the write class's shortest waits, and the help.
//! Unix: the `--body` file's refusals, before any connection (3 for the
//! file, 1 for its syntax, 2 for a member a flag gives or that no flag
//! here gives); against `exchange`'s in-process TLS server, each write's
//! exact request, the applied assignment and `result: applied` (`--json`
//! too); a 202 exit 5; each refusal's hint; each unknown outcome's
//! reconcile; an answer of another assignment, resource server or state
//! exit 5; exit 3 when the output cannot be written. Every run is checked
//! as `super::remote::remote` checks one: the endpoint, a path and the key
//! file never printed.

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "tenant-assignments";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 3] = [
    ("create", &["--resource-server", "rsrv_1", "--body", NONE]),
    (
        "update",
        &[
            "--resource-server",
            "rsrv_1",
            "--assignment",
            "ata_1",
            "--body",
            NONE,
            "--expected-revision",
            "7",
        ],
    ),
    (
        "disable",
        &[
            "--resource-server",
            "rsrv_1",
            "--assignment",
            "ata_1",
            "--expected-revision",
            "7",
        ],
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
// `--assignment` by a create); `--tenant` or `--acknowledge-widening` taken
// by any; `ExpectedRevision::parse` not called; a path value not checked.
#[test]
fn a_tenant_assignment_write_takes_its_own_flags() {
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
        for other in ["--acknowledge-widening", "--tenant"] {
            let mut more = flags.to_vec();
            more.push(other);
            if other == "--tenant" {
                more.push("ten_a");
            }
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!(
                    "remote tenant-assignments {command} has no flag {other}"
                )),
                "{command} {other}"
            );
        }
    }
    for (command, flag, value) in [
        ("disable", "--body", NONE),
        ("create", "--expected-revision", "7"),
        ("create", "--assignment", "ata_1"),
        ("update", "--after", "ata_0"),
        ("disable", "--status", "disabled"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!(
                "remote tenant-assignments {command} has no flag {flag}"
            )),
            "{command} {flag}"
        );
    }
    for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
        let mut more = flags_of("disable");
        let at = more.len() - 1;
        more[at] = revision;
        let run = remote(&unread(FAMILY, "disable", &more), &[]);
        assert_eq!(run.code, 2, "{revision}: {run:?}");
        assert!(
            run.stderr
                .starts_with("skyoauth-operator: --expected-revision is refused: "),
            "{revision}: {run:?}"
        );
    }
    for command in ["create", "update", "disable"] {
        let mut more = flags_of(command);
        more[1] = "rsrv/1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--resource-server is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for command in ["update", "disable"] {
        let mut more = flags_of(command);
        more[3] = "ata.1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--assignment is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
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

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_tenant_assignment_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "50"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 51 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "51"]);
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
fn the_help_shows_the_tenant_assignment_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote tenant-assignments create CONN\n      \
         --resource-server ID --body FILE                             (Unix only)",
        "skyoauth-operator remote tenant-assignments update CONN\n      \
         --resource-server ID --assignment ID --body FILE\n      \
         --expected-revision N                                        (Unix only)",
        "skyoauth-operator remote tenant-assignments disable CONN\n      \
         --resource-server ID --assignment ID --expected-revision N   (Unix only)",
        "remote tenant-assignments create, update and disable write a tenant\nassignment",
        "tenant_disabled:\nthe tenant is disabled",
        "as is any other unknown outcome of it (check the file before writing\nagain)",
        "a resource server, tenant\nassignment or action write: applied;",
        "a credential add, a resource server,\ntenant assignment or action write) is unknown",
        "tenant-assignments get, with --json for an update",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "tenant-assignments", "create", "--help"],
        vec!["remote", "tenant-assignments", "disable", "-h"],
        vec![
            "remote",
            "tenant-assignments",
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

    // The shared bodies read here: `tenant_assignment` (`ata_1` of
    // `rsrv_1`, enabled, at revision 1, as a create answers it) and
    // `tenant_assignment_disabled` (disabled, at revision 2, its versions
    // `null`, as the short disable answers it).

    /// A create's file of the shared tenant assignment: its tenant, lists
    /// (duplicates and order as the service stores them), status and three
    /// versions.
    const CREATE: &str = r#"{"tenant_id":"ten_a","allowed_profiles":["wif","human_session","wif"],"allowed_scopes":["write:all","read","read"],"constraint_versions":[{"v":2},[],-1.5],"status":"enabled"}"#;

    /// An update's file: the shared tenant assignment's lists, status and
    /// number of versions.
    const UPDATE: &str = r#"{"allowed_profiles":["wif","human_session","wif"],"allowed_scopes":["write:all","read","read"],"constraint_versions":[1,2,3],"status":"enabled"}"#;

    /// The path of the shared assignment.
    const ONE: &str = "/admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_1";

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared tenant assignment as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("tenant_assignment")))
    }

    /// The shared tenant assignment at revision 2, as an update at 1
    /// answers it.
    fn updated() -> Vec<u8> {
        let object = shared("tenant_assignment").replace(r#""revision":1"#, r#""revision":2"#);
        response("200 OK", &applied(&object))
    }

    /// The shared disabled tenant assignment, as the short disable at 1
    /// answers it.
    fn disabled() -> Vec<u8> {
        response("200 OK", &applied(&shared("tenant_assignment_disabled")))
    }

    /// The credential files and a `--body` file of `body` beside them.
    fn files(body: &[u8]) -> (Files, PathBuf) {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        let path = files.ca.with_file_name("body.json");
        fs::write(&path, body).unwrap();
        (files, path)
    }

    /// The arguments of `remote tenant-assignments COMMAND` at `endpoint`
    /// with `files`: `--resource-server rsrv_1`, then `--assignment ata_1
    /// --expected-revision 1` but for a create, `more`, then the `--body`
    /// file at `body` but for a disable.
    fn arguments(
        command: &str,
        endpoint: &str,
        files: &Files,
        body: &Path,
        more: &[&str],
    ) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags = vec!["--resource-server", "rsrv_1"];
        if command != "create" {
            flags.extend(["--assignment", "ata_1", "--expected-revision", "1"]);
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

    /// Runs `remote tenant-assignments COMMAND` (`more` after its flags)
    /// with the `--body` file `body` against a server answering the
    /// instance read of `instance`, then `answer`: the run and what the
    /// server saw.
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

    /// Runs `remote tenant-assignments COMMAND` with the `--body` file
    /// `body` at an endpoint never reached: the refusals before any
    /// connection.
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

    /// The shared tenant assignment's text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"ata_1\"\n\
        resource_server_id: \"rsrv_1\"\n\
        tenant_id: \"ten_a\"\n\
        allowed_profiles: [\"wif\",\"human_session\",\"wif\"]\n\
        allowed_scopes: [\"write:all\",\"read\",\"read\"]\n\
        constraint_versions: [{\"v\":2},[],-1.5]\n\
        status: \"enabled\"\n\
        revision: 1\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the file as given to the resource
    // server's tenant assignments; an update not a `PATCH` of
    // `--assignment`, its revision not appended; a disable not exactly the
    // short body; the applied assignment printed in another form, `--json`
    // ignored; an update's short disable not taken with its `null`
    // versions.
    #[test]
    fn each_tenant_assignment_write_sends_its_body_and_prints_its_answer() {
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
            "POST /admin/v1/resource-servers/rsrv_1/tenant-assignments HTTP/1.1\r\n",
            CREATE,
        );

        let (printed, seen) = run("update", &["--json"], updated());
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(
            &shared("tenant_assignment").replace(r#""revision":1"#, r#""revision":2"#),
        )
        .unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected, "{printed:?}");
        let full = format!("{},\"expected_revision\":1}}", &UPDATE[..UPDATE.len() - 1]);
        sent(&seen, &format!("PATCH {ONE} HTTP/1.1\r\n"), &full);

        let short = r#"{"status":"disabled","expected_revision":1}"#;
        let (printed, seen) = run("disable", &[], disabled());
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.ends_with(
                "constraint_versions: null\nstatus: \"disabled\"\nrevision: 2\nresult: applied\n"
            ),
            "{printed:?}"
        );
        sent(&seen, &format!("PATCH {ONE} HTTP/1.1\r\n"), short);
        let (printed, seen) = run_at(
            "update",
            &[],
            r#"{"status":"disabled"}"#,
            INSTANCE,
            disabled(),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        sent(&seen, &format!("PATCH {ONE} HTTP/1.1\r\n"), short);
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
                "remote tenant-assignments create: --body: the file names a member twice in \
                 one object"
            )
        );
        assert_eq!(
            refused("update", b"[]"),
            failed(
                1,
                "remote tenant-assignments update: --body: the file is not one JSON object"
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
                        "skyoauth-operator: remote tenant-assignments {command}: --body: the \
                         file names {member}: take it out of the file\n{HINT}"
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
                "remote tenant-assignments update: --body: with the members its flags add, the \
                 body is larger than 65536 bytes"
            )
        );
    }

    /// The reconcile of a 202 to any tenant assignment write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every tenant assignment \
                           write at once), so its outcome is unknown. Do not run this command \
                           again now: read the resource server's tenant assignments with remote \
                           tenant-assignments list (the same --resource-server, every page) and \
                           the instance's open operations with remote operations list --json \
                           (every page), and get independent confirmation outside this command \
                           (from the instance's other operators and approvers) of what was \
                           applied or queued before any retry.";

    // Mutants: a 202 to any tenant assignment write, whole or failed after
    // its status line, printed as pending or applied, or given no
    // reconcile, or a resource server write's.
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
                            "remote tenant-assignments {command}: the write was sent, but it \
                             was answered with a pending (202) status, which the service never \
                             answers for this write\n{PENDING}"
                        )
                    ),
                    "{command}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }

    const CONFLICT: &str = "an assignment of this tenant to the resource server exists already, \
                            enabled or not; if an earlier create may have committed, find it by \
                            its tenant_id (remote tenant-assignments list)";
    const STALE: &str = "if an earlier attempt of this write may have committed, read the \
                         assignment and compare its revision and values before writing again \
                         (remote tenant-assignments get)";

    // Mutants: a refusal printed without its hint, or with another's (a
    // resource server write's among them); a hint on a refusal that has
    // none (`not_found`, `tenant_disabled`, `forbidden`,
    // `invalid_request`); a refusal taken as exit 5 or 6; another instance
    // written to.
    #[test]
    fn each_refusal_of_a_tenant_assignment_write_has_its_exit_and_hint() {
        for (command, (status, code), hint) in [
            ("create", ("409 Conflict", "conflict"), Some(CONFLICT)),
            ("update", ("409 Conflict", "stale_revision"), Some(STALE)),
            ("disable", ("409 Conflict", "stale_revision"), Some(STALE)),
            ("create", ("409 Conflict", "tenant_disabled"), None),
            ("update", ("409 Conflict", "tenant_disabled"), None),
            ("create", ("400 Bad Request", "invalid_request"), None),
            ("create", ("404 Not Found", "not_found"), None),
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
                        "remote tenant-assignments {command}: refused by the server: {code}{line}"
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
                "remote tenant-assignments create: the server's instance_id is not \
                 --instance-id: this endpoint is not the expected installation, or \
                 --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The end of a disable's reconcile, and of an update's that sends the
    /// short disable.
    const DISABLE_RECONCILE: &str = "Then read the assignment with remote tenant-assignments get \
                                     (the same --resource-server and --assignment): its revision \
                                     still --expected-revision means the disable was not applied \
                                     and may be run again; below it, --expected-revision was too \
                                     high, so the disable was not applied (the service refuses \
                                     it, stale_revision), but do not simply run it again: check \
                                     that --resource-server and --assignment name the assignment \
                                     intended, review its current state and write afresh at its \
                                     actual revision; past it and disabled, the write \
                                     committed (this one or another): do not run it again; past \
                                     it otherwise, another write intervened: review before \
                                     writing. A disable is never gated: no pending operation is \
                                     from it, and a repeat of an applied disable is refused \
                                     (stale_revision), so this read is enough.\n";

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's (a resource server's among them); a create's
    // reconcile not by its tenant within the resource server; a full
    // update's reconcile comparing fewer than the four members it replaces,
    // or naming a read without --json; an update's or a disable's reconcile
    // without the case of a stored revision below --expected-revision (the
    // write refused, its answer lost: written afresh, never simply run
    // again); an update that sends the short
    // disable not reconciled as a disable; the settle wait dropped; an
    // operations list or a widening clause added; an answer of another
    // assignment, resource server or state taken, or with other lists or
    // another number of versions than sent.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (50 s at";
        for (command, body, end) in [
            (
                "create",
                CREATE,
                "Then find the assignment by this body's tenant_id in remote tenant-assignments \
                 list --json (the same --resource-server), every page, comparing each tenant_id \
                 with the body's as a JSON value (the default output's escapes are not JSON): a \
                 tenant has at most one assignment to a resource server, and its tenant_id never \
                 changes, so an assignment of that tenant means a create committed (this one or \
                 another write's; its other values may have changed since): do not run it again; \
                 none means no create of it committed, and it may be run again. A create is \
                 never gated: no pending operation is from it.\n",
            ),
            (
                "update",
                UPDATE,
                "Then read the assignment with remote tenant-assignments get --json (the same \
                 --resource-server and --assignment): its revision still --expected-revision \
                 means the update was not applied and may be run again; below it, \
                 --expected-revision was too high, so the update was not applied (the service \
                 refuses it, stale_revision), but do not simply run it again: check that \
                 --resource-server and --assignment name the assignment intended, review its \
                 current state and write afresh at its actual revision; past it, compare its \
                 allowed_profiles, allowed_scopes, constraint_versions and status with the body \
                 sent, each as a JSON value: all four equal, it holds what was sent (this write \
                 or another committed it): do not run it again; any differing, another write \
                 intervened: review before writing. An update is never gated: no pending \
                 operation is from it, and a repeat of an applied update is refused \
                 (stale_revision), so this read is enough.\n",
            ),
            ("update", r#" {"status" : "disabled"} "#, DISABLE_RECONCILE),
            ("disable", UPDATE, DISABLE_RECONCILE),
        ] {
            let (printed, _) = run_at(command, &[], body, INSTANCE, server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote tenant-assignments {command}: "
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
            // No message repeats a value of the body or an ID.
            for value in ["ten_a", "rsrv_1", "ata_1", "write:all"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        let object = shared("tenant_assignment");
        let at_2 = |object: &str| object.replace(r#""revision":1"#, r#""revision":2"#);
        let versions = r#""constraint_versions":[{"v":2},[],-1.5]"#;
        let two = object.replace(versions, r#""constraint_versions":[{"v":2},[]]"#);
        assert_ne!(two, object);
        let scopes = r#""allowed_scopes":["write:all","read","read"]"#;
        let deduplicated = object.replace(scopes, r#""allowed_scopes":["write:all","read"]"#);
        assert_ne!(deduplicated, object);
        let disabled_object = shared("tenant_assignment_disabled");
        for (command, answer) in [
            ("create", response("200 OK", &applied(&object))),
            (
                "create",
                response("201 Created", &applied(&object.replace("ten_a", "ten_b"))),
            ),
            (
                "create",
                response(
                    "201 Created",
                    &applied(&object.replace(r#""rsrv_1""#, r#""rsrv_2""#)),
                ),
            ),
            ("create", response("201 Created", &applied(&two))),
            ("create", response("201 Created", &applied(&deduplicated))),
            ("update", response("200 OK", &applied(&at_2(&two)))),
            ("update", response("200 OK", &applied(&at_2(&deduplicated)))),
            ("update", response("200 OK", &applied(&object))),
            ("update", response("200 OK", &applied(&disabled_object))),
            ("disable", updated()),
            (
                "disable",
                response(
                    "200 OK",
                    &applied(&disabled_object.replace("ata_1", "ata_2")),
                ),
            ),
            (
                "disable",
                response(
                    "200 OK",
                    &applied(&disabled_object.replace(r#""rsrv_1""#, r#""rsrv_2""#)),
                ),
            ),
        ] {
            let (printed, _) = run(command, &[], answer);
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote tenant-assignments {command}: the write was \
                     sent, but its response is not of the route's shape\nReconcile first: "
                )),
                "{printed:?}"
            );
        }
    }

    /// The reconcile of a 2xx to a body the service refuses.
    const UNACCEPTED: &str = "Reconcile first: the service answered this write with a 2xx \
                              (success) status, but its body lacks a member the service \
                              requires, or holds one in a form it refuses or one it does not \
                              take (it answers such a body 400 invalid_request), so its outcome \
                              is unknown. Do not run this command again now: read the resource \
                              server's tenant assignments with remote tenant-assignments list \
                              (the same --resource-server, every page) and the instance's open \
                              operations with remote operations list --json (every page), and \
                              get independent confirmation outside this command (from the \
                              instance's other operators and approvers) of what was applied or \
                              queued before any retry.";

    // Mutants: a create or full update whose body the service refuses (a
    // member missing, `tenant_id` on an update) not sent as given, or its
    // 400 not exit 1; a 2xx (success) to it printed as applied, or given
    // another write's reconcile; the short disable taken for such a body.
    #[test]
    fn a_success_to_a_body_the_service_refuses_is_exit_5() {
        let without_scopes = CREATE.replace(r#""allowed_scopes":["write:all","read","read"],"#, "");
        let enable = r#"{"status":"enabled"}"#;
        let with_tenant = UPDATE.replacen('{', r#"{"tenant_id":"ten_a","#, 1);
        for (command, body, answer) in [
            ("create", without_scopes.as_str(), created()),
            ("update", enable, updated()),
            ("update", with_tenant.as_str(), updated()),
            ("update", enable, response("202 Accepted", "{}")),
        ] {
            let (printed, seen) = run_at(command, &[], body, INSTANCE, answer);
            assert_eq!(
                printed,
                failed(
                    5,
                    &format!(
                        "remote tenant-assignments {command}: the write was sent, but it was \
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
                        "remote tenant-assignments {command}: refused by the server: \
                         invalid_request"
                    )
                ),
                "{command} {body}"
            );
            let (start, sent_body) = if command == "create" {
                (
                    "POST /admin/v1/resource-servers/rsrv_1/tenant-assignments HTTP/1.1\r\n"
                        .to_owned(),
                    body.to_owned(),
                )
            } else {
                (
                    format!("PATCH {ONE} HTTP/1.1\r\n"),
                    format!("{},\"expected_revision\":1}}", &body[..body.len() - 1]),
                )
            };
            sent(&seen, &start, &sent_body);
        }
    }

    /// The reconcile of another unknown outcome of a body the service
    /// refuses.
    const REFUSED_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                                requires, or holds one in a form it refuses or one it does not \
                                take; the service answers such a body 400 invalid_request and \
                                writes nothing, so check and correct the body before writing \
                                again (run again as it is, it would be refused the same way).\n";

    // Mutants: a create (its tenant_id missing) or a full update (its
    // allowed_scopes missing) whose body the service refuses, its answer
    // lost before its first byte, given the reconcile of a write the
    // service may have applied (a create's by the tenant_id it lacks), or
    // the 2xx contradiction's text, or another exit than 5, or its
    // transport error dropped; a body the service takes given that hint.
    #[test]
    fn a_lost_answer_to_a_body_the_service_refuses_asks_for_the_body() {
        let without_tenant = CREATE.replace(r#""tenant_id":"ten_a","#, "");
        let without_scopes = UPDATE.replace(r#""allowed_scopes":["write:all","read","read"],"#, "");
        for (command, body) in [
            ("create", without_tenant.as_str()),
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
                    "skyoauth-operator: remote tenant-assignments {command}: the write was sent, \
                     but the connection ended before its response was complete\n"
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(REFUSED_BODY), "{printed:?}");
            for absent in ["2xx", "tenant_id", "remote tenant-assignments list"] {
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

    /// The line after an answered tenant assignment write's output that
    /// cannot be written.
    const ANSWERED: &str = "the server answered the tenant assignment write, but its output \
                            cannot be written: read the resource server's tenant assignments \
                            (remote tenant-assignments list or get) before writing again\n";

    // Mutants: a tenant assignment write the server answered whose output
    // cannot be written not exit 3, or without the line that says what to
    // read (or with a resource server write's).
    #[test]
    fn a_tenant_assignment_write_whose_output_is_read_only_is_exit_3() {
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
