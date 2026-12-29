//! The principal binding writes (docs/proposals/workload-admin-routes.md,
//! S10b-8: `remote bindings create`, `update`, `disable` and `delete`), run
//! as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--tenant` always, `--body` for a create and an update,
//! `--binding` but for a create, `--expected-revision` but for a create),
//! `--acknowledge-widening` but for a disable, a stored
//! `--expected-revision`, the write class's shortest waits, and the help.
//! Unix: the `--body` file's refusals before any connection; against
//! `exchange`'s in-process TLS server, each write's exact request, the
//! applied binding and `result: applied`, a pending answer and `result:
//! pending`; each contradiction of the service exit 5; each refusal's
//! hint; each unknown outcome's reconcile (a revision at, below and past
//! `--expected-revision`); a body the service never takes sent, its 2xx
//! exit 5 and its lost answer a request to check the file; exit 3 when
//! the output cannot be written, with the line of what was applied or
//! queued. Every run is checked as `super::remote::remote` checks one: the
//! endpoint and a path never printed.

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "bindings";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 4] = [
    ("create", &["--tenant", "ten_a", "--body", NONE]),
    (
        "update",
        &[
            "--tenant",
            "ten_a",
            "--binding",
            "bnd_1",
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
            "--binding",
            "bnd_1",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "delete",
        &[
            "--tenant",
            "ten_a",
            "--binding",
            "bnd_1",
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
// write taken (`--binding` or `--expected-revision` by a create, `--body`
// by a disable or a delete); `--acknowledge-widening` refused by a create,
// an update or a delete, or taken by a disable; `--after`, `--name` or
// `--service` taken by any; `ExpectedRevision::parse` not called, or 0
// taken; a path value not checked; an `enable` taken.
#[test]
fn a_binding_write_takes_its_own_flags() {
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
        let mut acknowledged = flags.to_vec();
        acknowledged.push("--acknowledge-widening");
        let run = remote(&unread(FAMILY, command, &acknowledged), &[]);
        if command == "disable" {
            assert_eq!(
                run,
                usage("remote bindings disable has no flag --acknowledge-widening")
            );
        } else {
            assert_eq!(run, parsed(FAMILY, command), "{command}");
        }
        for (other, value) in [
            ("--after", "bnd_0"),
            ("--name", "deploy"),
            ("--service", "svc_1"),
        ] {
            let mut more = flags.to_vec();
            more.extend([other, value]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote bindings {command} has no flag {other}")),
                "{command} {other}"
            );
        }
        let mut more = flags.to_vec();
        more[1] = "Ten_a";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--tenant is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for (command, flag, value) in [
        ("create", "--binding", "bnd_1"),
        ("create", "--expected-revision", "7"),
        ("disable", "--body", NONE),
        ("delete", "--body", NONE),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!("remote bindings {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    for command in ["update", "disable", "delete"] {
        for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
            let mut more = flags_of(command);
            let at = more.len() - 1;
            more[at] = revision;
            let run = remote(&unread(FAMILY, command, &more), &[]);
            assert_eq!(run.code, 2, "{revision}: {run:?}");
            assert!(
                run.stderr
                    .starts_with("skyoauth-operator: --expected-revision is refused: "),
                "{revision}: {run:?}"
            );
        }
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
        let mut more = flags_of(command);
        more[3] = "bnd.1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--binding is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&unread(FAMILY, "enable", &flags_of("disable")), &[]),
        usage("unknown remote bindings command (argument 3)")
    );
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_binding_write_has_the_write_class_waits() {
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

// Mutant: the writes' lines or their paragraph dropped from the help; an
// enable named in it; a disable said to take the flag; a repeat of a
// create said to be safe.
#[test]
fn the_help_shows_the_binding_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote bindings create CONN --tenant ID\n      --body FILE \
         [--acknowledge-widening]",
        "skyoauth-operator remote bindings update CONN --tenant ID\n      --binding ID --body \
         FILE --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote bindings disable CONN --tenant ID\n      --binding ID \
         --expected-revision N ",
        "skyoauth-operator remote bindings delete CONN --tenant ID\n      --binding ID \
         --expected-revision N\n      [--acknowledge-widening]",
        "remote bindings create, update, disable and delete write a principal\nbinding of \
         --tenant (required) over one connection",
        "disable sends exactly\n{\"status\":\"disabled\",\"expected_revision\":N} to --binding;",
        "disable takes none.",
        "The service has no short enable: a disabled binding is enabled by an\nupdate with \
         status enabled.",
        "is sent all the same, and a 2xx to it\nis exit 5, as is any other unknown outcome of it \
         (check the file before\nwriting again).",
        "a\ncreate run again with --acknowledge-widening may queue a second pending\noperation",
        "so a create is run again only with\nindependent confirmation outside this command that \
         it neither applied\nnor queued.",
        "egress allowlist, role binding or principal\nbinding write, an enrollment or a \
         credential add: the same;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    assert!(!help.stdout.contains("remote bindings enable"), "{help:?}");
    for arguments in [
        vec!["remote", "bindings", "create", "--help"],
        vec!["remote", "bindings", "delete", "-h"],
        vec![
            "remote", "bindings", "disable", "--tenant", "ten_a", "--help",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs, path::PathBuf};

    use serde_json::Value;

    use super::FAMILY;
    use crate::{
        cli::{
            Run,
            remote::{
                ENDPOINT, INSTANCE, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    /// The tenant `ten_a`'s bindings.
    const BINDINGS: &str = "/admin/v1/tenants/ten_a/bindings";

    /// A create's file: its policy's claims unsorted, its name escaped
    /// otherwise than the service writes it.
    const CREATE_FILE: &str = r#"{"name":"deploy-m\u0061in","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{"sub":"repo:o/r","aud":"x"},"workload_principal_id":"wld_1","status":"enabled"}"#;

    /// An update's file: the full replace, enabling.
    const UPDATE_FILE: &str = r#"{"name":"deploy-2","profile":"generic_production","claim_match_policy":{"sub":"s2"},"status":"enabled"}"#;

    /// The short disable, as an update's file.
    const SHORT_FILE: &str = r#"{"status":"disabled"}"#;

    /// The policy [`CREATE_FILE`] sends, as the service stores it.
    const POLICY: &str = r#"{"aud":"x","sub":"repo:o/r"}"#;

    /// A `generic_production` binding of `ten_a`.
    fn binding(id: &str, name: &str, status: &str, policy: &str, revision: u32) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{policy},"workload_principal_id":"wld_1","status":"{status}","revision":{revision}}}"#
        )
    }

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The service's own pending create of [`CREATE_FILE`]'s values, as an
    /// answer: the shared fixture's (`tests/fixtures/admin_bodies.v1.json`,
    /// `operation_principal_binding_create`, its serializer's text), its
    /// plan's stored trust source and workload principal complete.
    fn queued_create() -> Vec<u8> {
        let operation = shared("operation_principal_binding_create");
        response(
            "202 Accepted",
            &format!(r#"{{"result":"pending","operation":{operation}}}"#),
        )
    }

    /// A pending answer of `ten_a` of `kind` at `expected_revision`, its
    /// plan `plan` (no control character, no backslash).
    fn queued(kind: &str, expected_revision: u32, plan: &str) -> Vec<u8> {
        let plan = plan.replace('"', "\\\"");
        response(
            "202 Accepted",
            &format!(
                "{{\"result\":\"pending\",\"operation\":{{\"id\":\"op_1\",\"tenant_id\":\"ten_a\",\
                 \"actor_id\":\"adm_1\",\"kind\":\"{kind}\",\
                 \"request_digest\":\"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI\",\
                 \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
                 \"plan\":\"{plan}\",\"outcome\":\"pending\",\"revision\":1}}}}"
            ),
        )
    }

    /// The plan of the pending delete of `bnd_1` at revision 3.
    const DELETE_PLAN: &str = r#"{"binding":{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"id":"bnd_1","name":"deploy-main","profile":"generic_production","revision":3,"status":"disabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"},"binding_id":"bnd_1","requester_credential_id":"crd_1"}"#;

    /// One run's command: its word after the family, its `--body` file
    /// (`None`: no `--body`) and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        body: Option<&'a str>,
        flags: &'a [&'a str],
    }

    /// The acknowledged create of [`CREATE_FILE`] in `ten_a`.
    const CREATE: Write<'static> = Write {
        command: "create",
        body: Some(CREATE_FILE),
        flags: &["--tenant", "ten_a", "--acknowledge-widening"],
    };

    /// The create of [`CREATE_FILE`] without the flag.
    const CREATE_PLAIN: Write<'static> = Write {
        command: "create",
        body: Some(CREATE_FILE),
        flags: &["--tenant", "ten_a"],
    };

    /// The acknowledged update of `bnd_1` at 3 to [`UPDATE_FILE`].
    const UPDATE: Write<'static> = Write {
        command: "update",
        body: Some(UPDATE_FILE),
        flags: &[
            "--tenant",
            "ten_a",
            "--binding",
            "bnd_1",
            "--expected-revision",
            "3",
            "--acknowledge-widening",
        ],
    };

    /// The update of `bnd_1` at 3 to [`UPDATE_FILE`] without the flag.
    const UPDATE_PLAIN: Write<'static> = Write {
        command: "update",
        body: Some(UPDATE_FILE),
        flags: &[
            "--tenant",
            "ten_a",
            "--binding",
            "bnd_1",
            "--expected-revision",
            "3",
        ],
    };

    /// The update of `bnd_1` at 3 that sends the short disable.
    const SHORT: Write<'static> = Write {
        command: "update",
        body: Some(SHORT_FILE),
        flags: UPDATE_PLAIN.flags,
    };

    /// The disable of `bnd_1` at 3.
    const DISABLE: Write<'static> = Write {
        command: "disable",
        body: None,
        flags: UPDATE_PLAIN.flags,
    };

    /// The acknowledged delete of `bnd_1` at 3.
    const DELETE: Write<'static> = Write {
        command: "delete",
        body: None,
        flags: UPDATE.flags,
    };

    /// The delete of `bnd_1` at 3 without the flag.
    const DELETE_PLAIN: Write<'static> = Write {
        command: "delete",
        body: None,
        flags: UPDATE_PLAIN.flags,
    };

    /// The arguments of `write` at `endpoint` with `files`, its `--body`
    /// file written beside them as `body.json`.
    fn arguments(write: &Write<'_>, endpoint: &str, files: &Files) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut arguments = remote_command(
            FAMILY,
            write.command,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            write.flags,
        );
        if let Some(body) = write.body {
            let path = body_path(files);
            fs::write(&path, body).unwrap();
            arguments.extend([OsString::from("--body"), path.into()]);
        }
        arguments
    }

    /// Where a run's `--body` file is written.
    fn body_path(files: &Files) -> PathBuf {
        files.ca.with_file_name("body.json")
    }

    /// Runs `write` against a server answering the instance read of
    /// `instance`, then `answer`: the run and what the server saw.
    fn run_at(write: &Write<'_>, instance: &str, answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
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
        let run = remote(&arguments(write, &host, &files), &hidden);
        (run, server.seen())
    }

    fn run(write: &Write<'_>, answer: Vec<u8>) -> (Run, Seen) {
        run_at(write, INSTANCE, answer)
    }

    /// Runs `write` at an endpoint never reached.
    fn refused(write: &Write<'_>) -> Run {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        remote(&arguments(write, ENDPOINT, &files), &files.hidden)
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

    /// `file` (an object) with `more` (members) appended.
    fn with(file: &str, more: &str) -> String {
        format!("{},{more}}}", &file[..file.len() - 1])
    }

    /// The created binding's text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"bnd_9\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"deploy-main\"\n\
        trust_source_id: \"tsrc_1\"\n\
        profile: \"generic_production\"\n\
        claim_match_policy: {\"aud\":\"x\",\"sub\":\"repo:o/r\"}\n\
        workload_principal_id: \"wld_1\"\n\
        status: \"enabled\"\n\
        revision: 1\n\
        result: applied\n";

    /// Every write the service applies, with its applied answer.
    fn writes() -> Vec<(&'static Write<'static>, Vec<u8>)> {
        let disabled = binding("bnd_1", "deploy-main", "disabled", POLICY, 4);
        vec![
            (
                &CREATE,
                response(
                    "201 Created",
                    &applied(&binding("bnd_9", "deploy-main", "enabled", POLICY, 1)),
                ),
            ),
            (
                &UPDATE,
                response(
                    "200 OK",
                    &applied(&binding(
                        "bnd_1",
                        "deploy-2",
                        "enabled",
                        r#"{"sub":"s2"}"#,
                        4,
                    )),
                ),
            ),
            (&SHORT, response("200 OK", &applied(&disabled))),
            (&DISABLE, response("200 OK", &applied(&disabled))),
            (
                &DELETE,
                response(
                    "200 OK",
                    &applied(&binding("bnd_1", "deploy-main", "disabled", POLICY, 3)),
                ),
            ),
        ]
    }

    // Mutants: a create not a `POST` of the file as given and the flag's
    // member to the tenant's bindings; an update not a `PATCH` of
    // `--binding` of `--tenant`, its revision or flag not appended; a
    // disable not exactly the short body; a delete not a `DELETE` of the
    // revision and the flag's member; the applied binding printed in
    // another form, `--json` ignored; a pending answer not printed as
    // pending, or its `--json` not ending with its result.
    #[test]
    fn each_binding_write_sends_its_body_and_prints_its_answer() {
        let one = format!("{BINDINGS}/bnd_1");
        let acknowledged = "\"acknowledge_widening\":true";
        let (printed, seen) = run(&CREATE, writes().remove(0).1);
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
            &format!("POST {BINDINGS} HTTP/1.1\r\n"),
            &with(CREATE_FILE, acknowledged),
        );
        let bodies = [
            (
                format!("PATCH {one} HTTP/1.1\r\n"),
                with(
                    UPDATE_FILE,
                    &format!("\"expected_revision\":3,{acknowledged}"),
                ),
            ),
            (
                format!("PATCH {one} HTTP/1.1\r\n"),
                r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
            ),
            (
                format!("PATCH {one} HTTP/1.1\r\n"),
                r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
            ),
            (
                format!("DELETE {one} HTTP/1.1\r\n"),
                r#"{"expected_revision":3,"acknowledge_widening":true}"#.to_owned(),
            ),
        ];
        for ((write, answer), (start, body)) in writes().into_iter().skip(1).zip(bodies) {
            let flags: Vec<&str> = write.flags.iter().copied().chain(["--json"]).collect();
            let json = Write {
                flags: &flags,
                ..*write
            };
            let (printed, seen) = run(&json, answer);
            assert_eq!(printed.code, 0, "{}: {printed:?}", write.command);
            let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
            assert_eq!(shown["result"], "applied", "{printed:?}");
            assert_eq!(shown["id"], "bnd_1", "{printed:?}");
            sent(&seen, &start, &body);
        }
        // A pending create and delete.
        let (printed, _) = run(&CREATE, queued_create());
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.starts_with(
                "result: pending, not applied: needs a distinct security_admin's approval\n\
                 operation_id: \"op_pbinding_1\"\n"
            ),
            "{printed:?}"
        );
        let flags: Vec<&str> = DELETE.flags.iter().copied().chain(["--json"]).collect();
        let json = Write {
            flags: &flags,
            ..DELETE
        };
        let (printed, _) = run(&json, queued("principal_binding_delete", 3, DELETE_PLAN));
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.ends_with(",\"result\":\"pending\"}\n"),
            "{printed:?}"
        );
    }

    // Mutants: a `--body` file's syntax fault sent, or not exit 1; a member
    // a flag gives sent, or not exit 2; a file over 64 KiB read.
    #[test]
    fn a_body_the_client_refuses_is_never_sent() {
        let body = |write: &Write<'static>, body: &'static str| Write {
            body: Some(body),
            ..*write
        };
        assert_eq!(
            refused(&body(&CREATE, "{\"a\":1,\"a\":2}")),
            failed(
                1,
                "remote bindings create: --body: the file names a member twice in one object"
            )
        );
        let run = refused(&body(&UPDATE, r#"{"expected_revision":1}"#));
        assert_eq!(run.code, 2, "{run:?}");
        let over = format!("{{\"a\":\"{}\"}}", "x".repeat(65_536));
        let over_write = Write {
            body: Some(&over),
            ..CREATE
        };
        assert_eq!(
            refused(&over_write),
            failed(3, "--body: the file is larger than 65536 bytes")
        );
    }

    // Mutants: a 2xx to a create or delete sent without the flag, a 202 to
    // an update sent without it, or a 202 to a disable or the short
    // disable, printed as applied or pending, or given no reconcile.
    #[test]
    fn a_status_the_service_never_answers_is_exit_5() {
        let object = binding("bnd_1", "deploy-main", "disabled", POLICY, 3);
        let pending = queued("principal_binding_delete", 3, DELETE_PLAN);
        for (write, answer, why) in [
            (
                &CREATE_PLAIN,
                response("201 Created", &applied(&object)),
                "it refuses every unacknowledged principal binding create and delete",
            ),
            (
                &DELETE_PLAIN,
                response("200 OK", &applied(&object)),
                "it refuses every unacknowledged principal binding create and delete",
            ),
            (
                &UPDATE_PLAIN,
                pending.clone(),
                "it refuses every unacknowledged principal binding update to enabled",
            ),
            (
                &DISABLE,
                pending.clone(),
                "it applies every principal binding disable at once",
            ),
            (
                &SHORT,
                pending.clone(),
                "it applies every principal binding disable at once",
            ),
        ] {
            let (printed, seen) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(printed.stderr.contains(why), "{why}: {printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("\nReconcile first: the service answered "),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
    }

    // Mutants: a refusal printed without its hint, or with another's; the
    // widening hint given with the flag or for a disable; a refusal taken
    // as exit 5 or 6; another instance written to.
    #[test]
    fn each_refusal_of_a_binding_write_has_its_exit_and_hint() {
        let widening = "this write widens access: review it, then repeat with \
                        --acknowledge-widening";
        let delete_conflict = "the binding is enabled (the service deletes only a disabled \
                               binding: disable it first), or a service grant, or an open \
                               operation on one, names it: read it with remote bindings get (the \
                               same --tenant and --binding)";
        let create_disabled = "the tenant is disabled, and a disabled tenant takes no new \
                               binding: read it with remote tenants get (the same --tenant)";
        let unprocessable = ("422 Unprocessable Entity", "widening_not_acknowledged");
        for (write, (status, code), hint) in [
            (&CREATE_PLAIN, unprocessable, Some(widening)),
            (&UPDATE_PLAIN, unprocessable, Some(widening)),
            (&DELETE_PLAIN, unprocessable, Some(widening)),
            (&CREATE, unprocessable, None),
            (&SHORT, unprocessable, None),
            (
                &DELETE_PLAIN,
                ("409 Conflict", "conflict"),
                Some(delete_conflict),
            ),
            (&DISABLE, ("409 Conflict", "conflict"), None),
            (
                &CREATE,
                ("409 Conflict", "tenant_disabled"),
                Some(create_disabled),
            ),
            (&DISABLE, ("409 Conflict", "tenant_disabled"), None),
            (&CREATE, ("409 Conflict", "stale_revision"), None),
            (&UPDATE, ("404 Not Found", "not_found"), None),
            (&CREATE, ("400 Bad Request", "invalid_request"), None),
            (&DISABLE, ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(write, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote bindings {}: refused by the server: {code}{line}",
                        write.command
                    )
                ),
                "{} {code}",
                write.command
            );
            assert_eq!(seen.requests.len(), 2);
        }
        for write in [&UPDATE, &SHORT, &DISABLE, &DELETE] {
            let (printed, _) = run(write, error("409 Conflict", "stale_revision"));
            assert_eq!(printed.code, 1, "{printed:?}");
            assert!(
                printed.stderr.contains("remote bindings get"),
                "{printed:?}"
            );
        }
        // A short disable's stale_revision gets the disable's hint (its
        // status alone compared), not the full replace's.
        let disabled_hint = "compare its revision with --expected-revision and its status with \
                             disabled before writing again: a disabled binding shows its state \
                             now, not which write disabled it";
        let full_hint = "its name, profile, status and claim_match_policy with the body's";
        for (write, hint, other) in [
            (&SHORT, disabled_hint, full_hint),
            (&DISABLE, disabled_hint, full_hint),
            (&UPDATE, full_hint, disabled_hint),
        ] {
            let (printed, _) = run(write, error("409 Conflict", "stale_revision"));
            assert!(printed.stderr.contains(hint), "{printed:?}");
            assert!(!printed.stderr.contains(other), "{printed:?}");
        }
        let (printed, seen) = run_at(&CREATE, OTHER_INSTANCE, writes().remove(0).1);
        assert_eq!(printed.code, 1, "{printed:?}");
        assert_eq!(seen.requests.len(), 1);
    }

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's; a revision-checked reconcile without the case
    // of a stored revision below --expected-revision or past it, or of a
    // binding no longer found; an acknowledged write's not over the open
    // operations; an unacknowledged create's or delete's claiming more than
    // the service's refusal; a create's taking a name match for proof, or
    // a match of another trust source or workload principal for a candidate; an
    // answer of another binding or state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let below = "below it, --expected-revision was too high";
        let gone = "no such binding, another write deleted it";
        for (write, parts, operations) in [
            (
                &CREATE,
                vec![
                    "a pending principal_binding_create whose plan holds the values of this body",
                    "remote bindings list --json (the same --tenant), every page",
                    "Compare its trust_source_id and workload_principal_id with the body's as \
                     JSON strings: no write changes them, so either differing rules it out (it \
                     is not this create's binding: read on as for none). Both equal, compare its \
                     profile and status",
                    "all equal, it holds what was sent (this write or another committed it)",
                    "any differing, another write intervened (on this create's binding or \
                     another's)",
                    "None is inconclusive",
                    "a repeat queues another operation whatever the name",
                    "So in every case, before running this create again, get independent \
                     confirmation",
                ],
                true,
            ),
            (
                &CREATE_PLAIN,
                vec!["nothing was created by this command and no operation is pending from it"],
                false,
            ),
            (
                &UPDATE,
                vec![
                    "a pending principal_binding_update whose expected_revision is \
                     --expected-revision",
                    below,
                    "all equal, it holds what was sent (this write or another committed it, \
                     perhaps another operator's equivalent proposal approved)",
                    "any differing, another write intervened",
                    "no such binding, another write deleted it",
                    "Run it again only with independent confirmation",
                ],
                true,
            ),
            (
                &UPDATE_PLAIN,
                vec![
                    "no pending operation is from this command",
                    below,
                    "past it, compare its name, profile and status",
                    gone,
                ],
                false,
            ),
            (
                &SHORT,
                vec!["its revision still --expected-revision", below, gone],
                false,
            ),
            (
                &DISABLE,
                vec!["past it and disabled, the write committed", below, gone],
                false,
            ),
            (
                &DELETE,
                vec![
                    "a pending principal_binding_delete whose expected_revision is \
                     --expected-revision",
                    "no such binding means it is deleted",
                    below,
                    "past it, another write intervened",
                ],
                true,
            ),
            (
                &DELETE_PLAIN,
                vec!["nothing was deleted by this command and no operation is pending from it"],
                false,
            ),
        ] {
            let (printed, _) = run(write, server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            for part in parts {
                assert!(printed.stderr.contains(part), "{part}: {printed:?}");
            }
            assert_eq!(
                printed.stderr.contains("remote operations list --tenant"),
                operations,
                "{printed:?}"
            );
            for value in ["ten_a", "bnd_1", "deploy", "tsrc_1", "wld_1", "repo:"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        // An answer of another binding or state.
        let answered = |status: &str, object: &str| response(status, &applied(object));
        for (write, answer) in [
            (
                &CREATE,
                answered(
                    "201 Created",
                    &binding("bnd_9", "deploy-main", "disabled", POLICY, 1),
                ),
            ),
            (
                &CREATE,
                answered(
                    "201 Created",
                    &binding(
                        "bnd_9",
                        "deploy-main",
                        "enabled",
                        r#"{"sub":"repo:o/r"}"#,
                        1,
                    ),
                ),
            ),
            (
                &UPDATE,
                answered(
                    "200 OK",
                    &binding("bnd_1", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 3),
                ),
            ),
            (
                &DISABLE,
                answered(
                    "200 OK",
                    &binding("bnd_2", "deploy-main", "disabled", POLICY, 4),
                ),
            ),
            (
                &DELETE,
                answered(
                    "200 OK",
                    &binding("bnd_1", "deploy-main", "enabled", POLICY, 3),
                ),
            ),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote bindings {}: the write was sent, but its response \
                     is not of the route's shape\nReconcile first: ",
                    write.command
                )),
                "{printed:?}"
            );
        }
    }

    /// The reconcile of another unknown outcome of a body the service
    /// refuses.
    const REFUSED_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                                requires, holds one it does not take, or holds one in a form or \
                                of a value the service or its database refuses (a name, a \
                                profile, a claim policy or an id it never stores, a claim policy \
                                without a claim its profile requires, or, with \
                                --acknowledge-widening, an update of the status alone); the \
                                service cannot apply or queue such a body as sent, so check and \
                                correct the body before writing again.\n";

    // Mutants: a body the service refuses not sent as given, or its 400 not
    // exit 1; a 2xx (success) to it printed as applied or pending; its
    // answer lost given the reconcile of a write the service may have
    // applied or queued; a body the service takes given that text.
    #[test]
    fn a_body_the_service_refuses_is_sent_and_no_success_is_taken() {
        let bodies = [
            (
                &CREATE,
                CREATE_FILE.replace("deploy-m\\u0061in", "deploy main"),
            ),
            (
                &CREATE,
                CREATE_FILE.replace("generic_production", "other_production"),
            ),
            (&CREATE, CREATE_FILE.replace(r#""sub":"repo:o/r","#, "")),
            (&UPDATE, SHORT_FILE.to_owned()),
            (&UPDATE_PLAIN, r#"{"status":"enabled"}"#.to_owned()),
        ];
        let created = response(
            "201 Created",
            &applied(&binding("bnd_9", "deploy-main", "enabled", POLICY, 1)),
        );
        for (write, body) in bodies {
            let write = Write {
                body: Some(&body),
                ..*write
            };
            let command = write.command;
            let (printed, seen) = run(&write, created.clone());
            assert_eq!(printed.code, 5, "{body}: {printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("its body lacks a member the service requires"),
                "{printed:?}"
            );
            let start = if command == "create" {
                format!("POST {BINDINGS} HTTP/1.1\r\n")
            } else {
                format!("PATCH {BINDINGS}/bnd_1 HTTP/1.1\r\n")
            };
            assert_eq!(seen.requests.len(), 2);
            assert!(seen.requests[1].starts_with(start.as_bytes()), "{body}");
            let (printed, _) = run(&write, error("400 Bad Request", "invalid_request"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("remote bindings {command}: refused by the server: invalid_request")
                ),
                "{body}"
            );
            let (printed, _) = run(&write, Vec::new());
            assert_eq!(printed.code, 5, "{body}: {printed:?}");
            assert!(printed.stderr.ends_with(REFUSED_BODY), "{printed:?}");
        }
        for (write, _) in writes() {
            let (printed, _) = run(write, Vec::new());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(!printed.stderr.contains(REFUSED_BODY), "{printed:?}");
        }
    }

    /// The line after an applied create's output that cannot be written.
    const CREATED: &str = "the binding create applied, but its output cannot be written: do \
                           not run it again (a repeat left pending queues another operation \
                           whatever the name, and once an update has changed this binding's \
                           name a repeat can make a second binding); to find its id, read every \
                           page of remote bindings list --json (the same --tenant): a binding \
                           whose name equals the body's name as a JSON string is only a \
                           candidate (an update or a delete can free a name for another \
                           binding), so get independent confirmation of the id before using it\n";

    /// The line after another applied write's output that cannot be
    /// written.
    const ANSWERED: &str = "the binding write applied, but its output cannot be written: read \
                            the tenant's bindings (remote bindings list or get, the same \
                            --tenant) before writing again\n";

    /// The line after a queued create's output that cannot be written.
    const QUEUED_CREATE: &str = "the binding create was queued, pending and not applied, but \
                                 its output cannot be written: do not run it again (a repeat \
                                 queues another pending operation); to find the operation, read \
                                 every page of remote operations list --tenant --json (the same \
                                 --tenant): an open principal_binding_create whose plan holds the \
                                 body's values is only a candidate (an earlier create can have \
                                 queued the same), so get independent confirmation of its id \
                                 before deciding it\n";

    /// The line after another queued write's output that cannot be
    /// written.
    const QUEUED: &str = "the binding write was queued, pending and not applied, but its output \
                          cannot be written: do not run it again (a repeat queues another \
                          pending operation, as the binding's revision does not move until one \
                          is approved); to find the operation, read every page of remote \
                          operations list --tenant --json (the same --tenant): an open operation \
                          of the write's kind whose plan names --binding and whose \
                          expected_revision is --expected-revision is only a candidate (an \
                          earlier write can have queued the same), so get independent \
                          confirmation of its id before deciding it\n";

    // Mutants: a binding write the server answered whose output cannot be
    // written not exit 3, or without the line that says what happened; an
    // applied create's line not saying it applied and must not be run
    // again; a queued write's line saying it applied, or not saying a
    // repeat queues another; `--json`'s pending output taken for applied.
    #[test]
    fn a_binding_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let json_delete: Vec<&str> = DELETE.flags.iter().copied().chain(["--json"]).collect();
        let json_delete = Write {
            flags: &json_delete,
            ..DELETE
        };
        let mut cases: Vec<(&Write<'_>, Vec<u8>, &str)> = writes()
            .into_iter()
            .map(|(write, answer)| {
                let line = if write.command == "create" {
                    CREATED
                } else {
                    ANSWERED
                };
                (write, answer, line)
            })
            .collect();
        cases.push((&CREATE, queued_create(), QUEUED_CREATE));
        cases.push((
            &json_delete,
            queued("principal_binding_delete", 3, DELETE_PLAN),
            QUEUED,
        ));
        for (write, answer, line) in cases {
            let files = Files::new(&fixture, "client_ed25519");
            let read_only = files.ca.with_file_name("read-only.txt");
            fs::write(&read_only, b"").unwrap();
            let server = Server::start(Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
            ));
            let host = server.endpoint();
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
                .args(arguments(write, &host, &files))
                .stdin(std::process::Stdio::null())
                .stdout(fs::File::open(&read_only).unwrap())
                .stderr(std::process::Stdio::piped())
                .output()
                .unwrap();
            assert_eq!(server.seen().requests.len(), 2);
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(3), "{stderr}");
            assert!(stderr.ends_with(&format!(")\n{line}")), "{stderr}");
            assert!(!stderr.contains(&host), "{stderr}");
        }
    }
}
