//! The action writes (docs/proposals/operator-cli-remote.md, S10b-3:
//! `remote actions create` and `update`; the service serves no short
//! disable, so there is no `disable`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--resource-server` and `--body` always, `--action` and
//! `--expected-revision` for an update, no `--tenant`), no
//! `--acknowledge-widening`, a stored `--expected-revision`, the write
//! class's shortest waits, and the help. Unix: the `--body` file's
//! refusals, before any connection (3 for the file, 1 for its syntax, 2 for
//! a member a flag gives or that no flag here gives); against `exchange`'s
//! in-process TLS server, each write's exact request, the applied action
//! and `result: applied` (`--json` too), an update that disables; a 202
//! exit 5; each refusal's hint; each unknown outcome's reconcile; an answer
//! of another action, resource server or state exit 5; exit 3 when the
//! output cannot be written. Every run is checked as `super::remote::remote`
//! checks one: the endpoint, a path and the key file never printed.

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "actions";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 2] = [
    ("create", &["--resource-server", "rsrv_1", "--body", NONE]),
    (
        "update",
        &[
            "--resource-server",
            "rsrv_1",
            "--action",
            "act_1",
            "--body",
            NONE,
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
// write taken (`--expected-revision` or `--action` by a create);
// `--tenant` or `--acknowledge-widening` taken by any;
// `ExpectedRevision::parse` not called; a path value not checked; a
// `disable` taken.
#[test]
fn an_action_write_takes_its_own_flags() {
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
                usage(&format!("remote actions {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    for (command, flag, value) in [
        ("create", "--expected-revision", "7"),
        ("create", "--action", "act_1"),
        ("update", "--after", "act_0"),
        ("update", "--assignment", "ata_1"),
        ("update", "--status", "disabled"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!("remote actions {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
        let mut more = flags_of("update");
        let at = more.len() - 1;
        more[at] = revision;
        let run = remote(&unread(FAMILY, "update", &more), &[]);
        assert_eq!(run.code, 2, "{revision}: {run:?}");
        assert!(
            run.stderr
                .starts_with("skyoauth-operator: --expected-revision is refused: "),
            "{revision}: {run:?}"
        );
    }
    for command in ["create", "update"] {
        let mut more = flags_of(command);
        more[1] = "rsrv/1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--resource-server is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    let mut more = flags_of("update");
    more[3] = "act.1";
    assert_eq!(
        remote(&unread(FAMILY, "update", &more), &[]),
        usage("--action is refused: not 1 to 128 bytes of 0-9, a-z, _ and -")
    );
    let mut more = flags_of("update");
    let at = more.len() - 1;
    more[at] = "0";
    assert_eq!(
        remote(&unread(FAMILY, "update", &more), &[]),
        usage(
            "--expected-revision must be at least 1 for an update, enable or disable: a stored \
             object starts at revision 1"
        )
    );
    more[at] = "1";
    assert_eq!(
        remote(&unread(FAMILY, "update", &more), &[]),
        parsed(FAMILY, "update")
    );
    // No disable: the service serves none, so it is an update.
    assert_eq!(
        remote(
            &unread(
                FAMILY,
                "disable",
                &[
                    "--resource-server",
                    "rsrv_1",
                    "--action",
                    "act_1",
                    "--expected-revision",
                    "7"
                ]
            ),
            &[]
        ),
        usage("unknown remote actions command (argument 3)")
    );
}

// Mutant: a write's waits of another class than the write class's (91 s at
// least).
#[test]
fn an_action_write_has_the_write_class_waits() {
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

// Mutant: the writes' lines or their paragraph dropped from the help; a
// disable named in it.
#[test]
fn the_help_shows_the_action_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let create = format!(
        "skyoauth-operator remote actions create CONN --resource-server ID\n      \
         {:<61}(Unix only)",
        "--body FILE"
    );
    let update = format!(
        "skyoauth-operator remote actions update CONN --resource-server ID\n      \
         {:<61}(Unix only)",
        "--action ID --body FILE --expected-revision N"
    );
    for text in [
        create.as_str(),
        update.as_str(),
        "remote actions create and update write an action of --resource-server\n(required; a \
         create's action_name is a member of its body, not a flag)",
        "a full replace of\nrequired_scopes, accepted_profiles, required_resource_dimensions,\n\
         live_check_required, stream_capable, max_stream_duration_seconds,\n\
         max_session_lease_seconds and status).",
        "There is no disable: the service\nhas no short disable of an action",
        "file holds all eight members: status \"disabled\", and the other\nseven at their \
         current values, as remote actions get --json shows them.",
        "have the action_name and every member sent (each\nlist in its order) at revision 1, an \
         updated one the --action of the\n--resource-server at the revision after \
         --expected-revision with every\nmember sent, else exit 5;",
        "status alone, or a value its database refuses: an action_name with a\nspace or a \
         control character or over 2048 bytes, a scope outside the\nscope syntax, an empty \
         dimension, a duration or lease outside its range,\na duration on an action that is not \
         stream_capable) is sent all the same,\nand a 2xx to it is exit 5, as is any other \
         unknown outcome of it (check\nthe file before writing again).",
        "(remote actions list --json, every page, as for a\nresource server)",
        "a resource\nserver, tenant assignment, action, checker, tenant, principal or service\nwrite: \
         applied;",
        "a\nresource server, tenant assignment, action, checker, tenant, principal\nor service \
         write)\nis unknown",
        "(update: remote actions get --json, to compare its members with the body\nas JSON \
         values)",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    assert!(!help.stdout.contains("remote actions disable"), "{help:?}");
    for arguments in [
        vec!["remote", "actions", "create", "--help"],
        vec!["remote", "actions", "update", "-h"],
        vec![
            "remote",
            "actions",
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

    // The shared body read here: `action` (`act_1` of `rsrv_1`, enabled,
    // at revision 1, as a create answers it).

    /// A create's file of the shared action: its `action_name`, lists
    /// (duplicates and order as the service stores them),
    /// `live_check_required`, stream settings and status.
    const CREATE: &str = r#"{"action_name":"invoices.read\"é","required_scopes":["write:all","read","read"],"accepted_profiles":["human_cli","wif","human_cli"],"required_resource_dimensions":["tenant","region","tenant"],"live_check_required":true,"stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7,"status":"enabled"}"#;

    /// An update's file: the shared action's eight mutable members.
    const UPDATE: &str = r#"{"required_scopes":["write:all","read","read"],"accepted_profiles":["human_cli","wif","human_cli"],"required_resource_dimensions":["tenant","region","tenant"],"live_check_required":true,"stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7,"status":"enabled"}"#;

    /// The path of the shared action.
    const ONE: &str = "/admin/v1/resource-servers/rsrv_1/actions/act_1";

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared action at revision 2, as an update at 1 answers it.
    fn at_2() -> String {
        shared("action").replace(r#""revision":1"#, r#""revision":2"#)
    }

    /// The shared action as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("action")))
    }

    /// The shared action as an update at 1 answers it.
    fn updated() -> Vec<u8> {
        response("200 OK", &applied(&at_2()))
    }

    /// `file` with `"expected_revision":1` appended, as an update sends it.
    fn with_revision(file: &str) -> String {
        format!("{},\"expected_revision\":1}}", &file[..file.len() - 1])
    }

    /// The credential files and a `--body` file of `body` beside them.
    fn files(body: &[u8]) -> (Files, PathBuf) {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        let path = files.ca.with_file_name("body.json");
        fs::write(&path, body).unwrap();
        (files, path)
    }

    /// The arguments of `remote actions COMMAND` at `endpoint` with
    /// `files`: `--resource-server rsrv_1`, then `--action act_1
    /// --expected-revision 1` for an update, `more`, then the `--body` file
    /// at `body`.
    fn arguments(
        command: &str,
        endpoint: &str,
        files: &Files,
        body: &Path,
        more: &[&str],
    ) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags = vec!["--resource-server", "rsrv_1"];
        if command == "update" {
            flags.extend(["--action", "act_1", "--expected-revision", "1"]);
        }
        flags.extend(more);
        let mut arguments = remote_command(
            FAMILY,
            command,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            &flags,
        );
        arguments.extend([OsString::from("--body"), body.into()]);
        arguments
    }

    /// Runs `remote actions COMMAND` (`more` after its flags) with the
    /// `--body` file `body` against a server answering the instance read of
    /// `instance`, then `answer`: the run and what the server saw.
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

    /// Runs `remote actions COMMAND` with the `--body` file `body` at an
    /// endpoint never reached: the refusals before any connection.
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

    /// The shared action's text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"act_1\"\n\
        resource_server_id: \"rsrv_1\"\n\
        action_name: \"invoices.read\\\"\\u{e9}\"\n\
        required_scopes: [\"write:all\",\"read\",\"read\"]\n\
        accepted_profiles: [\"human_cli\",\"wif\",\"human_cli\"]\n\
        required_resource_dimensions: [\"tenant\",\"region\",\"tenant\"]\n\
        live_check_required: true\n\
        stream_capable: true\n\
        max_stream_duration_seconds: 3600\n\
        max_session_lease_seconds: 7\n\
        status: \"enabled\"\n\
        revision: 1\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the file as given to the resource
    // server's actions; an update not a `PATCH` of `--action`, its revision
    // not appended; the applied action printed in another form, `--json`
    // ignored; an update that disables not sent as a full update, or its
    // answer refused.
    #[test]
    fn each_action_write_sends_its_body_and_prints_its_answer() {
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
            "POST /admin/v1/resource-servers/rsrv_1/actions HTTP/1.1\r\n",
            CREATE,
        );

        let (printed, seen) = run("update", &["--json"], updated());
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&at_2()).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected, "{printed:?}");
        sent(
            &seen,
            &format!("PATCH {ONE} HTTP/1.1\r\n"),
            &with_revision(UPDATE),
        );

        let disabling = UPDATE.replace(r#""enabled""#, r#""disabled""#);
        let disabled = at_2().replace(r#""enabled""#, r#""disabled""#);
        let (printed, seen) = run_at(
            "update",
            &[],
            &disabling,
            INSTANCE,
            response("200 OK", &applied(&disabled)),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed
                .stdout
                .ends_with("status: \"disabled\"\nrevision: 2\nresult: applied\n"),
            "{printed:?}"
        );
        sent(
            &seen,
            &format!("PATCH {ONE} HTTP/1.1\r\n"),
            &with_revision(&disabling),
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
                "remote actions create: --body: the file names a member twice in one object"
            )
        );
        assert_eq!(
            refused("update", b"[]"),
            failed(
                1,
                "remote actions update: --body: the file is not one JSON object"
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
                        "skyoauth-operator: remote actions {command}: --body: the file names \
                         {member}: take it out of the file\n{HINT}"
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
                "remote actions update: --body: with the members its flags add, the body is \
                 larger than 65536 bytes"
            )
        );
    }

    /// The reconcile of a 202 to any action write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every action write at \
                           once), so its outcome is unknown. Do not run this command again now: \
                           read the resource server's actions with remote actions list (the \
                           same --resource-server, every page) and the instance's open \
                           operations with remote operations list --json (every page), and get \
                           independent confirmation outside this command (from the instance's \
                           other operators and approvers) of what was applied or queued before \
                           any retry.";

    // Mutants: a 202 to any action write, whole or failed after its status
    // line, printed as pending or applied, or given no reconcile, or a
    // tenant assignment write's.
    #[test]
    fn a_202_is_exit_5() {
        let queued = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_binding_enable")
        );
        let whole = response("202 Accepted", &queued);
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for command in ["create", "update"] {
            for answer in [whole.clone(), cut.clone()] {
                let (printed, seen) = run(command, &[], answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "remote actions {command}: the write was sent, but it was answered \
                             with a pending (202) status, which the service never answers for \
                             this write\n{PENDING}"
                        )
                    ),
                    "{command}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }

    const CONFLICT: &str = "an action of this action_name exists on the resource server \
                            already, enabled or not (if an earlier create may have committed, \
                            find it by its action_name in every page of remote actions list --json), or \
                            required_resource_dimensions names a dimension that version 1 of \
                            the resource server's constraint_versions does not define (remote \
                            resource-servers get --json)";
    const UNDEFINED: &str = "required_resource_dimensions names a dimension that version 1 of \
                             the resource server's constraint_versions does not define (remote \
                             resource-servers get --json)";
    const STALE: &str = "if an earlier attempt of this write may have committed, read the \
                         action and compare its revision and values before writing again \
                         (remote actions get)";

    // Mutants: a refusal printed without its hint, or with another's (a
    // tenant assignment write's among them); a hint on a refusal that has
    // none (`not_found`, `forbidden`, `invalid_request`); a refusal taken as
    // exit 5 or 6; another instance written to.
    #[test]
    fn each_refusal_of_an_action_write_has_its_exit_and_hint() {
        for (command, (status, code), hint) in [
            ("create", ("409 Conflict", "conflict"), Some(CONFLICT)),
            ("update", ("409 Conflict", "stale_revision"), Some(STALE)),
            ("update", ("409 Conflict", "conflict"), Some(UNDEFINED)),
            ("create", ("400 Bad Request", "invalid_request"), None),
            ("update", ("400 Bad Request", "invalid_request"), None),
            ("create", ("404 Not Found", "not_found"), None),
            ("update", ("404 Not Found", "not_found"), None),
            ("update", ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(command, &[], error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("remote actions {command}: refused by the server: {code}{line}")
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
                "remote actions create: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The end of an update's reconcile, an update that disables included.
    const UPDATE_RECONCILE: &str = "Then read the action with remote actions get --json (the same \
                                    --resource-server and --action): its revision still \
                                    --expected-revision means the update was not applied and may \
                                    be run again; below it, --expected-revision was too high, so \
                                    the update was not applied (the service refuses it, \
                                    stale_revision), but do not simply run it again: check that \
                                    --resource-server and --action name the action intended, \
                                    review its current state and write afresh at its actual \
                                    revision; past it, compare its required_scopes, \
                                    accepted_profiles, required_resource_dimensions, \
                                    live_check_required, stream_capable, \
                                    max_stream_duration_seconds, max_session_lease_seconds and \
                                    status with the body sent, each as a JSON value: all eight \
                                    equal, it holds what was sent (this write or another \
                                    committed it): do not run it again; any \
                                    differing, another write intervened: review before writing. \
                                    An update is never gated: no pending operation is from it, \
                                    and a repeat of an applied update is refused \
                                    (stale_revision), so this read is enough.\n";

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's (a tenant assignment's among them); a create's
    // reconcile not by its action_name within the resource server; an
    // update's reconcile comparing fewer than the eight members it
    // replaces, or naming a read without --json, or without the case of a
    // stored revision below --expected-revision (the write refused, its
    // answer lost: written afresh, never simply run again); an update that
    // disables reconciled otherwise; the settle wait dropped; an
    // operations list or a widening clause added; an answer of another
    // action, resource server or state taken, or with other lists than
    // sent.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (90 s at";
        let disabling = UPDATE.replace(r#""enabled""#, r#""disabled""#);
        for (command, body, end) in [
            (
                "create",
                CREATE,
                "Then find the action by this body's action_name in remote actions list --json \
                 (the same --resource-server), every page, comparing each action_name with the \
                 body's as a JSON value (the default output's escapes are not JSON): an \
                 action_name is unique on its resource server and never changes, so an action \
                 of that name means a create committed (this one or another write's; its other \
                 values may have changed since): do not run it again; none means no create of it \
                 committed, and it may be run again. A create is never gated: no pending \
                 operation is from it.\n",
            ),
            ("update", UPDATE, UPDATE_RECONCILE),
            ("update", disabling.as_str(), UPDATE_RECONCILE),
        ] {
            let (printed, _) = run_at(command, &[], body, INSTANCE, server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed
                    .stderr
                    .starts_with(&format!("skyoauth-operator: remote actions {command}: ")),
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
            for value in ["invoices", "rsrv_1", "act_1", "write:all", "region"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        let object = shared("action");
        let at_2_of = |object: &str| object.replace(r#""revision":1"#, r#""revision":2"#);
        let scopes = r#""required_scopes":["write:all","read","read"]"#;
        let deduplicated = object.replace(scopes, r#""required_scopes":["write:all","read"]"#);
        assert_ne!(deduplicated, object);
        let dimensions = r#""required_resource_dimensions":["tenant","region","tenant"]"#;
        let reordered = object.replace(
            dimensions,
            r#""required_resource_dimensions":["region","tenant","tenant"]"#,
        );
        assert_ne!(reordered, object);
        let unchecked = object.replace(
            r#""live_check_required":true"#,
            r#""live_check_required":false"#,
        );
        assert_ne!(unchecked, object);
        // Each stream setting another than sent, within its range.
        let unstreamed = object.replace(r#""stream_capable":true"#, r#""stream_capable":false"#);
        assert_ne!(unstreamed, object);
        let unbounded = object.replace(
            r#""max_stream_duration_seconds":3600"#,
            r#""max_stream_duration_seconds":null"#,
        );
        assert_ne!(unbounded, object);
        let leased = object.replace(
            r#""max_session_lease_seconds":7"#,
            r#""max_session_lease_seconds":15"#,
        );
        assert_ne!(leased, object);
        for (command, answer) in [
            ("create", response("201 Created", &applied(&unstreamed))),
            ("create", response("201 Created", &applied(&unbounded))),
            ("create", response("201 Created", &applied(&leased))),
            (
                "update",
                response("200 OK", &applied(&at_2_of(&unstreamed))),
            ),
            ("update", response("200 OK", &applied(&at_2_of(&unbounded)))),
            ("update", response("200 OK", &applied(&at_2_of(&leased)))),
            ("create", response("200 OK", &applied(&object))),
            (
                "create",
                response(
                    "201 Created",
                    &applied(&object.replace("invoices.read", "invoices.list")),
                ),
            ),
            (
                "create",
                response(
                    "201 Created",
                    &applied(&object.replace(r#""rsrv_1""#, r#""rsrv_2""#)),
                ),
            ),
            ("create", response("201 Created", &applied(&deduplicated))),
            ("create", response("201 Created", &applied(&unchecked))),
            ("update", response("200 OK", &applied(&at_2_of(&reordered)))),
            ("update", response("200 OK", &applied(&at_2_of(&unchecked)))),
            ("update", response("200 OK", &applied(&object))),
            (
                "update",
                response(
                    "200 OK",
                    &applied(&at_2_of(&object).replace("act_1", "act_2")),
                ),
            ),
            (
                "update",
                response(
                    "200 OK",
                    &applied(&at_2_of(&object).replace(r#""enabled""#, r#""disabled""#)),
                ),
            ),
        ] {
            let (printed, _) = run(command, &[], answer);
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote actions {command}: the write was sent, but its \
                     response is not of the route's shape\nReconcile first: "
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
                              server's actions with remote actions list (the same \
                              --resource-server, every page) and the instance's open operations \
                              with remote operations list --json (every page), and get \
                              independent confirmation outside this command (from the \
                              instance's other operators and approvers) of what was applied or \
                              queued before any retry.";

    // Mutants: a create or full update whose body the service refuses (a
    // member missing, the stream settings among them, `action_name` on an
    // update, the status alone, a value the database refuses, a stream
    // setting's range or its `stream_capable` rule among them) not sent as
    // given, or its refusal (400,
    // or a 404 or 409 answered first) not exit 1; a 2xx (success) to it
    // printed as applied, or given another write's reconcile.
    #[test]
    fn a_success_to_a_body_the_service_refuses_is_exit_5() {
        let without_scopes =
            CREATE.replace(r#""required_scopes":["write:all","read","read"],"#, "");
        let status_alone = r#"{"status":"disabled"}"#;
        let with_name = UPDATE.replacen('{', r#"{"action_name":"invoices.read","#, 1);
        let spaced_name = CREATE.replace(r#""invoices.read\"é""#, r#""invoices read""#);
        let spaced_scope = UPDATE.replace(r#"["write:all","read","read"]"#, r#"["a b"]"#);
        // The stream settings the table refuses: a lease or a duration out
        // of range, a duration without `stream_capable`; and the settings
        // left out, as before them.
        let lease = r#""max_session_lease_seconds":7"#;
        let long_lease = CREATE.replace(lease, r#""max_session_lease_seconds":16"#);
        let no_lease = UPDATE.replace(lease, r#""max_session_lease_seconds":0"#);
        let long_stream = CREATE.replace(":3600,", ":3601,");
        let unstreamed = UPDATE.replace(r#""stream_capable":true"#, r#""stream_capable":false"#);
        let without_stream = UPDATE.replace(
            r#""stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7,"#,
            "",
        );
        for (command, body, answer) in [
            ("create", without_scopes.as_str(), created()),
            ("update", status_alone, updated()),
            ("update", with_name.as_str(), updated()),
            ("create", spaced_name.as_str(), created()),
            ("update", spaced_scope.as_str(), updated()),
            ("update", status_alone, response("202 Accepted", "{}")),
            ("create", long_lease.as_str(), created()),
            ("update", no_lease.as_str(), updated()),
            ("create", long_stream.as_str(), created()),
            ("update", unstreamed.as_str(), updated()),
            ("update", without_stream.as_str(), updated()),
        ] {
            assert_ne!(body, CREATE);
            assert_ne!(body, UPDATE);
            let (printed, seen) = run_at(command, &[], body, INSTANCE, answer);
            assert_eq!(
                printed,
                failed(
                    5,
                    &format!(
                        "remote actions {command}: the write was sent, but it was answered with \
                         a 2xx (success) status although its body lacks a member the service \
                         requires, or holds one in a form it refuses or one it does not take, \
                         which the service never accepts\n{UNACCEPTED}"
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
                    &format!("remote actions {command}: refused by the server: invalid_request")
                ),
                "{command} {body}"
            );
            let (start, sent_body) = if command == "create" {
                (
                    "POST /admin/v1/resource-servers/rsrv_1/actions HTTP/1.1\r\n".to_owned(),
                    body.to_owned(),
                )
            } else {
                (format!("PATCH {ONE} HTTP/1.1\r\n"), with_revision(body))
            };
            sent(&seen, &start, &sent_body);
        }
        // A missing resource server or a stale revision is answered before
        // a value the table refuses: that refusal is the answer, exit 1.
        for (command, body, status, code) in [
            ("create", spaced_name.as_str(), "404 Not Found", "not_found"),
            (
                "update",
                spaced_scope.as_str(),
                "409 Conflict",
                "stale_revision",
            ),
        ] {
            let (printed, _) = run_at(command, &[], body, INSTANCE, error(status, code));
            assert_eq!(printed.code, 1, "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote actions {command}: refused by the server: {code}"
                )),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("Reconcile"), "{printed:?}");
        }
    }

    /// The reconcile of another unknown outcome of a body the service
    /// refuses.
    const REFUSED_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                                requires, or holds one in a form it refuses or one it does not \
                                take; the service cannot apply such a body as sent, so check and \
                                correct the body before writing again.\n";

    // Mutants: a create (its action_name missing) or a full update (its
    // required_scopes missing, or the status alone), or one whose value the
    // database refuses (a scope or an action_name with a space, an
    // action_name over 2048 bytes, an empty dimension), whose body the
    // service refuses, its answer lost before its first byte, given the
    // reconcile of a write the service may have applied (a create's by the
    // action_name it lacks or holds), or the 2xx contradiction's text, or another
    // exit than 5, or its transport error dropped; a body the service takes
    // given that hint.
    #[test]
    fn a_lost_answer_to_a_body_the_service_refuses_asks_for_the_body() {
        let without_name = CREATE.replace(r#""action_name":"invoices.read\"é","#, "");
        let without_scopes =
            UPDATE.replace(r#""required_scopes":["write:all","read","read"],"#, "");
        // Bodies of the route's shape whose values the database refuses.
        let spaced_scope =
            CREATE.replace(r#"["write:all","read","read"]"#, r#"["write:all","a b"]"#);
        let spaced_name = CREATE.replace(r#""invoices.read\"é""#, r#""invoices read""#);
        let long_name = CREATE.replace(
            r#""invoices.read\"é""#,
            &format!(r#""{}""#, "a".repeat(2049)),
        );
        let empty_dimension = UPDATE.replace(r#"["tenant","region","tenant"]"#, r#"["tenant",""]"#);
        for (command, body) in [
            ("create", without_name.as_str()),
            ("update", without_scopes.as_str()),
            ("update", r#"{"status":"disabled"}"#),
            ("create", spaced_scope.as_str()),
            ("create", spaced_name.as_str()),
            ("create", long_name.as_str()),
            ("update", empty_dimension.as_str()),
        ] {
            // A create's file without its action_name is the update's.
            assert_ne!(body, if command == "create" { CREATE } else { UPDATE });
            let (printed, seen) = run_at(command, &[], body, INSTANCE, Vec::new());
            assert_eq!(seen.requests.len(), 2, "{command}");
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote actions {command}: the write was sent, but the \
                     connection ended before its response was complete\n"
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(REFUSED_BODY), "{printed:?}");
            for absent in ["2xx", "action_name", "remote actions list"] {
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

    /// The line after an answered action write's output that cannot be
    /// written.
    const ANSWERED: &str = "the server answered the action write, but its output cannot be \
                            written: read the resource server's actions (remote actions list or \
                            get) before writing again\n";

    // Mutants: an action write the server answered whose output cannot be
    // written not exit 3, or without the line that says what to read (or
    // with a tenant assignment write's).
    #[test]
    fn an_action_write_whose_output_is_read_only_is_exit_3() {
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
