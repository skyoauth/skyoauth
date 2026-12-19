//! The role binding writes (docs/proposals/operator-cli-remote.md, S9b PR
//! 5b: `remote operator-roles create`, `enable` and `disable`), run as a
//! process.
//!
//! Portable: their usage errors (exit 2, before any file is read): each
//! write's required flags, `--role` of the five stored names exactly, each
//! ID a path value (UTF-8), `--expected-revision` from 1, the switch
//! `--acknowledge-widening` for a create and an enable only, a flag of
//! another command refused, the write class's waits; and the help. Unix:
//! against `exchange`'s in-process TLS server, each write's exact body (a
//! create's scope `null` without `--tenant`), the applied binding and
//! `result: applied`, the pending operation; a 2xx to an unacknowledged
//! create or enable, or a 202 to a disable, exit 5; each refusal's hint;
//! each unknown outcome's reconcile; exit 3 when the output cannot be
//! written. Every run is checked as `super::remote::remote` checks one.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// A create's flags that make it parse.
const CREATE: [&str; 4] = ["--operator", "adm_1", "--role", "security_admin"];

/// An enable's or a disable's flags that make it parse.
const STATUS: [&str; 4] = ["--binding", "arb_2", "--expected-revision", "4"];

/// `remote operator-roles COMMAND` with CONN at `endpoint` and the files
/// `ca`, `cert` and `key`, then `more`.
fn roles<S: AsRef<std::ffi::OsStr>>(
    command: &str,
    endpoint: &str,
    files: [&OsString; 3],
    more: &[S],
) -> Vec<OsString> {
    let mut arguments: Vec<OsString> =
        ["remote", "operator-roles", command, "--endpoint", endpoint]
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

/// [`roles`] at [`ENDPOINT`] with files that do not exist.
fn unread<S: AsRef<std::ffi::OsStr>>(command: &str, more: &[S]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    roles(command, ENDPOINT, [&none, &none, &none], more)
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
                "skyoauth-operator: remote operator-roles {command} needs a Unix system: the \
                 first release is Linux only\n{HINT}"
            ),
        }
    }
}

/// `flags` without the flag `flag` and its value.
fn without<'a>(flags: &[&'a str], flag: &str) -> Vec<&'a str> {
    flags
        .chunks(2)
        .filter(|pair| pair[0] != flag)
        .flatten()
        .copied()
        .collect()
}

const REFUSED_ID: &str = "is refused: not 1 to 128 bytes of 0-9, a-z, _ and -";

// Mutants: a required flag made optional, or `--tenant` made required; a
// role other than the five stored names taken (another case, a dash, a
// space); an ID not checked as a path value; the `--flag=VALUE` form
// refused; `--acknowledge-widening` refused by a create or an enable, or
// taken by a disable; a flag of another command taken (`--binding` on a
// create, `--operator`, `--role` or `--tenant` on an enable or a disable);
// `--expected-revision 0` taken, or 1 refused; the waits of another class.
#[test]
fn each_role_binding_write_takes_its_own_flags() {
    assert_eq!(remote(&unread("create", &CREATE), &[]), parsed("create"));
    let mut scoped = CREATE.to_vec();
    scoped.extend(["--tenant", "ten_a"]);
    assert_eq!(remote(&unread("create", &scoped), &[]), parsed("create"));
    for command in ["enable", "disable"] {
        assert_eq!(remote(&unread(command, &STATUS), &[]), parsed(command));
    }
    let ack = "--acknowledge-widening";
    for command in ["create", "enable"] {
        let mut more = if command == "create" {
            CREATE.to_vec()
        } else {
            STATUS.to_vec()
        };
        more.push(ack);
        assert_eq!(remote(&unread(command, &more), &[]), parsed(command));
        more.push(ack);
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage("--acknowledge-widening is given more than once")
        );
    }
    let mut more = STATUS.to_vec();
    more.push(ack);
    assert_eq!(
        remote(&unread("disable", &more), &[]),
        usage("remote operator-roles disable has no flag --acknowledge-widening")
    );
    for flag in ["--operator", "--role"] {
        assert_eq!(
            remote(&unread("create", &without(&CREATE, flag)), &[]),
            usage(&format!("{flag} is required")),
            "{flag}"
        );
    }
    for (index, flag) in [(1, "--operator"), (5, "--tenant")] {
        for value in ["Adm_1", "adm/1", "\u{e9}", "a.b"] {
            let mut more = scoped.clone();
            more[index] = value;
            assert_eq!(
                remote(&unread("create", &more), &[]),
                usage(&format!("{flag} {REFUSED_ID}")),
                "{flag} {value:?}"
            );
        }
    }
    for command in ["enable", "disable"] {
        for flag in ["--binding", "--expected-revision"] {
            assert_eq!(
                remote(&unread(command, &without(&STATUS, flag)), &[]),
                usage(&format!("{flag} is required")),
                "{command} {flag}"
            );
        }
        let mut more = STATUS.to_vec();
        more[3] = "0";
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(
                "--expected-revision must be at least 1 for an update, enable or disable: a \
                 stored object starts at revision 1"
            )
        );
        more[3] = "1";
        assert_eq!(remote(&unread(command, &more), &[]), parsed(command));
        more[1] = "Arb_2";
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(&format!("--binding {REFUSED_ID}"))
        );
    }
    for role in [
        "security_admin",
        "trust_admin",
        "client_admin",
        "provider_admin",
        "auditor",
    ] {
        let flags = ["--operator=adm_1", &format!("--role={role}"), "--tenant=t"];
        assert_eq!(remote(&unread("create", &flags), &[]), parsed("create"));
    }
    for role in [
        "Auditor",
        "security-admin",
        "auditor ",
        "admin",
        "owner",
        "AUDITOR",
    ] {
        let mut more = CREATE.to_vec();
        more[3] = role;
        assert_eq!(
            remote(&unread("create", &more), &[]),
            usage(
                "--role must be security_admin, trust_admin, client_admin, provider_admin or \
                 auditor"
            ),
            "{role:?}"
        );
    }
    for (command, own, flag) in [
        ("create", &CREATE[..], "--binding"),
        ("create", &CREATE, "--expected-revision"),
        ("create", &CREATE, "--status"),
        ("create", &CREATE, "--after"),
        ("enable", &STATUS, "--operator"),
        ("enable", &STATUS, "--tenant"),
        ("disable", &STATUS, "--role"),
        ("disable", &STATUS, "--tenant"),
    ] {
        let mut more = own.to_vec();
        more.extend([flag, "x"]);
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(&format!(
                "remote operator-roles {command} has no flag {flag}"
            )),
            "{command} {flag}"
        );
    }
    for flag in ["--total-wait", "--idle-wait"] {
        let mut more = STATUS.to_vec();
        more.extend([flag, "50"]);
        assert_eq!(
            remote(&unread("enable", &more), &[]),
            usage(&format!(
                "{flag} is out of range: 51 to 1000000000 seconds for this command"
            )),
            "{flag}"
        );
        more[5] = "51";
        assert_eq!(remote(&unread("enable", &more), &[]), parsed("enable"));
    }
}

// Mutant: the commands' lines or their paragraph dropped from the help.
#[test]
fn the_help_shows_the_role_binding_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote operator-roles create CONN --operator ID\n      \
         --role ROLE [--tenant ID] [--acknowledge-widening]           (Unix only)",
        "skyoauth-operator remote operator-roles enable CONN --binding ID\n      \
         --expected-revision N [--acknowledge-widening]               (Unix only)",
        "skyoauth-operator remote operator-roles disable CONN --binding ID\n      \
         --expected-revision N                                        (Unix only)",
        "remote operator-roles create, enable and disable write the role bindings",
        "T --tenant, the binding's scope (not a route's tenant), or\nnull without it",
        "a create has no idempotency key, and a\nrepeated create may be refused (conflict, when \
         the gate applies it) or\nqueue another open operation (202, when it is pending), even \
         when the\nbinding exists",
        "for a role binding create or enable, the binding of the\noperation's plan",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "operator-roles", "create", "--help"],
        vec!["remote", "operator-roles", "enable", "-h"],
        vec![
            "remote",
            "operator-roles",
            "disable",
            "--binding",
            "arb_2",
            "--help",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs, os::unix::ffi::OsStringExt as _};

    use serde_json::Value;

    use super::{CREATE, INSTANCE, NONE, STATUS, roles};
    use crate::{
        cli::{
            Run,
            remote::{
                remote,
                unix::{Files, failed, shared, tls_fixture},
                usage,
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `role_binding_instance` (`arb_1`, the
    // instance's `security_admin` of `adm_1`, enabled at 1);
    // `role_binding_tenant` (`arb_2`, `trust_admin` of `ten_a`, disabled
    // at 4); `operation_binding_create`, a pending create of
    // `role_binding_instance`'s operator, role and scope;
    // `operation_binding_enable`, a pending enable of `arb_2` at 4.

    /// A binding of `adm_1` as the service writes it, `tenant` a JSON value.
    fn binding(id: &str, role: &str, tenant: &str, status: &str, revision: i64) -> String {
        format!(
            r#"{{"id":"{id}","admin_id":"adm_1","role":"{role}","tenant_id":{tenant},"status":"{status}","revision":{revision}}}"#
        )
    }

    /// [`binding`]'s text lines, then `result: applied`.
    fn binding_text(id: &str, role: &str, tenant: &str, status: &str, revision: i64) -> String {
        format!(
            "id: \"{id}\"\nadmin_id: \"adm_1\"\nrole: \"{role}\"\ntenant_id: {tenant}\nstatus: \
             \"{status}\"\nrevision: {revision}\nresult: applied\n"
        )
    }

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    /// The shared pending operation `name` as an answer, and its output.
    fn pending(name: &str) -> (String, String) {
        let operation = shared(name);
        let read: Value = serde_json::from_str(&operation).unwrap();
        let lines = format!(
            "result: pending, not applied: needs a distinct security_admin's approval\n\
             operation_id: {}\nrequest_digest: {}\nexpected_revision: {}\nexpires_at: {}\n",
            read["id"], read["request_digest"], read["expected_revision"], read["expires_at"]
        );
        (
            format!(r#"{{"result":"pending","operation":{operation}}}"#),
            lines,
        )
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// Runs `remote operator-roles COMMAND` with `more` after CONN against
    /// a server answering the instance read of `instance`, then `answer`:
    /// the run and what the server saw.
    fn run_at<S: AsRef<std::ffi::OsStr>>(
        command: &str,
        more: &[S],
        instance: &str,
        answer: Vec<u8>,
    ) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = roles(command, &host, [&paths[0], &paths[1], &paths[2]], more);
        let mut hidden = files.hidden.clone();
        hidden.push(host);
        if instance == INSTANCE {
            hidden.push(OTHER_INSTANCE.to_owned());
        }
        (remote(&arguments, &hidden), server.seen())
    }

    /// [`run_at`] of this instance: the create's flags (`adm_1` as the
    /// instance's `security_admin`) or the enable's or the disable's
    /// (`arb_2` at 4), then `more`.
    fn run(command: &str, more: &[&str], answer: Vec<u8>) -> (Run, Seen) {
        let own = if command == "create" { CREATE } else { STATUS };
        run_at(command, &[&own[..], more].concat()[..], INSTANCE, answer)
    }

    /// The request's start (method and path) and its body.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    const ACK: &[&str] = &["--acknowledge-widening"];

    // Mutants: a create's body not the flags' (the scope not `null` without
    // `--tenant`, or not `--tenant`'s; a member fixed; the acknowledgement
    // dropped or always added); an enable or a disable not a `PATCH` of
    // `--binding`, its status fixed; an applied binding printed in another
    // form, `--json` ignored; a pending answer printed as applied.
    #[test]
    fn each_role_binding_write_sends_its_body_and_prints_its_answer() {
        let (printed, seen) = run(
            "create",
            ACK,
            response("201 Created", &applied(&shared("role_binding_instance"))),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: binding_text("arb_1", "security_admin", "null", "enabled", 1),
                stderr: String::new(),
            }
        );
        sent(
            &seen,
            "POST /admin/v1/operator-roles HTTP/1.1\r\n",
            r#"{"admin_id":"adm_1","role":"security_admin","tenant_id":null,"acknowledge_widening":true}"#,
        );
        let created = binding("arb_9", "client_admin", r#""ten_a""#, "enabled", 1);
        let (printed, seen) = run_at(
            "create",
            &[
                "--tenant=ten_a",
                "--role=client_admin",
                "--operator=adm_1",
                "--acknowledge-widening",
                "--json",
            ],
            INSTANCE,
            response("201 Created", &applied(&created)),
        );
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&created).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected, "{printed:?}");
        sent(
            &seen,
            "POST /admin/v1/operator-roles HTTP/1.1\r\n",
            r#"{"admin_id":"adm_1","role":"client_admin","tenant_id":"ten_a","acknowledge_widening":true}"#,
        );

        let (answer, lines) = pending("operation_binding_create");
        let (printed, _) = run("create", ACK, response("202 Accepted", &answer));
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: lines,
                stderr: String::new(),
            }
        );

        let enabled = binding("arb_2", "trust_admin", r#""ten_a""#, "enabled", 5);
        let (printed, seen) = run("enable", ACK, response("200 OK", &applied(&enabled)));
        assert_eq!(
            printed.stdout,
            binding_text("arb_2", "trust_admin", "\"ten_a\"", "enabled", 5),
            "{printed:?}"
        );
        sent(
            &seen,
            "PATCH /admin/v1/operator-roles/arb_2 HTTP/1.1\r\n",
            r#"{"status":"enabled","expected_revision":4,"acknowledge_widening":true}"#,
        );
        let (answer, lines) = pending("operation_binding_enable");
        let (printed, _) = run("enable", ACK, response("202 Accepted", &answer));
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: lines,
                stderr: String::new(),
            }
        );
        // The shared tenant binding (`arb_2`, disabled at 4) as a disable's
        // answer at 3.
        let (printed, seen) = run_at(
            "disable",
            &["--binding", "arb_2", "--expected-revision", "3"],
            INSTANCE,
            response("200 OK", &applied(&shared("role_binding_tenant"))),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: binding_text("arb_2", "trust_admin", "\"ten_a\"", "disabled", 4),
                stderr: String::new(),
            }
        );
        sent(
            &seen,
            "PATCH /admin/v1/operator-roles/arb_2 HTTP/1.1\r\n",
            r#"{"status":"disabled","expected_revision":3}"#,
        );
    }

    /// The reconcile of a 2xx to an unacknowledged create or enable.
    const CONTRADICTED: &str = "Reconcile first: the service answered this write, sent without \
                                --acknowledge-widening, with a 2xx (success) status, which it \
                                never does (it refuses every unacknowledged role binding create \
                                and enable), so its outcome is unknown. Do not run this command \
                                again now: read the role bindings with remote operator-roles \
                                list (every page) and the instance's open operations with remote \
                                operations list --json (every page), and get independent \
                                confirmation outside this command (from the instance's other \
                                operators and approvers) of what was applied or queued before \
                                any retry.\n";

    /// The reconcile of a 202 to a disable.
    const DISABLE_PENDING: &str = "Reconcile first: the service answered this disable with a \
                                   pending (202) status, which it never does (it applies every \
                                   role binding disable at once), so its outcome is unknown. Do \
                                   not run this command again now: read the binding with remote \
                                   operator-roles get (the same --binding) and the instance's \
                                   open operations with remote operations list --json (every \
                                   page), and get independent confirmation outside this command \
                                   (from the instance's other operators and approvers) of what \
                                   was applied or queued before any retry.\n";

    // Mutants: a 2xx to a create (of either scope) or an enable sent
    // without `--acknowledge-widening`, whole or failed after its status
    // line, printed as applied or pending, or given another reconcile; a
    // 202 to a disable taken as pending, or its failure named after
    // --acknowledge-widening, which a disable does not take; an
    // acknowledged write taken as contradicted.
    #[test]
    fn a_contradicting_status_is_exit_5() {
        let created = response("201 Created", &applied(&shared("role_binding_instance")));
        let mut cut = created.clone();
        cut.truncate(cut.len() - 5);
        let queued = response("202 Accepted", &pending("operation_binding_create").0);
        for (command, more, answer) in [
            ("create", &[][..], created.clone()),
            ("create", &["--tenant", "ten_a"], created.clone()),
            ("create", &[], cut),
            ("create", &[], queued),
            (
                "enable",
                &[],
                response(
                    "200 OK",
                    &applied(&binding("arb_2", "trust_admin", r#""ten_a""#, "enabled", 5)),
                ),
            ),
        ] {
            let (printed, seen) = run(command, more, answer);
            assert_eq!(printed.code, 5, "{command} {more:?}: {printed:?}");
            assert!(printed.stdout.is_empty());
            assert_eq!(
                printed.stderr,
                format!(
                    "skyoauth-operator: remote operator-roles {command}: the write was sent, but \
                     it was answered with a 2xx (success) status without \
                     --acknowledge-widening, which the service never does\n{CONTRADICTED}"
                ),
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, _) = run(
            "disable",
            &[],
            response("202 Accepted", &pending("operation_binding_enable").0),
        );
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(printed.stdout.is_empty());
        // A disable takes no flag: its failure names none.
        assert_eq!(
            printed.stderr,
            format!(
                "skyoauth-operator: remote operator-roles disable: the write was sent, but it was \
                 answered with a pending (202) status, which the service never answers for this \
                 write\n{DISABLE_PENDING}"
            ),
        );
        let (printed, _) = run("create", ACK, created);
        assert_eq!(printed.code, 0, "{printed:?}");
    }

    const WIDENING: &str = "this write widens access: review it, then repeat with \
                            --acknowledge-widening";
    const STALE: &str = "if an earlier attempt of this write may have committed, read the \
                         binding and compare its revision and status before writing again \
                         (remote operator-roles get)";
    const CONFLICT: &str = "the operator holds this role in this scope already, enabled or not \
                            (a disabled binding is enabled, not created again); if an earlier \
                            create may have committed, find it by its operator, role and scope \
                            (remote operator-roles list)";
    const LAST_ADMIN: &str = "the write would leave no active instance security_admin, which the \
                              service refuses: give that role to another operator first";

    // Mutants: a refusal printed without its hint, or with another's (the
    // create's conflict hint to a disable, the disable's to a create); a
    // refusal taken as exit 5 or 6; another instance written to. Each
    // answer is one the service can give to the write it answers
    // (`service/src/admin/operator.rs`): no `widening_not_acknowledged` to
    // an acknowledged write or a disable (its gate refuses only an
    // unacknowledged create or enable), no `conflict` to an enable (its
    // checks refuse `not_found`, `tenant_disabled` or `stale_revision`), no
    // `stale_revision` to a create (it has no revision); and a create's
    // `invalid_request` and `tenant_disabled` answer the create of a role
    // in a scope it does not take and the create in a tenant, not the
    // instance `security_admin` of `CREATE`. So the widening hint's guards
    // and the conflict and stale hints' guards against those answers are
    // not driven here.
    #[test]
    fn each_refusal_of_a_role_binding_write_has_its_exit_and_hint() {
        let widening = ("422 Unprocessable Entity", "widening_not_acknowledged");
        let conflict = ("409 Conflict", "conflict");
        let stale = ("409 Conflict", "stale_revision");
        let missing = ("404 Not Found", "not_found");
        let invalid = ("400 Bad Request", "invalid_request");
        let tenant = ("409 Conflict", "tenant_disabled");
        for (command, more, (status, code), hint) in [
            ("create", &[][..], widening, Some(WIDENING)),
            ("enable", &[], widening, Some(WIDENING)),
            ("create", ACK, conflict, Some(CONFLICT)),
            ("disable", &[], conflict, Some(LAST_ADMIN)),
            ("enable", ACK, stale, Some(STALE)),
            ("disable", &[], stale, Some(STALE)),
            ("create", ACK, missing, None),
            ("enable", ACK, missing, None),
            ("disable", &[], missing, None),
            ("enable", ACK, tenant, None),
        ] {
            let (printed, seen) = run(command, more, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote operator-roles {command}: refused by the server: {code}{line}"
                    )
                ),
                "{command} {more:?} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        // `trust_admin` without `--tenant`, a scope the role does not take
        // (the service's scope check, 400); `trust_admin` of `ten_a`, a
        // tenant the service may find disabled (409).
        let unscoped = ["--operator", "adm_1", "--role", "trust_admin"];
        let scoped = [&unscoped[..], &["--tenant", "ten_a"]].concat();
        for (flags, (status, code)) in [(&unscoped[..], invalid), (&scoped[..], tenant)] {
            let (printed, seen) = run_at(
                "create",
                &[flags, ACK].concat()[..],
                INSTANCE,
                error(status, code),
            );
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("remote operator-roles create: refused by the server: {code}")
                ),
                "{flags:?} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, seen) = run_at(
            "create",
            &[&CREATE[..], ACK].concat()[..],
            OTHER_INSTANCE,
            response("201 Created", &applied(&shared("role_binding_instance"))),
        );
        assert_eq!(
            printed,
            failed(
                1,
                "remote operator-roles create: the server's instance_id is not \
                 --instance-id: this endpoint is not the expected installation, or \
                 --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    // Mutants: an unknown outcome without the reads that reconcile it; a
    // create or an enable without the flag sent to a wait or a read (it
    // did nothing); the list's `--json`, its `--tenant` (the instance's
    // operations have none), the conflict clause or the round-5 clause
    // dropped; the disable's stale clause dropped; an answer of another
    // binding, operator, role, scope, status or revision taken; a pending
    // plan's ID past 255 bytes, with a NUL or reserved, or a role of a scope
    // it never holds, taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        for (command, what) in [("create", "created"), ("enable", "enabled")] {
            let (printed, _) = run(command, &[], server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(
                printed.stderr.ends_with(&format!(
                    "\nWithout --acknowledge-widening the service refuses every role binding \
                     {command} before it writes anything, so nothing was {what} by this command \
                     and no operation is pending from it. If the {command} is intended, review \
                     it, then run it with --acknowledge-widening.\n"
                )),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("Reconcile first"), "{printed:?}");
        }
        let common = [
            "\nReconcile first: wait until the request has settled, at least the write's \
             request deadline (50 s at",
            "list the instance's open operations with remote operations list --json (without \
             --tenant), every page (follow next)",
            "is an equivalent proposal",
            "decode plan (a JSON string) into an object",
            ". If that cannot be established, do not run this command again.\n",
        ];
        let (printed, _) = run("create", ACK, server_error());
        for text in common.iter().chain(&[
            "a pending operator_role_binding_create whose plan holds --operator (as admin_id), \
             --role (as role) and --tenant (as tenant_id, null without --tenant) ",
            "Then find the binding by its operator, role and scope in remote operator-roles \
             list --json, every page",
            "A create has no idempotency key: a repeated create may be refused (conflict) or \
             queue another open operation (202), even when the binding exists, so find the \
             binding and the open operations first and do not run it again until the first \
             create's outcome is established.",
            "(a pending create leaves no binding)",
        ]) {
            assert!(printed.stderr.contains(text), "{text}: {printed:?}");
        }
        let (printed, _) = run("enable", ACK, server_error());
        for text in common.iter().chain(&[
            "a pending operator_role_binding_enable whose expected_revision is \
             --expected-revision and whose plan holds --binding (as binding_id) ",
            "read the binding with remote operator-roles get (the same --binding): its revision \
             still --expected-revision with no equivalent proposal means the enable had not \
             applied when read; past it and enabled",
            "(a pending enable leaves the revision unchanged)",
        ]) {
            assert!(printed.stderr.contains(text), "{text}: {printed:?}");
        }
        let (printed, _) = run("disable", &[], server_error());
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(
            printed.stderr.ends_with(
                "read the binding with remote operator-roles get (the same --binding): its \
                 revision still --expected-revision means the write was not applied and may be \
                 run again; past it and disabled, the binding is disabled (by this write or by \
                 another): do not run it again; past it and not disabled, another write \
                 intervened: review before writing. A disable is never gated: no pending \
                 operation is from it, and a repeat of an applied disable is refused \
                 (stale_revision), so this read is enough.\n"
            ),
            "{printed:?}"
        );
        let tenant = r#""ten_a""#;
        // A shared pending operation whose plan has `from` replaced.
        let queued = |name: &str, from: &str, to: &str| {
            let operation = shared(name).replace(from, to);
            response(
                "202 Accepted",
                &format!(r#"{{"result":"pending","operation":{operation}}}"#),
            )
        };
        let over = "i".repeat(256);
        let nul = r"id\\u0000";
        for (command, answer) in [
            (
                "create",
                response(
                    "201 Created",
                    &applied(&binding("arb_9", "security_admin", "null", "enabled", 2)),
                ),
            ),
            (
                "create",
                response(
                    "201 Created",
                    &applied(&binding("arb_9", "security_admin", tenant, "enabled", 1)),
                ),
            ),
            (
                "create",
                response(
                    "201 Created",
                    &applied(&binding("arb_9", "auditor", "null", "enabled", 1)),
                ),
            ),
            (
                "create",
                response("200 OK", &applied(&shared("role_binding_instance"))),
            ),
            (
                "enable",
                response(
                    "200 OK",
                    &applied(&binding("arb_3", "trust_admin", tenant, "enabled", 5)),
                ),
            ),
            (
                "enable",
                response(
                    "200 OK",
                    &applied(&binding("arb_2", "trust_admin", tenant, "disabled", 5)),
                ),
            ),
            (
                "enable",
                response("202 Accepted", &pending("operation_binding_create").0),
            ),
            ("create", queued("operation_binding_create", "arb_1", &over)),
            ("create", queued("operation_binding_create", "crd_3", nul)),
            ("enable", queued("operation_binding_enable", "crd_3", &over)),
            ("enable", queued("operation_binding_enable", "ten_a", nul)),
            (
                "enable",
                queued("operation_binding_enable", "adm_1", "deployment_operator"),
            ),
            (
                "enable",
                queued("operation_binding_enable", "trust_admin", "security_admin"),
            ),
            (
                "disable",
                response(
                    "200 OK",
                    &applied(&binding("arb_2", "trust_admin", tenant, "disabled", 6)),
                ),
            ),
        ] {
            let more: &[&str] = if command == "disable" { &[] } else { ACK };
            let (printed, _) = run(command, more, answer);
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote operator-roles {command}: the write was sent, \
                     but its response is not of the route's shape\nReconcile first: "
                )),
                "{printed:?}"
            );
        }
        // A tenant's security_admin, sent and echoed, is no plan the service
        // queues.
        let (printed, _) = run(
            "create",
            &["--acknowledge-widening", "--tenant", "ten_a"],
            queued(
                "operation_binding_create",
                r#"\"tenant_id\":null"#,
                r#"\"tenant_id\":\"ten_a\""#,
            ),
        );
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(
            printed
                .stderr
                .contains("but its response is not of the route's shape\nReconcile first: "),
            "{printed:?}"
        );
    }

    // Mutant: an ID that is not UTF-8 taken, or refused after a file was
    // read.
    #[test]
    fn an_id_that_is_not_utf8_is_refused_before_any_file_is_read() {
        let none = OsString::from(NONE);
        for (index, flag) in [(1, "--operator"), (5, "--tenant")] {
            let mut more: Vec<OsString> = CREATE.iter().map(OsString::from).collect();
            more.extend(["--tenant", "ten_a"].map(OsString::from));
            more[index] = OsString::from_vec(b"adm_\xff".to_vec());
            let arguments = roles("create", super::ENDPOINT, [&none, &none, &none], &more[..]);
            assert_eq!(
                remote(&arguments, &[]),
                usage(&format!("{flag} is not UTF-8"))
            );
        }
    }

    /// The line after an answered write's output that cannot be written.
    const ANSWERED: &str = "the server answered the role binding write, but its output cannot \
                            be written: list the instance's open operations (remote operations \
                            list) and read the role bindings (remote operator-roles list or \
                            get) before writing again\n";

    // Mutants: a write the server answered whose output cannot be written
    // not exit 3, or without the line that says what to read.
    #[test]
    fn a_role_binding_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let read_only = files.ca.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(INSTANCE),
                response(
                    "200 OK",
                    &applied(&binding(
                        "arb_2",
                        "trust_admin",
                        r#""ten_a""#,
                        "disabled",
                        5,
                    )),
                ),
            ]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = roles(
            "disable",
            &host,
            [&paths[0], &paths[1], &paths[2]],
            &STATUS[..],
        );
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(&arguments)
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
