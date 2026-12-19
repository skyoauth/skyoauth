//! The operator and credential narrowings
//! (docs/proposals/operator-cli-remote.md, S9b PR 5c: `remote operators
//! disable` and `remote credentials revoke`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read): each
//! write's required flags, each ID a path value, no switch of their own
//! (no `--acknowledge-widening`), a flag of another command refused, the
//! write class's waits; and the help. Unix: against `exchange`'s
//! in-process TLS server, each write's exact body, the applied row and
//! `result: applied` (`--json` too); a 202 exit 5; each refusal's hint;
//! each unknown outcome's reconcile; exit 3 when the output cannot be
//! written. Every run is checked as `super::remote::remote` checks one.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// A disable's flags that make it parse.
const DISABLE: [&str; 2] = ["--operator", "adm_1"];

/// A revocation's flags that make it parse.
const REVOKE: [&str; 4] = ["--operator", "adm_1", "--credential", "crd_1"];

/// `remote FAMILY COMMAND` (`operators disable` or `credentials revoke`)
/// with CONN at `endpoint` and the files `ca`, `cert` and `key`, then
/// `more`.
fn narrowing<S: AsRef<std::ffi::OsStr>>(
    command: &str,
    endpoint: &str,
    files: [&OsString; 3],
    more: &[S],
) -> Vec<OsString> {
    let family = if command == "disable" {
        "operators"
    } else {
        "credentials"
    };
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

/// [`narrowing`] at [`ENDPOINT`] with files that do not exist.
fn unread<S: AsRef<std::ffi::OsStr>>(command: &str, more: &[S]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    narrowing(command, ENDPOINT, [&none, &none, &none], more)
}

/// The command's name as messages give it.
fn name(command: &str) -> &'static str {
    if command == "disable" {
        "remote operators disable"
    } else {
        "remote credentials revoke"
    }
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
                "skyoauth-operator: {} needs a Unix system: the first release is Linux \
                 only\n{HINT}",
                name(command)
            ),
        }
    }
}

const REFUSED_ID: &str = "is refused: not 1 to 128 bytes of 0-9, a-z, _ and -";

// Mutants: a required flag made optional; an ID not checked as a path
// value; the `--flag=VALUE` form refused; `--acknowledge-widening` or
// another write's flag taken (`--binding`, `--expected-revision`,
// `--status`; `--credential` on a disable; `--tenant` on either); the
// waits of another class.
#[test]
fn each_narrowing_takes_its_own_flags() {
    assert_eq!(remote(&unread("disable", &DISABLE), &[]), parsed("disable"));
    assert_eq!(remote(&unread("revoke", &REVOKE), &[]), parsed("revoke"));
    assert_eq!(
        remote(
            &unread("revoke", &["--credential=crd_1", "--operator=adm_1"]),
            &[]
        ),
        parsed("revoke")
    );
    assert_eq!(
        remote(&unread("disable", &[] as &[&str]), &[]),
        usage("--operator is required")
    );
    for (flags, missing) in [(&REVOKE[2..], "--operator"), (&REVOKE[..2], "--credential")] {
        assert_eq!(
            remote(&unread("revoke", flags), &[]),
            usage(&format!("{missing} is required"))
        );
    }
    for (command, index, flag) in [
        ("disable", 1, "--operator"),
        ("revoke", 1, "--operator"),
        ("revoke", 3, "--credential"),
    ] {
        let own: &[&str] = if command == "disable" {
            &DISABLE
        } else {
            &REVOKE
        };
        for value in ["Adm_1", "adm/1", "\u{e9}", "a.b"] {
            let mut more = own.to_vec();
            more[index] = value;
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!("{flag} {REFUSED_ID}")),
                "{command} {flag} {value:?}"
            );
        }
    }
    for (command, own, flag) in [
        ("disable", &DISABLE[..], "--acknowledge-widening"),
        ("revoke", &REVOKE[..], "--acknowledge-widening"),
    ] {
        let mut more = own.to_vec();
        more.push(flag);
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(&format!("{} has no flag {flag}", name(command))),
            "{command}"
        );
    }
    for (command, own, flag) in [
        ("disable", &DISABLE[..], "--credential"),
        ("disable", &DISABLE, "--expected-revision"),
        ("disable", &DISABLE, "--status"),
        ("disable", &DISABLE, "--after"),
        ("disable", &DISABLE, "--binding"),
        ("disable", &DISABLE, "--tenant"),
        ("revoke", &REVOKE, "--binding"),
        ("revoke", &REVOKE, "--expected-revision"),
        ("revoke", &REVOKE, "--tenant"),
    ] {
        let mut more = own.to_vec();
        more.extend([flag, "x"]);
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(&format!("{} has no flag {flag}", name(command))),
            "{command} {flag}"
        );
    }
    for flag in ["--total-wait", "--idle-wait"] {
        let mut more = REVOKE.to_vec();
        more.extend([flag, "50"]);
        assert_eq!(
            remote(&unread("revoke", &more), &[]),
            usage(&format!(
                "{flag} is out of range: 51 to 1000000000 seconds for this command"
            )),
            "{flag}"
        );
        more[5] = "51";
        assert_eq!(remote(&unread("revoke", &more), &[]), parsed("revoke"));
    }
    // Neither family has the other's narrowing.
    for (family, command) in [("operators", "revoke"), ("credentials", "disable")] {
        assert_eq!(
            remote(&["remote", family, command], &[]),
            usage(&format!("unknown remote {family} command (argument 3)"))
        );
    }
}

// Mutant: the commands' lines or their paragraph dropped from the help.
#[test]
fn the_help_shows_the_narrowings() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote operators disable CONN --operator ID    (Unix only)",
        "skyoauth-operator remote credentials revoke CONN --operator ID\n      \
         --credential ID                                              (Unix only)",
        "remote operators disable and remote credentials revoke narrow: each sends\nexactly \
         {\"status\":\"disabled\"} (PATCH)",
        "A 202, whole or\nfailed after its status line, contradicts the service: exit 5.",
        "an operator disable or a credential revocation: applied)",
        "If\n--operator is the operator of the --cert credential, or --credential is\nthat \
         credential, this CONN is refused (unauthenticated) once the write\napplied, a repeat \
         too (not stale_revision): read with another instance\nsecurity_admin's CONN; that \
         refusal itself shows the credential is no\nlonger usable, as an applied write leaves \
         it.\n",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "operators", "disable", "--help"],
        vec!["remote", "credentials", "revoke", "-h"],
        vec![
            "remote",
            "credentials",
            "revoke",
            "--operator",
            "adm_1",
            "--help",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs};

    use serde_json::Value;

    use super::{DISABLE, INSTANCE, REVOKE, name, narrowing};
    use crate::{
        cli::{
            Run,
            remote::{
                remote,
                unix::{Files, failed, shared, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `operator_disabled` (`adm_1`, disabled)
    // and `credential` (`crd_1` of `adm_1`, revoked): the service's own
    // answers to the two narrowings.

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// Runs `command` with `more` after CONN against a server answering
    /// the instance read of `instance`, then `answer`: the run and what the
    /// server saw.
    fn run_at(command: &str, more: &[&str], instance: &str, answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = narrowing(command, &host, [&paths[0], &paths[1], &paths[2]], more);
        let mut hidden = files.hidden.clone();
        hidden.push(host);
        if instance == INSTANCE {
            hidden.push(OTHER_INSTANCE.to_owned());
        }
        (remote(&arguments, &hidden), server.seen())
    }

    /// [`run_at`] of this instance with the command's own flags, then
    /// `more`.
    fn run(command: &str, more: &[&str], answer: Vec<u8>) -> (Run, Seen) {
        let own: &[&str] = if command == "disable" {
            &DISABLE
        } else {
            &REVOKE
        };
        run_at(command, &[own, more].concat(), INSTANCE, answer)
    }

    /// The request's start (method and path) and its body.
    fn sent(seen: &Seen, start: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(
            request.ends_with("\r\n\r\n{\"status\":\"disabled\"}"),
            "{request}"
        );
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    // Mutants: either body not exactly `{"status":"disabled"}`, or not a
    // `PATCH` of its row; the applied row printed in another form, `--json`
    // ignored.
    #[test]
    fn each_narrowing_sends_its_body_and_prints_its_answer() {
        let (printed, seen) = run(
            "disable",
            &[],
            response("200 OK", &applied(&shared("operator_disabled"))),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: "id: \"adm_1\"\nstatus: \"disabled\"\ncreated_at: \
                         1790000000123456\nresult: applied\n"
                    .to_owned(),
                stderr: String::new(),
            }
        );
        sent(&seen, "PATCH /admin/v1/operators/adm_1 HTTP/1.1\r\n");
        let (printed, seen) = run(
            "revoke",
            &["--json"],
            response("200 OK", &applied(&shared("credential"))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&shared("credential")).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected, "{printed:?}");
        sent(
            &seen,
            "PATCH /admin/v1/operators/adm_1/credentials/crd_1 HTTP/1.1\r\n",
        );
        let (printed, _) = run(
            "revoke",
            &[],
            response("200 OK", &applied(&shared("credential"))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed
                .stdout
                .starts_with("id: \"crd_1\"\nadmin_id: \"adm_1\"\n")
                && printed.stdout.ends_with(
                    "status: \"disabled\"\nrevoked_at: 1790000000654321\nresult: applied\n"
                ),
            "{printed:?}"
        );
    }

    /// The reconcile of a 202 to an operator disable.
    const DISABLE_PENDING: &str = "Reconcile first: the service answered this disable with a \
                                   pending (202) status, which it never does (it applies every \
                                   operator disable at once), so its outcome is unknown. Do not \
                                   run this command again now: read the operator with remote \
                                   operators get --operator=ID (the same --operator) and the \
                                   instance's open operations with remote operations list \
                                   --json (every page), and get independent confirmation \
                                   outside this command (from the instance's other operators \
                                   and approvers) of what was applied or queued before any \
                                   retry.\n";

    /// The reconcile of a 202 to a credential revocation.
    const REVOKE_PENDING: &str = "Reconcile first: the service answered this revocation with a \
                                  pending (202) status, which it never does (it applies every \
                                  credential revocation at once), so its outcome is unknown. Do \
                                  not run this command again now: read the credential with \
                                  remote credentials get --operator=ID --credential=ID (the \
                                  same --operator and --credential) and the instance's open \
                                  operations with remote operations list --json (every page), \
                                  and get independent confirmation outside this command (from \
                                  the instance's other operators and approvers) of what was \
                                  applied or queued before any retry.\n";

    // Mutants: a 202 to either narrowing, whole or failed after its status
    // line, printed as pending or applied, or given the other's or no
    // reconcile; a 200 taken as contradicted.
    #[test]
    fn a_202_is_exit_5() {
        let queued = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_binding_enable")
        );
        let whole = response("202 Accepted", &queued);
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for (command, text) in [("disable", DISABLE_PENDING), ("revoke", REVOKE_PENDING)] {
            for answer in [whole.clone(), cut.clone()] {
                let (printed, seen) = run(command, &[], answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "{}: the write was sent, but it was answered with a pending (202) \
                             status without --acknowledge-widening, which the service never \
                             does for this write\n{}",
                            name(command),
                            text.trim_end()
                        )
                    ),
                    "{command}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }

    const DISABLED_ALREADY: &str = "the operator is already disabled (the service refuses a \
                                    repeat): read it with remote operators get";
    const REVOKED_ALREADY: &str = "the credential is already revoked (the service refuses a \
                                   repeat): read it with remote credentials get";
    const LAST_ADMIN: &str = "the write would leave no active instance security_admin, which the \
                              service refuses: give that role to another operator first";
    const LAST_CREDENTIAL: &str = "the write would leave no active instance security_admin, \
                                   which the service refuses: give that role to another \
                                   operator, or another credential to this one, first";

    // Mutants: a refusal printed without its hint, or with the other
    // command's; a hint on a refusal that has none (`not_found`,
    // `forbidden`, `unauthenticated`); a refusal taken as exit 5 or 6;
    // another instance written to.
    #[test]
    fn each_refusal_of_a_narrowing_has_its_exit_and_hint() {
        let stale = ("409 Conflict", "stale_revision");
        let conflict = ("409 Conflict", "conflict");
        let missing = ("404 Not Found", "not_found");
        let forbidden = ("403 Forbidden", "forbidden");
        let unauthenticated = ("401 Unauthorized", "unauthenticated");
        for (command, (status, code), hint) in [
            ("disable", stale, Some(DISABLED_ALREADY)),
            ("revoke", stale, Some(REVOKED_ALREADY)),
            ("disable", conflict, Some(LAST_ADMIN)),
            ("revoke", conflict, Some(LAST_CREDENTIAL)),
            ("disable", missing, None),
            ("revoke", missing, None),
            ("disable", forbidden, None),
            ("revoke", forbidden, None),
            ("disable", unauthenticated, None),
            ("revoke", unauthenticated, None),
        ] {
            let (printed, seen) = run(command, &[], error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("{}: refused by the server: {code}{line}", name(command))
                ),
                "{command} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, seen) = run_at(
            "revoke",
            &REVOKE,
            OTHER_INSTANCE,
            response("200 OK", &applied(&shared("credential"))),
        );
        assert_eq!(
            printed,
            failed(
                1,
                "remote credentials revoke: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with the other command's; the settle wait or the stale clause
    // dropped; an operations list or a widening clause added; an answer of
    // another row or state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (50 s at";
        let (disabled, _) = run("disable", &[], server_error());
        assert_eq!(disabled.code, 5, "{disabled:?}");
        assert!(disabled.stderr.contains(settle), "{disabled:?}");
        assert!(
            disabled.stderr.ends_with(
                "Then read the operator with remote operators get --operator=ID (the same \
                 --operator): its status disabled means the operator is disabled (by this write \
                 or by another): do not run it again; enabled means the write was not applied \
                 and may be run again. A disable is never gated: it is never queued, so no \
                 operations list is needed, and a repeat of an applied disable is refused \
                 (stale_revision), so this read is enough. If --operator is the operator of the \
                 --cert credential, this CONN is refused (unauthenticated) once the disable \
                 applied, a repeat too (not stale_revision): read with another instance \
                 security_admin's CONN; that refusal itself shows the credential is no longer \
                 usable, as an applied disable leaves it.\n"
            ),
            "{disabled:?}"
        );
        let (printed, _) = run("revoke", &[], server_error());
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(printed.stderr.contains(settle), "{printed:?}");
        assert!(
            printed.stderr.ends_with(
                "Then read the credential with remote credentials get --operator=ID \
                 --credential=ID (the same --operator and --credential): a revoked_at (its \
                 status disabled) means the credential is revoked (by this write or by \
                 another): do not run it again; revoked_at null means the write was not applied \
                 and may be run again. A revocation is never gated: it is never queued, so no \
                 operations list is needed, and a repeat of an applied revocation is refused \
                 (stale_revision), so this read is enough. If --credential is the --cert \
                 credential, this CONN is refused (unauthenticated) once the revocation applied, \
                 a repeat too (not stale_revision): read with another instance security_admin's \
                 CONN; that refusal itself shows the credential is no longer usable, as an \
                 applied revocation leaves it.\n"
            ),
            "{printed:?}"
        );
        for printed in [&disabled, &printed] {
            assert!(
                !printed.stderr.contains("remote operations list"),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("acknowledge"), "{printed:?}");
        }
        let credential = shared("credential");
        for (command, answer) in [
            ("disable", response("200 OK", &applied(&shared("operator")))),
            (
                "disable",
                response(
                    "200 OK",
                    &applied(&shared("operator_disabled").replace("adm_1", "adm_2")),
                ),
            ),
            ("disable", response("200 OK", &applied(&credential))),
            (
                "revoke",
                response("200 OK", &applied(&shared("operator_disabled"))),
            ),
            (
                "revoke",
                response("200 OK", &applied(&credential.replace("crd_1", "crd_2"))),
            ),
            (
                "revoke",
                response(
                    "200 OK",
                    &applied(&credential.replace(r#""admin_id":"adm_1""#, r#""admin_id":"adm_2""#)),
                ),
            ),
            (
                "revoke",
                response(
                    "200 OK",
                    &applied(&credential.replace("1790000000654321", "null")),
                ),
            ),
            ("revoke", response("201 Created", &applied(&credential))),
        ] {
            let (printed, _) = run(command, &[], answer);
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: {}: the write was sent, but its response is not of the \
                     route's shape\nReconcile first: ",
                    name(command)
                )),
                "{printed:?}"
            );
        }
    }

    /// The line after an answered narrowing's output that cannot be
    /// written.
    const ANSWERED: &str = "the server answered the operator or credential write, but its \
                            output cannot be written: read the operator (remote operators get) \
                            or the credential (remote credentials get) before writing again\n";

    // Mutants: a narrowing the server answered whose output cannot be
    // written not exit 3, or without the line that says what to read.
    #[test]
    fn a_narrowing_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let read_only = files.ca.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(INSTANCE),
                response("200 OK", &applied(&shared("operator_disabled"))),
            ]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = narrowing(
            "disable",
            &host,
            [&paths[0], &paths[1], &paths[2]],
            &DISABLE[..],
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
