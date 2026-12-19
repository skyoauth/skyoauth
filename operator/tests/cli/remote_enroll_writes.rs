//! The enrollment and the credential add
//! (docs/proposals/operator-cli-remote.md, S9b PR 5d: `remote operators
//! enroll` and `remote credentials add`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read): each
//! write's required flags, `--operator` a path value and an enrollment's
//! never, `--trust-anchor-ref`'s rule (its value never shown), a flag of
//! another command refused, the write class's waits; and the help. Unix:
//! against `exchange`'s in-process TLS server, each write's exact body, the
//! applied answer and `result: applied` (`--json` too), the pending
//! answer; a 2xx to a write sent without `--acknowledge-widening` exit 5;
//! a plan or an object of another key, reference or operator exit 5; each
//! refusal's hint (the widening hint only without the flag); each unknown
//! outcome's reconcile; a `--public-key` file that is not one public key
//! refused (exit 3) before any connection, one whose DER is over the
//! service's bound of 4096 bytes sent and its 400 exit 1;
//! exit 3 when the output cannot be written. No failure shows the key, its
//! base64, the file's path or the reference. Every run is checked as
//! `super::remote::remote` checks one.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// The fixtures' trust anchor reference
/// (`tests/fixtures/admin_bodies.v1.json`, `enrolled`).
const ANCHOR: &str = "deployment/operator-c\u{e9}a?a=\"b\"&c=\\d";

/// What of [`ANCHOR`] no failure may show.
const ANCHOR_NEEDLE: &str = "deployment/operator";

/// An enrollment's flags that make it parse, the key file aside.
const ENROLL: [&str; 2] = ["--trust-anchor-ref", ANCHOR];

/// An add's flags that make it parse, the key file aside.
const ADD: [&str; 4] = ["--operator", "adm_1", "--trust-anchor-ref", ANCHOR];

/// `remote FAMILY COMMAND` (`operators enroll` or `credentials add`) with
/// CONN at `endpoint` and the files `ca`, `cert` and `key`, then `more`.
fn widening<S: AsRef<std::ffi::OsStr>>(
    command: &str,
    endpoint: &str,
    files: [&OsString; 3],
    more: &[S],
) -> Vec<OsString> {
    let family = if command == "enroll" {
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

/// [`widening`] at [`ENDPOINT`] with files that do not exist, the
/// `--public-key` among them, then `more`.
fn unread(command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    let mut flags = vec!["--public-key", NONE];
    flags.extend_from_slice(more);
    widening(command, ENDPOINT, [&none, &none, &none], &flags)
}

/// The command's name as messages give it.
fn name(command: &str) -> &'static str {
    if command == "enroll" {
        "remote operators enroll"
    } else {
        "remote credentials add"
    }
}

/// The command's own flags.
fn own(command: &str) -> &'static [&'static str] {
    if command == "enroll" { &ENROLL } else { &ADD }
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

const REFUSED_ANCHOR: &str =
    "--trust-anchor-ref is refused: not 1 to 2048 bytes with no space and no control character";

// Mutants: a required flag made optional (`--public-key`,
// `--trust-anchor-ref`, an add's `--operator`); `--operator` taken by an
// enrollment or not checked as a path value; the reference's rule loosened
// (a space, a control character, an empty or a 2049-byte value taken, one
// of fewer characters included: the bound counted in characters, M13) or
// tightened (2048 bytes, of multibyte characters too, a non-ASCII or a
// quote refused), or its value
// shown; `--acknowledge-widening` refused; another write's flag taken; the
// waits of another class.
#[test]
fn each_write_takes_its_own_flags() {
    for command in ["enroll", "add"] {
        assert_eq!(remote(&unread(command, own(command)), &[]), parsed(command));
        let mut more = own(command).to_vec();
        more.push("--acknowledge-widening");
        assert_eq!(remote(&unread(command, &more), &[]), parsed(command));
        let none = OsString::from(NONE);
        let mut flags = own(command).to_vec();
        flags.push("--public-key=no-such-file");
        assert_eq!(
            remote(
                &widening(command, ENDPOINT, [&none, &none, &none], &flags),
                &[]
            ),
            parsed(command)
        );
        let flags = own(command).to_vec();
        assert_eq!(
            remote(
                &widening(command, ENDPOINT, [&none, &none, &none], &flags),
                &[]
            ),
            usage("--public-key is required"),
            "{command}"
        );
        let anchorless: Vec<&str> = own(command)
            .iter()
            .copied()
            .filter(|flag| *flag != "--trust-anchor-ref" && *flag != ANCHOR)
            .collect();
        assert_eq!(
            remote(&unread(command, &anchorless), &[]),
            usage("--trust-anchor-ref is required"),
            "{command}"
        );
        let longest = "a".repeat(2048);
        // 2048 bytes in 1025 characters; one byte more refused below.
        let longest_multibyte = format!("zq{}", "\u{e9}".repeat(1023));
        assert_eq!(longest_multibyte.len(), 2048);
        for value in [
            "zqx",
            "zq\u{e9}x\"\\",
            longest.as_str(),
            longest_multibyte.as_str(),
        ] {
            let mut more = anchorless.clone();
            more.extend(["--trust-anchor-ref", value]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                parsed(command),
                "{value}"
            );
        }
        let over = format!("zq{}", "a".repeat(2047));
        let over_multibyte = format!("{longest_multibyte}a");
        assert_eq!(
            (over_multibyte.len(), over_multibyte.chars().count()),
            (2049, 1026)
        );
        let mut empty = anchorless.clone();
        empty.push("--trust-anchor-ref=");
        assert_eq!(
            remote(&unread(command, &empty), &[]),
            usage("--trust-anchor-ref has an empty value")
        );
        for value in [
            "zq x",
            "zq\tx",
            "zq\nx",
            "zq\u{7f}x",
            "zq\u{85}x",
            over.as_str(),
            over_multibyte.as_str(),
        ] {
            let mut more = anchorless.clone();
            more.push("--trust-anchor-ref");
            more.push(value);
            let printed = remote(&unread(command, &more), &["zq".to_owned()]);
            assert_eq!(printed, usage(REFUSED_ANCHOR), "{command} {value:?}");
        }
        for flag in [
            "--expected-revision",
            "--credential",
            "--binding",
            "--tenant",
            "--body",
        ] {
            let mut more = own(command).to_vec();
            more.extend([flag, "x"]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!("{} has no flag {flag}", name(command))),
                "{command} {flag}"
            );
        }
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = own(command).to_vec();
            more.extend([flag, "50"]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 51 to 1000000000 seconds for this command"
                )),
                "{flag}"
            );
        }
    }
    assert_eq!(
        remote(&unread("add", &ENROLL), &[]),
        usage("--operator is required")
    );
    assert_eq!(
        remote(&unread("enroll", &ADD), &[]),
        usage("remote operators enroll has no flag --operator")
    );
    for value in ["Adm_1", "adm/1", "a.b"] {
        let more = ["--operator", value, "--trust-anchor-ref", ANCHOR];
        assert_eq!(
            remote(&unread("add", &more), &[]),
            usage("--operator is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{value}"
        );
    }
    // Neither family has the other's write.
    for (family, command) in [("operators", "add"), ("credentials", "enroll")] {
        assert_eq!(
            remote(&["remote", family, command], &[]),
            usage(&format!("unknown remote {family} command (argument 3)"))
        );
    }
}

// Mutant: the commands' lines or their paragraph dropped from the help.
#[test]
fn the_help_shows_the_enrollment_and_the_credential_add() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote operators enroll CONN --public-key FILE\n      \
         --trust-anchor-ref REF [--acknowledge-widening]              (Unix only)",
        "skyoauth-operator remote credentials add CONN --operator ID\n      --public-key FILE \
         --trust-anchor-ref REF\n      [--acknowledge-widening]                                     \
         (Unix only)",
        "remote operators enroll and remote credentials add widen: an enroll\ncreates an \
         operator and its first credential",
        "No message\nshows the key, the file, its path or the reference.",
        "Exit 5: a retry sends the same key,\nso it never registers a second credential of it",
        "whose approve is refused (not_approvable)",
        "a key it cannot read, whose DER is over its bound of 4096 bytes\nor whose algorithm its \
         signature algorithm policy refuses is 400 (exit\n1); an approve after the policy came \
         to refuse it is 409\nnot_approvable (exit 1)",
        "an\nenrollment or a credential add: the same;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "operators", "enroll", "--help"],
        vec!["remote", "credentials", "add", "-h"],
        vec![
            "remote",
            "credentials",
            "add",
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
    use std::{ffi::OsString, fs, path::Path};

    use serde_json::Value;

    use super::{ADD, ANCHOR, ANCHOR_NEEDLE, ENROLL, INSTANCE, name, own, widening};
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

    // The shared bodies read here, of RFC 8032's first Ed25519 test key
    // ([`DER`]) and [`ANCHOR`]: `enrolled` (`adm_4` and its `crd_4`),
    // `credential_added` (`crd_5` of `adm_1`), `operation_enroll` and
    // `operation_credential_add` (their pending writes).

    /// RFC 8032's first Ed25519 test key as a DER `SubjectPublicKeyInfo`.
    const DER: [u8; 44] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98,
        0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
        0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    /// [`DER`] as the body sends it.
    const DER_TEXT: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    /// [`DER`] as a PEM section's body.
    const PEM_BODY: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    /// The body of a write of [`DER`] and [`ANCHOR`], acknowledged.
    const BODY: &str = r#"{"public_key_der":"MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","trust_anchor_ref":"deployment/operator-céa?a=\"b\"&c=\\d","acknowledge_widening":true}"#;

    const ACK: &[&str] = &["--acknowledge-widening"];

    fn pem(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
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

    /// What no run may print: the key file's path and name, the key's
    /// base64 texts and hexadecimal, and (`secret_anchor`, for a run whose
    /// output is not the server's object) the reference.
    fn hidden(files: &Files, key: &Path, secret_anchor: bool) -> Vec<String> {
        let mut hidden = files.hidden.clone();
        hidden.extend([
            key.display().to_string(),
            key.file_name().unwrap().to_str().unwrap().to_owned(),
            DER_TEXT.to_owned(),
            PEM_BODY.to_owned(),
            "MCow".to_owned(),
            "d75a98".to_owned(),
            "D75A98".to_owned(),
        ]);
        if secret_anchor {
            hidden.push(ANCHOR_NEEDLE.to_owned());
            hidden.push("operator-c".to_owned());
        }
        hidden
    }

    /// Runs `command` with `more` after CONN and a `--public-key` file of
    /// `key` against a server answering the instance read of `instance`,
    /// then `answer`: the run and what the server saw. The reference must
    /// not be printed unless the run exits 0.
    fn run_with(
        command: &str,
        key: &[u8],
        more: &[&str],
        instance: &str,
        answer: Vec<u8>,
    ) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let key_path = files.ca.with_file_name("zq-operator-public-key");
        fs::write(&key_path, key).unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags: Vec<OsString> = vec!["--public-key".into(), key_path.clone().into()];
        flags.extend(more.iter().map(OsString::from));
        let arguments = widening(command, &host, [&paths[0], &paths[1], &paths[2]], &flags);
        let mut needles = hidden(&files, &key_path, false);
        needles.push(host);
        if instance == INSTANCE {
            needles.push(OTHER_INSTANCE.to_owned());
        }
        let printed = remote(&arguments, &needles);
        if printed.code != 0 {
            for needle in [ANCHOR_NEEDLE, "operator-c"] {
                assert!(
                    !printed.stdout.contains(needle) && !printed.stderr.contains(needle),
                    "{needle}: {printed:?}"
                );
            }
        }
        (printed, server.seen())
    }

    /// [`run_with`] of this instance, [`DER`] and the command's own flags,
    /// then `more`.
    fn run(command: &str, more: &[&str], answer: Vec<u8>) -> (Run, Seen) {
        run_with(
            command,
            &DER,
            &[own(command), more].concat(),
            INSTANCE,
            answer,
        )
    }

    /// The request's start (method and path) and its body.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    // Mutants: either body not the key's DER as unpadded base64url and the
    // reference as sent, or the acknowledgement dropped; a PEM file not
    // decoded to the same DER; an enrollment not a `POST` of the operators,
    // an add not a `POST` of `--operator`'s credentials; the applied answer
    // printed in another form, `--json` ignored; a pending answer printed
    // as applied.
    #[test]
    fn each_write_sends_its_body_and_prints_its_answer() {
        let (printed, seen) = run(
            "enroll",
            ACK,
            response("201 Created", &applied(&shared("enrolled"))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(printed.stdout.ends_with("result: applied\n"), "{printed:?}");
        assert!(printed.stdout.contains("adm_4"), "{printed:?}");
        assert!(printed.stderr.is_empty(), "{printed:?}");
        sent(&seen, "POST /admin/v1/operators HTTP/1.1\r\n", BODY);
        let pem_key = pem("PUBLIC KEY", PEM_BODY);
        let (printed, seen) = run_with(
            "add",
            pem_key.as_bytes(),
            &[&ADD[..], ACK, &["--json"]].concat(),
            INSTANCE,
            response("201 Created", &applied(&shared("credential_added"))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&shared("credential_added")).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected, "{printed:?}");
        sent(
            &seen,
            "POST /admin/v1/operators/adm_1/credentials HTTP/1.1\r\n",
            BODY,
        );
        let (printed, _) = run(
            "add",
            ACK,
            response("201 Created", &applied(&shared("credential_added"))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed
                .stdout
                .starts_with("id: \"crd_5\"\nadmin_id: \"adm_1\"\npublic_identity: ")
                && printed
                    .stdout
                    .ends_with("status: \"enabled\"\nrevoked_at: null\nresult: applied\n"),
            "{printed:?}"
        );
        for (command, operation) in [
            ("enroll", "operation_enroll"),
            ("add", "operation_credential_add"),
        ] {
            let (answer, lines) = pending(operation);
            let (printed, seen) = run(command, ACK, response("202 Accepted", &answer));
            assert_eq!(
                printed,
                Run {
                    code: 0,
                    stdout: lines,
                    stderr: String::new(),
                },
                "{command}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
    }

    /// The reconcile of a 2xx to an unacknowledged enrollment.
    const ENROLL_CONTRADICTED: &str = "Reconcile first: the service answered this enrollment, \
                                       sent without --acknowledge-widening, with a 2xx (success) \
                                       status, which it never does (it refuses every \
                                       unacknowledged enrollment), so its outcome is unknown. Do \
                                       not run this command again now: read the operators with \
                                       remote operators list (every page) and the instance's open \
                                       operations with remote operations list --json (every \
                                       page), and get independent confirmation outside this \
                                       command (from the instance's other operators and \
                                       approvers) of what was applied or queued before any \
                                       retry.\n";

    /// The reconcile of a 2xx to an unacknowledged credential add.
    const ADD_CONTRADICTED: &str = "Reconcile first: the service answered this credential add, \
                                    sent without --acknowledge-widening, with a 2xx (success) \
                                    status, which it never does (it refuses every unacknowledged \
                                    credential add), so its outcome is unknown. Do not run this \
                                    command again now: read the operator's credentials with \
                                    remote credentials list (the same --operator, every page) and \
                                    the instance's open operations with remote operations list \
                                    --json (every page), and get independent confirmation outside \
                                    this command (from the instance's other operators and \
                                    approvers) of what was applied or queued before any retry.\n";

    // Mutants: a 2xx (201, 202, a 200) to either write sent without
    // `--acknowledge-widening`, whole or failed after its status line,
    // printed as applied or pending, or given the other's or no reconcile;
    // an acknowledged write taken as contradicted.
    #[test]
    fn a_2xx_to_a_write_without_the_flag_is_exit_5() {
        for (command, object, operation, text) in [
            (
                "enroll",
                "enrolled",
                "operation_enroll",
                ENROLL_CONTRADICTED,
            ),
            (
                "add",
                "credential_added",
                "operation_credential_add",
                ADD_CONTRADICTED,
            ),
        ] {
            let created = response("201 Created", &applied(&shared(object)));
            let mut cut = created.clone();
            cut.truncate(cut.len() - 5);
            for answer in [
                created.clone(),
                cut,
                response("202 Accepted", &pending(operation).0),
                response("200 OK", &applied(&shared(object))),
            ] {
                let (printed, seen) = run(command, &[], answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "{}: the write was sent, but it was answered with a 2xx (success) \
                             status without --acknowledge-widening, which the service never \
                             does\n{}",
                            name(command),
                            text.trim_end()
                        )
                    ),
                    "{command}"
                );
                assert_eq!(seen.requests.len(), 2);
                let request = String::from_utf8(seen.requests[1].clone()).unwrap();
                assert!(request.ends_with(r#"&c=\\d"}"#), "{request}");
            }
            let (printed, _) = run(command, ACK, created);
            assert_eq!(printed.code, 0, "{printed:?}");
        }
    }

    /// The start of the exit 5 of an answer not of the route's shape.
    fn not_of_shape(command: &str) -> String {
        format!(
            "skyoauth-operator: {}: the write was sent, but its response is not of the route's \
             shape\nReconcile first: wait until the request has settled",
            name(command)
        )
    }

    // Mutants: a pending operation's plan of another key, reference or
    // operator (an add's) taken, or of the other write's kind; an applied
    // credential of another key, reference or operator taken; the
    // reconcile of such an answer not the acknowledged write's (the plan's
    // members, the search by public_identity, the uniqueness and the
    // idempotency clauses; a credential of the key credited to this
    // invocation).
    #[test]
    fn a_plan_or_an_object_not_of_what_was_sent_is_exit_5() {
        let other_key = {
            let mut der = DER.to_vec();
            der[12..].fill(0x11);
            der
        };
        let enroll_queued = response("202 Accepted", &pending("operation_enroll").0);
        let add_queued = response("202 Accepted", &pending("operation_credential_add").0);
        let enrolled = response("201 Created", &applied(&shared("enrolled")));
        let added = response("201 Created", &applied(&shared("credential_added")));
        let other_anchor = ["--trust-anchor-ref", "deployment/other"];
        let add_other_anchor = [
            "--operator",
            "adm_1",
            "--trust-anchor-ref",
            "deployment/other",
        ];
        let add_other_operator = ["--operator", "adm_2", "--trust-anchor-ref", ANCHOR];
        for (command, key, flags, answer) in [
            ("enroll", &other_key[..], &ENROLL[..], enroll_queued.clone()),
            ("enroll", &DER, &other_anchor, enroll_queued.clone()),
            ("enroll", &DER, &ENROLL, add_queued.clone()),
            ("enroll", &other_key, &ENROLL, enrolled.clone()),
            ("enroll", &DER, &other_anchor, enrolled.clone()),
            ("enroll", &DER, &ENROLL, added.clone()),
            ("add", &other_key, &ADD, add_queued.clone()),
            ("add", &DER, &add_other_anchor, add_queued.clone()),
            ("add", &DER, &add_other_operator, add_queued.clone()),
            ("add", &DER, &ADD, enroll_queued.clone()),
            ("add", &other_key, &ADD, added.clone()),
            ("add", &DER, &add_other_anchor, added.clone()),
            ("add", &DER, &add_other_operator, added.clone()),
            ("add", &DER, &ADD, enrolled.clone()),
        ] {
            let (printed, seen) = run_with(command, key, &[flags, ACK].concat(), INSTANCE, answer);
            assert_eq!(printed.code, 5, "{command} {flags:?}: {printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&not_of_shape(command)),
                "{printed:?}"
            );
            let kind = if command == "enroll" {
                "a pending operator_enroll whose plan holds the --public-key file's DER as this \
                 command sent it (public_key_der, unpadded base64url) and --trust-anchor-ref \
                 (trust_anchor_ref) is an equivalent proposal"
            } else {
                "a pending operator_credential_add whose plan holds --operator (as admin_id), the \
                 --public-key file's DER as this command sent it (public_key_der, unpadded \
                 base64url) and --trust-anchor-ref (trust_anchor_ref) is an equivalent proposal"
            };
            for text in [
                kind,
                "whose public_identity is the key's (spki-sha256: and the SHA-256 of the \
                 --public-key file's DER in lowercase hexadecimal) means the key is registered \
                 (by this write or by another: an earlier or concurrent request can send the \
                 same key and reference): do not run it again, and get independent \
                 confirmation before taking it as this write's.",
                "A key registered to any credential, revoked or not, is unique, and a retry \
                 sends the same key, so a retry never registers a second credential of it: once \
                 the first applied, a repeat applied at once is refused (conflict); but neither \
                 write has an idempotency key",
                "If that cannot be established, do not run this command again.\n",
            ] {
                assert!(printed.stderr.contains(text), "{text}: {printed:?}");
            }
            assert_eq!(seen.requests.len(), 2);
        }
    }

    const WIDENING: &str = "this write widens access: review it, then repeat with \
                            --acknowledge-widening";
    const CONFLICT: &str = "a credential of this key exists already, revoked or not (a key's \
                            public_identity is unique); if an earlier attempt may have \
                            committed, find it (remote credentials list and get)";

    // Mutants: a refusal printed without its hint, or with another's (the
    // conflict hint to another code); a hint on a refusal that has none
    // (`not_found`, `invalid_request`, `forbidden`); a refusal taken as exit
    // 5 or 6; another instance written to. No row answers an acknowledged
    // write `widening_not_acknowledged`, which the service never does (its
    // gate refuses only an unacknowledged one, `service/src/admin/mod.rs`
    // `widening_mode`), so the widening hint's guard against it is not
    // driven here.
    #[test]
    fn each_refusal_has_its_exit_and_hint() {
        let widening = ("422 Unprocessable Entity", "widening_not_acknowledged");
        let conflict = ("409 Conflict", "conflict");
        let missing = ("404 Not Found", "not_found");
        let invalid = ("400 Bad Request", "invalid_request");
        let forbidden = ("403 Forbidden", "forbidden");
        for (command, more, (status, code), hint) in [
            ("enroll", &[][..], widening, Some(WIDENING)),
            ("add", &[], widening, Some(WIDENING)),
            ("enroll", ACK, conflict, Some(CONFLICT)),
            ("add", ACK, conflict, Some(CONFLICT)),
            ("add", ACK, missing, None),
            ("enroll", ACK, invalid, None),
            ("add", ACK, invalid, None),
            ("enroll", &[], forbidden, None),
        ] {
            let (printed, seen) = run(command, more, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("{}: refused by the server: {code}{line}", name(command))
                ),
                "{command} {more:?} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, seen) = run_with(
            "add",
            &DER,
            &[&ADD[..], ACK].concat(),
            OTHER_INSTANCE,
            response("201 Created", &applied(&shared("credential_added"))),
        );
        assert_eq!(
            printed,
            failed(
                1,
                "remote credentials add: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    // Mutants: an unknown outcome without the reconcile of its write (the
    // unacknowledged write's "refused before it reads a row" text with the
    // flag, or the acknowledged one's without it; the enrollment's text to
    // an add or the add's to an enrollment); the settle wait, the plan's
    // members, the search by public_identity or the last words dropped.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        for command in ["enroll", "add"] {
            let (printed, _) = run(command, &[], server_error());
            assert_eq!(
                printed,
                failed(
                    5,
                    &format!(
                        "{}: the server answered server_error to the write, which may have been \
                         applied\nWithout --acknowledge-widening the service refuses \
                         every enrollment and every credential add before it reads a row or \
                         checks the key, so nothing was created by this command and no \
                         operation is pending from it. If the write is intended, review it, then \
                         run it with --acknowledge-widening.",
                        name(command)
                    )
                ),
                "{command}"
            );
        }
        let (enrolled, _) = run("enroll", ACK, server_error());
        let (added, _) = run("add", ACK, server_error());
        for (printed, own, other) in [
            (&enrolled, "operator_enroll", "operator_credential_add"),
            (&added, "operator_credential_add", "operator_enroll"),
        ] {
            assert_eq!(printed.code, 5, "{printed:?}");
            for text in [
                "\nReconcile first: wait until the request has settled, at least the write's \
                 request deadline (50 s at",
                "list the instance's open operations with remote operations list --json (without \
                 --tenant)",
                own,
                "a pending request does not check the key's uniqueness, so a repeat with the \
                 gate on queues another open operation (202), even when the key is registered, \
                 whose approve is then refused (not_approvable) and which stays pending until it \
                 is cancelled, rejected or expires.",
                "that no such credential was created.",
                "confirm that the original request has settled and that it neither applied nor \
                 queued the write",
            ] {
                assert!(printed.stderr.contains(text), "{text}: {printed:?}");
            }
            assert!(!printed.stderr.contains(other), "{printed:?}");
            assert!(!printed.stderr.contains("Without"), "{printed:?}");
        }
        assert!(enrolled.stderr.contains(
            "list the operators with remote operators list --json, every page, then, for each \
             operator not known before, its credentials with remote credentials list (that \
             operator's --operator, every page), and"
        ));
        assert!(
            enrolled
                .stderr
                .ends_with("(a pending enrollment leaves no operator). If that cannot be established, do not run this command again.\n"),
            "{enrolled:?}"
        );
        assert!(added.stderr.contains(
            "list the operator's credentials with remote credentials list (the same --operator, \
             every page)"
        ));
        assert!(
            added
                .stderr
                .ends_with("(a pending add leaves no credential). If that cannot be established, do not run this command again.\n"),
            "{added:?}"
        );
    }

    /// A PKCS#8 Ed25519 private key's DER (of [`DER`]'s key bytes) as a
    /// PEM section's body: under a `PUBLIC KEY` label, it is still refused.
    const DISGUISED: &str = "MC4CAQAwBQYDK2VwBCIEINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";

    // Mutants: a file that is not one public key read as one (a private
    // key's DER in a PUBLIC KEY section among them), or refused with
    // another text or exit; the file read after the connection (a request
    // sent); a refusal showing the file's path, name, bytes or base64, or
    // the reference.
    #[test]
    fn a_key_file_not_a_public_key_is_refused_before_any_connection() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let section = pem("PUBLIC KEY", PEM_BODY);
        let mut trailing = DER.to_vec();
        trailing.push(0);
        let cases: Vec<(&str, Vec<u8>, i32, &str)> = vec![
            ("empty", Vec::new(), 3, "the file is empty"),
            (
                "disguised",
                pem("PUBLIC KEY", DISGUISED).into_bytes(),
                3,
                "not a DER SubjectPublicKeyInfo (nor one PUBLIC KEY PEM section)",
            ),
            (
                "private",
                pem("PRIVATE KEY", PEM_BODY).into_bytes(),
                3,
                "a private key's PEM section: only a public key is ever sent",
            ),
            (
                "two",
                format!("{section}{section}").into_bytes(),
                3,
                "more than one PEM section: the file holds one PUBLIC KEY",
            ),
            (
                "trailing-text",
                format!("{section}zq trailing\n").into_bytes(),
                3,
                "text outside the PEM section, or a section that is not well formed",
            ),
            (
                "trailing-der",
                trailing,
                3,
                "not a DER SubjectPublicKeyInfo (nor one PUBLIC KEY PEM section)",
            ),
            (
                "over",
                vec![0x30; 64 * 1024 + 1],
                3,
                "the file is larger than 65536 bytes",
            ),
        ];
        let directory = files.ca.with_file_name("zq-directory");
        fs::create_dir(&directory).unwrap();
        let mut paths = Vec::new();
        for (name, bytes, code, text) in cases {
            let path = files.ca.with_file_name(format!("zq-{name}"));
            fs::write(&path, bytes).unwrap();
            paths.push((path, code, text));
        }
        paths.push((directory, 3, "not a regular file"));
        for (path, code, text) in paths {
            for command in ["enroll", "add"] {
                let ca = OsString::from(&files.ca);
                let cert = OsString::from(&files.cert);
                let key = OsString::from(&files.key);
                let mut flags: Vec<OsString> = vec!["--public-key".into(), path.clone().into()];
                flags.extend(own(command).iter().map(OsString::from));
                flags.push("--acknowledge-widening".into());
                // An endpoint no connection reaches: the file is refused
                // first.
                let arguments = widening(command, super::ENDPOINT, [&ca, &cert, &key], &flags);
                let mut needles = hidden(&files, &path, true);
                needles.extend(["zq".to_owned(), "MC4C".to_owned()]);
                let printed = remote(&arguments, &needles);
                assert_eq!(
                    printed,
                    failed(code, &format!("--public-key: {text}")),
                    "{command} {path:?}"
                );
            }
        }
    }

    /// The outline of a key one byte over the service's bound of 4096
    /// bytes: SEQUENCE { SEQUENCE { OID }, BIT STRING of 4082 bytes }, 4097
    /// bytes.
    fn over_bound() -> Vec<u8> {
        let mut der = vec![
            0x30, 0x82, 0x0f, 0xfd, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x82, 0x0f,
            0xf2, 0x00,
        ];
        der.resize(4097, 0x11);
        der
    }

    // Mutants: a key over the service's bound of 4096 bytes refused before
    // any connection (a client bound, a usage error that would come before
    // the service's authorization and the acknowledgement's gate) or sent
    // in another form; the service's 400 not the ordinary refusal (exit 1,
    // no hint); an applied or pending answer taken for such a key.
    #[test]
    fn a_key_over_the_services_bound_is_sent_and_its_400_is_exit_1() {
        // The DER as unpadded base64url: its first 15 bytes, the 16th with
        // two filler bytes, then 1359 groups of three filler bytes and two.
        let text = format!("MIIP_TAFBgMrZXADgg_yABER{}ERE", "ERER".repeat(1359));
        let body = format!(
            r#"{{"public_key_der":"{text}","trust_anchor_ref":"deployment/operator-céa?a=\"b\"&c=\\d","acknowledge_widening":true}}"#
        );
        for (command, start, object, operation) in [
            (
                "enroll",
                "POST /admin/v1/operators HTTP/1.1\r\n",
                "enrolled",
                "operation_enroll",
            ),
            (
                "add",
                "POST /admin/v1/operators/adm_1/credentials HTTP/1.1\r\n",
                "credential_added",
                "operation_credential_add",
            ),
        ] {
            let flags = [own(command), ACK].concat();
            let (printed, seen) = run_with(
                command,
                &over_bound(),
                &flags,
                INSTANCE,
                error("400 Bad Request", "invalid_request"),
            );
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("{}: refused by the server: invalid_request", name(command))
                ),
                "{command}"
            );
            sent(&seen, start, &body);
            for answer in [
                response("201 Created", &applied(&shared(object))),
                response("202 Accepted", &pending(operation).0),
            ] {
                let (printed, _) = run_with(command, &over_bound(), &flags, INSTANCE, answer);
                assert_eq!(printed.code, 5, "{command}: {printed:?}");
                assert!(
                    printed.stderr.starts_with(&not_of_shape(command)),
                    "{printed:?}"
                );
            }
        }
    }

    /// The line after an answered write's output that cannot be written.
    const ANSWERED: &str = "the server answered the enrollment or credential add, but its \
                            output cannot be written: list the instance's open operations \
                            (remote operations list) and read the operators (remote operators \
                            list) or the operator's credentials (remote credentials list) before \
                            writing again\n";

    // Mutants: a write the server answered whose output cannot be written
    // not exit 3, or without the line that says what to read.
    #[test]
    fn a_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let read_only = files.ca.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        let key_path = files.ca.with_file_name("zq-operator-public-key");
        fs::write(&key_path, DER).unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(INSTANCE),
                response("201 Created", &applied(&shared("enrolled"))),
            ]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags: Vec<OsString> = vec!["--public-key".into(), key_path.into()];
        flags.extend([&ENROLL[..], ACK].concat().iter().map(OsString::from));
        let arguments = widening("enroll", &host, [&paths[0], &paths[1], &paths[2]], &flags);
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
        for needle in [host.as_str(), ANCHOR_NEEDLE, DER_TEXT, "zq-operator"] {
            assert!(!stderr.contains(needle), "{needle}: {stderr}");
        }
    }
}
