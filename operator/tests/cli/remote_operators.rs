//! The operator, credential and role binding reads
//! (docs/proposals/operator-cli-remote.md, S9b PR 5a: `remote operators`,
//! `remote credentials` and `remote operator-roles`, `list` and `get`), run
//! as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read): each
//! get's ID required, and the credentials' `--operator` on the list too;
//! every ID checked as a path value (either form); each flag of another
//! read refused (`--tenant` and `--limit` among them), each ID once, no
//! other command (no write); and the help. Unix: against `exchange`'s
//! in-process TLS server, the request's exact path (`after` alone as its
//! query, never a `limit`), the shared fixture's bodies printed (`--json`
//! too, a credential's `trust_anchor_ref` as received and escaped as every
//! string is), the shapes and their rules (exit 6), the catalogue's
//! refusals (exit 1), and an output that cannot be written (exit 3). Every
//! run is checked as `super::remote::remote` checks one, and a failure
//! prints no byte of the answer.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, read_command, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// `remote FAMILY COMMAND` at [`ENDPOINT`] with files that do not exist,
/// then `more`.
fn unread(family: &str, command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    read_command(
        &["remote", family, command],
        ENDPOINT,
        [&none, &none, &none],
        more,
    )
}

/// The run of a read whose flags parse: off Unix exit 2 with its fixed
/// text; on Unix exit 3, the first file read and missing.
fn parsed(name: &str) -> Run {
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
                "skyoauth-operator: {name} needs a Unix system: the first release is Linux \
                 only\n{HINT}"
            ),
        }
    }
}

/// `arguments` with `value` at `at`.
fn with<'a>(arguments: &[&'a str], at: usize, value: &'a str) -> Vec<&'a str> {
    let mut more = arguments.to_vec();
    more[at] = value;
    more
}

/// Each read: its family, its command, its own flags with a good value
/// (the required first), how many of them are required, and flags of
/// other reads it refuses.
type ReadFlags = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
    usize,
    &'static [&'static str],
);

/// The reads and their flags.
const READS: [ReadFlags; 6] = [
    (
        "operators",
        "list",
        &[("--after", "adm_0")],
        0,
        &["--operator", "--tenant", "--limit", "--binding"],
    ),
    (
        "operators",
        "get",
        &[("--operator", "adm_1")],
        1,
        &["--after", "--credential", "--tenant", "--entry"],
    ),
    (
        "credentials",
        "list",
        &[("--operator", "adm_1"), ("--after", "crd_0")],
        1,
        &["--credential", "--tenant", "--limit", "--binding"],
    ),
    (
        "credentials",
        "get",
        &[("--operator", "adm_1"), ("--credential", "crd_1")],
        2,
        &["--after", "--tenant", "--binding", "--entry"],
    ),
    (
        "operator-roles",
        "list",
        &[("--after", "arb_0")],
        0,
        &["--binding", "--operator", "--tenant", "--limit"],
    ),
    (
        "operator-roles",
        "get",
        &[("--binding", "arb_1")],
        1,
        &["--after", "--operator", "--tenant", "--entry"],
    ),
];

// Mutants: a get's ID, or the credentials list's `--operator`, made
// optional; `PathValue::parse` not called for one of the IDs (a bad ID
// taken), or its bound of 128 bytes off by one; the `--flag=VALUE` form
// refused; a flag of another read taken (a `--tenant` or a `--limit`
// among them); the "more than once" check dropped; a write command taken.
#[test]
fn each_operator_read_takes_its_own_flags_each_once() {
    let long = "a".repeat(128);
    let too_long = "a".repeat(129);
    for (family, command, own, required, others) in READS {
        let name = format!("remote {family} {command}");
        let all: Vec<&str> = own
            .iter()
            .flat_map(|(flag, value)| [*flag, *value])
            .collect();
        let needed = &all[..2 * required];
        assert_eq!(remote(&unread(family, command, needed), &[]), parsed(&name));
        assert_eq!(remote(&unread(family, command, &all), &[]), parsed(&name));
        // Each required ID left out.
        for (index, (flag, _)) in own[..required].iter().enumerate() {
            let mut more = needed.to_vec();
            more.drain(2 * index..2 * index + 2);
            assert_eq!(
                remote(&unread(family, command, &more), &[]),
                usage(&format!("{flag} is required")),
                "{name}"
            );
        }
        for (index, (flag, _)) in own.iter().enumerate() {
            let given = |value| with(&all, 2 * index + 1, value);
            for value in [long.as_str(), "x", "-x", "a--"] {
                assert_eq!(
                    remote(&unread(family, command, &given(value)), &[]),
                    parsed(&name),
                    "{name} {flag} {value}"
                );
            }
            let mut joined = all.clone();
            let equals = format!("{flag}=--x");
            joined.splice(2 * index..2 * index + 2, [equals.as_str()]);
            assert_eq!(
                remote(&unread(family, command, &joined), &[]),
                parsed(&name),
                "{name} {equals}"
            );
            for value in [
                "Adm_1",
                "adm 1",
                "adm/1",
                "adm%2f1",
                "adm.1",
                "adm?after=x",
                "\u{e9}",
                too_long.as_str(),
            ] {
                assert_eq!(
                    remote(&unread(family, command, &given(value)), &[]),
                    usage(&format!(
                        "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
                    )),
                    "{name} {flag} {value}"
                );
            }
            let mut twice = all.clone();
            twice.extend([*flag, "x"]);
            assert_eq!(
                remote(&unread(family, command, &twice), &[]),
                usage(&format!("{flag} is given more than once")),
                "{name} {flag}"
            );
        }
        for other in others {
            let mut more = all.clone();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(family, command, &more), &[]),
                usage(&format!("{name} has no flag {other}")),
                "{name} {other}"
            );
        }
    }
    // No other command (the role binding writes are `remote_role_writes`'s,
    // the operator disable and the credential revocation
    // `remote_operator_writes`'s, the enrollment and the credential add
    // `remote_enroll_writes`').
    for family in ["operators", "credentials", "operator-roles"] {
        for command in [
            "create", "enroll", "add", "disable", "enable", "revoke", "update", "delete", "List",
        ] {
            if (family == "operator-roles" && ["create", "enable", "disable"].contains(&command))
                || (family, command) == ("operators", "disable")
                || (family, command) == ("operators", "enroll")
                || (family, command) == ("credentials", "revoke")
                || (family, command) == ("credentials", "add")
            {
                continue;
            }
            assert_eq!(
                remote(&["remote", family, command], &[]),
                usage(&format!("unknown remote {family} command (argument 3)")),
                "{family} {command}"
            );
        }
        assert_eq!(
            remote(&["remote", family], &[]),
            usage(&format!("remote {family} needs a command (argument 3)"))
        );
    }
    for family in [
        "operator",
        "Operators",
        "credential",
        "operator-role",
        "operator_roles",
        "roles",
    ] {
        assert_eq!(
            remote(&["remote", family, "list"], &[]),
            usage("unknown remote command (argument 2)"),
            "{family}"
        );
    }
}

// Mutant: the commands' lines or their paragraph dropped from the help;
// a family's help arms dropped.
#[test]
fn the_help_shows_the_operator_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote operators list CONN [--after ID]        (Unix only)",
        "skyoauth-operator remote operators get CONN --operator ID        (Unix only)",
        "skyoauth-operator remote credentials list CONN --operator ID\n      \
         [--after ID]                                                 (Unix only)",
        "skyoauth-operator remote credentials get CONN --operator ID\n      \
         --credential ID                                              (Unix only)",
        "skyoauth-operator remote operator-roles list CONN [--after ID]   (Unix only)",
        "skyoauth-operator remote operator-roles get CONN --binding ID    (Unix only)",
        "remote operators reads the instance's\noperators (no --tenant)",
        "remote credentials reads the credentials of\n--operator (required)",
        "remote operator-roles reads the role\nbindings",
        "--operator, --credential, --binding and --after are IDs",
        "a revoked credential disabled",
        "its tenant_id null for security_admin",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for family in ["operators", "credentials", "operator-roles"] {
        for arguments in [
            vec!["remote", family, "--help"],
            vec!["remote", family, "help"],
            vec!["remote", family, "list", "-h"],
            vec!["remote", family, "get", "--help"],
        ] {
            assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs};

    use serde_json::Value;

    use crate::{
        cli::{
            Run,
            remote::{
                INSTANCE, UNCHANGED_NEXT, read_command,
                unix::{Files, ask_read, failed, json_ok, ok, request, shared, tls_fixture},
            },
        },
        remote::exchange::{Reply, Script, Server, good_server, kept_identity, response},
    };

    // The shared bodies read here: `operator`; `operators_page`, full, its
    // `next` its last ID; `credential`, disabled and revoked, its
    // `trust_anchor_ref` holding a quote, a backslash and a non-ASCII
    // character; `credentials_page`, short, its `next` null;
    // `role_binding_instance`, `role_binding_tenant`; and
    // `operator_roles_page`, full, two instance bindings.

    /// The words of `remote FAMILY COMMAND`.
    fn words<'a>(family: &'a str, command: &'a str) -> [&'a str; 3] {
        ["remote", family, command]
    }

    /// The exit 6 of `name`'s shape failure.
    fn unchanged(name: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: {name}: the request was sent, but its response is not of \
                 the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    /// A read of a shared body: its family, its command, its flags, the
    /// body, the path asked for and the text printed.
    type Printed = (
        &'static str,
        &'static str,
        Vec<&'static str>,
        String,
        &'static str,
        String,
    );

    /// Each read of the shared bodies.
    fn printed() -> Vec<Printed> {
        let created = "1790000000123456";
        vec![
            (
                "operators",
                "list",
                vec![],
                shared("operators_page"),
                "/admin/v1/operators",
                format!(
                    "operators: 2\noperators[0].id: \"adm_1\"\n\
                     operators[0].status: \"enabled\"\noperators[0].created_at: {created}\n\
                     operators[1].id: \"adm_2\"\noperators[1].status: \"disabled\"\n\
                     operators[1].created_at: {created}\nnext: \"adm_2\"\nresult: ok\n"
                ),
            ),
            (
                "operators",
                "get",
                vec!["--operator", "adm_1"],
                shared("operator"),
                "/admin/v1/operators/adm_1",
                format!("id: \"adm_1\"\nstatus: \"enabled\"\ncreated_at: {created}\nresult: ok\n"),
            ),
            (
                "credentials",
                "list",
                vec!["--operator", "adm_1"],
                shared("credentials_page"),
                "/admin/v1/operators/adm_1/credentials",
                "credentials: 2\ncredentials[0].id: \"crd_1\"\n\
                 credentials[0].admin_id: \"adm_1\"\ncredentials[0].status: \"disabled\"\n\
                 credentials[0].revoked_at: 1790000000654321\ncredentials[1].id: \"crd_2\"\n\
                 credentials[1].admin_id: \"adm_1\"\ncredentials[1].status: \"enabled\"\n\
                 credentials[1].revoked_at: null\nnext: null\nresult: ok\n"
                    .to_owned(),
            ),
            (
                "credentials",
                "get",
                vec!["--operator", "adm_1", "--credential", "crd_1"],
                shared("credential"),
                "/admin/v1/operators/adm_1/credentials/crd_1",
                "id: \"crd_1\"\nadmin_id: \"adm_1\"\npublic_identity: \
                 \"spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f\"\n\
                 trust_anchor_ref: \"deployment/operator-c\\u{e9}a?a=\\\"b\\\"&c=\\\\d\"\n\
                 status: \"disabled\"\nrevoked_at: 1790000000654321\nresult: ok\n"
                    .to_owned(),
            ),
            (
                "operator-roles",
                "list",
                vec![],
                shared("operator_roles_page"),
                "/admin/v1/operator-roles",
                "operator_roles: 2\noperator_roles[0].id: \"arb_1\"\n\
                 operator_roles[0].admin_id: \"adm_1\"\n\
                 operator_roles[0].role: \"security_admin\"\n\
                 operator_roles[0].tenant_id: null\noperator_roles[0].status: \"enabled\"\n\
                 operator_roles[0].revision: 1\noperator_roles[1].id: \"arb_3\"\n\
                 operator_roles[1].admin_id: \"adm_1\"\noperator_roles[1].role: \"auditor\"\n\
                 operator_roles[1].tenant_id: null\noperator_roles[1].status: \"disabled\"\n\
                 operator_roles[1].revision: 2\nnext: \"arb_3\"\nresult: ok\n"
                    .to_owned(),
            ),
            (
                "operator-roles",
                "get",
                vec!["--binding", "arb_1"],
                shared("role_binding_instance"),
                "/admin/v1/operator-roles/arb_1",
                "id: \"arb_1\"\nadmin_id: \"adm_1\"\nrole: \"security_admin\"\ntenant_id: null\n\
                 status: \"enabled\"\nrevision: 1\nresult: ok\n"
                    .to_owned(),
            ),
            (
                "operator-roles",
                "get",
                vec!["--binding", "arb_2"],
                shared("role_binding_tenant"),
                "/admin/v1/operator-roles/arb_2",
                "id: \"arb_2\"\nadmin_id: \"adm_1\"\nrole: \"trust_admin\"\n\
                 tenant_id: \"ten_a\"\nstatus: \"disabled\"\nrevision: 4\nresult: ok\n"
                    .to_owned(),
            ),
        ]
    }

    // Mutants: a list's or a get's path wrong (an operator's, a
    // credential's or a binding's dropped, the credentials not under their
    // operator, the bindings under an operator); `after` not sent, or a
    // `limit` sent; a member printed in another form, out of order or left
    // out; the `trust_anchor_ref` not printed as received (its quote,
    // backslash or non-ASCII character not escaped as every string is);
    // `--json` ignored, or its strings not escaped.
    #[test]
    fn each_operator_read_sends_its_request_and_prints_its_answer() {
        for (family, command, more, body, path, text) in printed() {
            let (run, seen, host) = ask_read(
                &words(family, command),
                &more,
                response("200 OK", &body),
                &[],
            );
            assert_eq!(run, ok(text.clone()), "{family} {command}");
            assert_eq!(seen.requests[1], request(&host, path), "{family} {command}");
            assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));

            let mut json = more.clone();
            json.push("--json");
            let (run, _, _) = ask_read(
                &words(family, command),
                &json,
                response("200 OK", &body),
                &[],
            );
            assert_eq!(run, json_ok(&body), "{family} {command}");

            if command == "list" {
                // The cursor, in either form, below the page's first ID.
                for after in [["--after", "a"], ["--after=a", "--json"]] {
                    let mut flags = more.clone();
                    flags.extend(after);
                    let (run, seen, host) = ask_read(
                        &words(family, command),
                        &flags,
                        response("200 OK", &body),
                        &[],
                    );
                    assert_eq!(run.code, 0, "{family} {run:?}");
                    assert_eq!(
                        seen.requests[1],
                        request(&host, &format!("{path}?after=a")),
                        "{family}"
                    );
                }
            }
        }
        let shown: Value = serde_json::from_str(
            &ask_read(
                &words("credentials", "get"),
                &["--operator", "adm_1", "--credential", "crd_1", "--json"],
                response("200 OK", &shared("credential")),
                &[],
            )
            .0
            .stdout,
        )
        .unwrap();
        assert_eq!(
            shown["trust_anchor_ref"],
            "deployment/operator-c\u{e9}a?a=\"b\"&c=\\d"
        );

        // The last page of each, empty.
        for (family, more, name) in [
            ("operators", &["--after", "adm_2"][..], "operators"),
            ("credentials", &["--operator", "adm_1"], "credentials"),
            ("operator-roles", &[], "operator_roles"),
        ] {
            let empty = format!(r#"{{"{name}":[],"next":null}}"#);
            let (run, _, _) = ask_read(
                &words(family, "list"),
                more,
                response("200 OK", &empty),
                &[],
            );
            assert_eq!(run, ok(format!("{name}: 0\nnext: null\nresult: ok\n")));
        }
    }

    /// An operator `id` (JSON).
    fn operator(id: &str) -> String {
        format!(r#"{{"id":"{id}","status":"enabled","created_at":1790000000123456}}"#)
    }

    /// A credential summary `id` of `admin`, `status` and `revoked_at`
    /// (JSON text).
    fn summary(id: &str, admin: &str, status: &str, revoked_at: &str) -> String {
        format!(
            r#"{{"id":"{id}","admin_id":"{admin}","status":"{status}","revoked_at":{revoked_at}}}"#
        )
    }

    /// A role binding `id` of `role` and `tenant_id` (JSON text).
    fn binding(id: &str, role: &str, tenant: &str) -> String {
        format!(
            r#"{{"id":"{id}","admin_id":"adm_1","role":"{role}","tenant_id":{tenant},"status":"enabled","revision":1}}"#
        )
    }

    /// A page `name` of `elements` with `next` (JSON text).
    fn page(name: &str, elements: &[String], next: &str) -> String {
        format!(r#"{{"{name}":[{}],"next":{next}}}"#, elements.join(","))
    }

    // Mutants: a member's check dropped or loosened (an extra or a missing
    // member, `created_at` not an integer in the service's range, a
    // `public_identity` not the canonical form, a revoked credential
    // enabled, a role outside the five, a scope its role does not take, an
    // operator's ID a reserved actor's, a stored ID holding a NUL);
    // a get's `id` not compared with its ID, a credential's `admin_id` not
    // with `--operator`; a page's IDs not increasing or its `next` not its
    // last ID; a shape failure mapped to exit 1, or printing a byte of the
    // answer.
    #[test]
    fn every_shape_failure_of_an_operator_read_is_exit_6() {
        let identity =
            "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f";
        let credential = |admin: &str, public: &str, status: &str, revoked_at: &str| {
            format!(
                r#"{{"id":"crd_1","admin_id":"{admin}","public_identity":"{public}","trust_anchor_ref":"leak-marker","status":"{status}","revoked_at":{revoked_at}}}"#
            )
        };
        let hidden = [
            "leak-marker",
            "adm_",
            "crd_",
            "arb_",
            "deployment_operator",
            "recovery_key",
        ];
        let operators = ["--operator", "adm_1"];
        let get_credential = ["--operator", "adm_1", "--credential", "crd_1"];
        let mut cases: Vec<(&str, &str, &[&str], String)> = vec![
            // Operators.
            (
                "operators",
                "get",
                &operators,
                operator("adm_1").replace("1790000000123456", "\"1790000000123456\""),
            ),
            (
                "operators",
                "get",
                &operators,
                operator("adm_1").replace("1790000000123456", "-210866803200000001"),
            ),
            (
                "operators",
                "get",
                &operators,
                operator("adm_1").replace("1790000000123456", "1.5"),
            ),
            (
                "operators",
                "get",
                &operators,
                operator("adm_1").replace("}", r#","tenant_id":null}"#),
            ),
            ("operators", "get", &operators, operator("adm_2")),
            (
                "operators",
                "list",
                &[],
                page("operators", &[operator("adm_2"), operator("adm_1")], "null"),
            ),
            (
                "operators",
                "list",
                &[],
                page("operators", &[operator("adm_1")], r#""adm_2""#),
            ),
            (
                "operators",
                "list",
                &[],
                page("operators", &[], r#""adm_1""#),
            ),
            (
                "operators",
                "list",
                &["--after", "adm_1"],
                page("operators", &[operator("adm_1")], "null"),
            ),
            // Credentials.
            (
                "credentials",
                "get",
                &get_credential,
                credential("adm_1", identity, "enabled", "1790000000654321"),
            ),
            (
                "credentials",
                "get",
                &get_credential,
                credential("adm_2", identity, "disabled", "null"),
            ),
            (
                "credentials",
                "get",
                &get_credential,
                credential("adm_1", &identity.to_uppercase(), "enabled", "null"),
            ),
            (
                "credentials",
                "get",
                &get_credential,
                credential("adm_1", "spki-sha256:00", "enabled", "null"),
            ),
            (
                "credentials",
                "get",
                &get_credential,
                credential("adm_1", identity, "enabled", "null").replace("leak-marker", "a b"),
            ),
            (
                "credentials",
                "get",
                &get_credential,
                summary("crd_1", "adm_1", "enabled", "null"),
            ),
            (
                "credentials",
                "list",
                &operators,
                page(
                    "credentials",
                    &[summary("crd_1", "adm_2", "enabled", "null")],
                    "null",
                ),
            ),
            (
                "credentials",
                "list",
                &operators,
                page(
                    "credentials",
                    &[summary("crd_1", "adm_1", "enabled", "1790000000654321")],
                    "null",
                ),
            ),
            (
                "credentials",
                "list",
                &operators,
                page(
                    "credentials",
                    &[credential("adm_1", identity, "enabled", "null")],
                    "null",
                ),
            ),
            // Role bindings.
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "security_admin", r#""ten_a""#),
            ),
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "trust_admin", "null"),
            ),
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "owner", r#""ten_a""#),
            ),
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "auditor", r#""""#),
            ),
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "auditor", "null").replace(r#""revision":1"#, r#""revision":0"#),
            ),
            (
                "operator-roles",
                "list",
                &[],
                page(
                    "operator_roles",
                    &[binding("arb_1", "auditor", "null")],
                    r#""arb_9""#,
                ),
            ),
            (
                "operator-roles",
                "list",
                &[],
                page("operators", &[binding("arb_1", "auditor", "null")], "null"),
            ),
        ];
        // A tenant ID holding a NUL (escaped), and an operator's ID that is
        // a reserved actor's (`deployment_operator`, `recovery_key:...`).
        cases.push((
            "operator-roles",
            "get",
            &["--binding", "arb_1"],
            binding("arb_1", "trust_admin", r#""ten\u0000a""#),
        ));
        for reserved in ["deployment_operator", "recovery_key:1"] {
            cases.push((
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "auditor", "null").replace("adm_1", reserved),
            ));
            cases.push((
                "operators",
                "list",
                &[],
                page("operators", &[operator(reserved)], "null"),
            ));
        }
        // A page answered to a get.
        cases.push((
            "operator-roles",
            "get",
            &["--binding", "arb_1"],
            shared("operator_roles_page"),
        ));
        // Each flag reaches its check: a get answered with another ID than
        // the one asked, a list answered with its `--after` itself.
        cases.extend([
            (
                "operators",
                "get",
                &["--operator", "adm_2"][..],
                operator("adm_1"),
            ),
            (
                "credentials",
                "get",
                &["--operator", "adm_1", "--credential", "crd_2"],
                credential("adm_1", identity, "enabled", "null"),
            ),
            (
                "credentials",
                "list",
                &["--operator", "adm_1", "--after", "crd_1"],
                page(
                    "credentials",
                    &[summary("crd_1", "adm_1", "enabled", "null")],
                    "null",
                ),
            ),
            (
                "operator-roles",
                "list",
                &["--after", "arb_1"],
                page(
                    "operator_roles",
                    &[binding("arb_1", "auditor", "null")],
                    "null",
                ),
            ),
        ]);
        for (family, command, more, body) in &cases {
            let (run, _, _) = ask_read(
                &words(family, command),
                more,
                response("200 OK", body),
                &hidden,
            );
            assert_eq!(
                run,
                unchanged(&format!("remote {family} {command}")),
                "{body}"
            );
        }
        // The rules' other sides are taken: a disabled credential not
        // revoked, an auditor of a tenant, a client admin of one, an
        // operator's ID that only looks reserved (`recovery_key`).
        for (family, command, more, body) in [
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"][..],
                binding("arb_1", "auditor", "null").replace("adm_1", "recovery_key"),
            ),
            (
                "credentials",
                "get",
                &get_credential[..],
                credential("adm_1", identity, "disabled", "null"),
            ),
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "auditor", r#""ten_a""#),
            ),
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                binding("arb_1", "client_admin", r#""ten_a""#),
            ),
        ] {
            let (run, _, _) = ask_read(
                &words(family, command),
                more,
                response("200 OK", &body),
                &[],
            );
            assert_eq!(run.code, 0, "{body} {run:?}");
        }
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body; a get's 404 not the existing refusal.
    #[test]
    fn each_refusal_of_an_operator_read_is_exit_1() {
        // Each route's refusals as the service gives them: a 404 only where
        // the path names an ID (an operator, its credential, a binding; the
        // credentials list's operator too), never for the two instance
        // lists, which are refused 401 or 503 instead.
        let named: &[(&str, &str)] = &[
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
        ];
        let listed: &[(&str, &str)] = &[
            ("403 Forbidden", "forbidden"),
            ("401 Unauthorized", "unauthenticated"),
            ("503 Service Unavailable", "auth_unavailable"),
        ];
        for (family, command, more, refusals) in [
            ("operators", "list", &[][..], listed),
            ("operators", "get", &["--operator", "adm_1"], named),
            ("credentials", "list", &["--operator", "adm_1"], named),
            (
                "credentials",
                "get",
                &["--operator", "adm_1", "--credential", "crd_1"],
                named,
            ),
            ("operator-roles", "list", &[], listed),
            ("operator-roles", "get", &["--binding", "arb_1"], named),
        ] {
            for (status, code) in refusals {
                let error = response(status, &format!("{{\"error\":\"{code}\"}}"));
                let (run, seen, _) = ask_read(&words(family, command), more, error, &["adm_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote {family} {command}: refused by the server: {code}")
                    ),
                    "{family} {command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }

    // Mutant: a read whose output cannot be written taken as exit 0, or
    // given a write's line that something committed.
    #[test]
    fn an_operator_read_whose_output_is_read_only_is_exit_3() {
        for (family, command, more, body) in [
            ("operators", "list", &[][..], shared("operators_page")),
            (
                "credentials",
                "get",
                &["--operator", "adm_1", "--credential", "crd_1"],
                shared("credential"),
            ),
            (
                "operator-roles",
                "get",
                &["--binding", "arb_1"],
                shared("role_binding_instance"),
            ),
        ] {
            let fixture = tls_fixture();
            let files = Files::new(&fixture, "client_ed25519");
            let read_only = files.ca.with_file_name("read-only.txt");
            fs::write(&read_only, b"").unwrap();
            let server = Server::start(Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", &body)]),
            ));
            let host = server.endpoint();
            let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
            let arguments = read_command(
                &words(family, command),
                &host,
                [&paths[0], &paths[1], &paths[2]],
                more,
            );
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
                .args(&arguments)
                .stdin(std::process::Stdio::null())
                .stdout(fs::File::open(&read_only).unwrap())
                .stderr(std::process::Stdio::piped())
                .output()
                .unwrap();
            assert!(fs::read(&read_only).unwrap().is_empty());
            assert_eq!(server.seen().requests.len(), 2);
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(3), "{family} {stderr}");
            assert!(
                stderr.starts_with("skyoauth-operator: the output cannot be written ("),
                "{stderr}"
            );
            assert!(stderr.ends_with(")\n"), "{stderr}");
            assert_eq!(stderr.lines().count(), 1, "{stderr}");
            assert!(!stderr.contains(&host), "{stderr}");
        }
    }
}
