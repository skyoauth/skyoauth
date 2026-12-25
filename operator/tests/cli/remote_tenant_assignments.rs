//! The tenant assignment reads (docs/proposals/operator-cli-remote.md,
//! S10b-2: `remote tenant-assignments list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--resource-server` required by both, `--assignment` by the get,
//! `--resource-server`, `--assignment` and `--after` checked as path values
//! (either form), each flag of another read refused (`--tenant` and
//! `--limit` among them), each ID once, no other command; and the help.
//! Unix: against `exchange`'s in-process TLS server, the request's exact
//! path (under the resource server, `after` alone as its query, never a
//! `limit`), the shared fixture's tenant assignments printed (`--json` too,
//! the lists' duplicates and order kept, the short disable's `null`
//! versions), the page's `next` and advance rules, the get's IDs and the
//! `resource_server_id` pinned to `--resource-server`, the column rules of
//! a member, the catalogue's refusals (exit 1) and a body of another shape
//! (exit 6). Every run is checked as `super::remote::remote` checks one,
//! and a failure prints no byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "tenant-assignments";

/// The flags of a get that parse.
const GET: [&str; 4] = ["--resource-server", "rsrv_1", "--assignment", "ata_1"];

// Mutants: `--resource-server` or `--assignment` made optional;
// `PathValue::parse` not called for a flag (a bad ID taken), or its bound
// of 128 bytes off by one; the `--flag=VALUE` form refused; a flag of
// another read taken (a `--tenant` or a `--limit` among them, `--after` on
// the get, `--assignment` on the list); the "more than once" check
// dropped; another command taken.
#[test]
fn a_tenant_assignment_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(
            &unread(FAMILY, "list", &["--resource-server", "rsrv_1"]),
            &[]
        ),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &GET), &[]),
        parsed(FAMILY, "get")
    );
    for (command, more) in [
        ("list", &[][..]),
        ("list", &["--after", "ata_1"]),
        ("get", &["--assignment", "ata_1"]),
    ] {
        assert_eq!(
            remote(&unread(FAMILY, command, more), &[]),
            usage("--resource-server is required"),
            "{command}"
        );
    }
    assert_eq!(
        remote(
            &unread(FAMILY, "get", &["--resource-server", "rsrv_1"]),
            &[]
        ),
        usage("--assignment is required")
    );
    let long = "a".repeat(128);
    let too_long = "a".repeat(129);
    for (command, flag) in [
        ("list", "--after"),
        ("list", "--resource-server"),
        ("get", "--resource-server"),
        ("get", "--assignment"),
    ] {
        let own: Vec<&str> = if command == "get" {
            GET.to_vec()
        } else {
            vec!["--resource-server", "rsrv_1"]
        };
        // `own` without `flag`, then `flag VALUE`.
        let with = |value: &str| -> Vec<String> {
            let mut more: Vec<String> = own
                .chunks(2)
                .filter(|pair| pair[0] != flag)
                .flatten()
                .map(|text| (*text).to_owned())
                .collect();
            more.extend([flag.to_owned(), value.to_owned()]);
            more
        };
        let run_with = |more: &[String]| {
            let more: Vec<&str> = more.iter().map(String::as_str).collect();
            remote(&unread(FAMILY, command, &more), &[])
        };
        for value in [long.as_str(), "ata_1", "-x", "a--"] {
            assert_eq!(
                run_with(&with(value)),
                parsed(FAMILY, command),
                "{command} {flag} {value}"
            );
        }
        let mut joined = with("x");
        joined.truncate(joined.len() - 2);
        joined.push(format!("{flag}=--x"));
        assert_eq!(
            run_with(&joined),
            parsed(FAMILY, command),
            "{command} {flag}"
        );
        for value in ["Ata_1", "ata 1", "ata/1", "ata.1", "\u{e9}", &too_long] {
            assert_eq!(
                run_with(&with(value)),
                usage(&format!(
                    "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
                )),
                "{command} {flag} {value}"
            );
        }
        let mut twice = with("ata_1");
        twice.extend([flag.to_owned(), "ata_1".to_owned()]);
        assert_eq!(
            run_with(&twice),
            usage(&format!("{flag} is given more than once")),
            "{command} {flag}"
        );
    }
    for (command, others) in [
        (
            "get",
            &["--after", "--tenant", "--limit", "--entry", "--body"][..],
        ),
        (
            "list",
            &["--assignment", "--tenant", "--limit", "--binding"],
        ),
    ] {
        let name = format!("remote tenant-assignments {command}");
        let own: &[&str] = if command == "get" {
            &GET
        } else {
            &["--resource-server", "rsrv_1"]
        };
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("{name} has no flag {other}")),
                "{name} {other}"
            );
        }
    }
    // No other command (the writes are `remote_tenant_assignment_writes`'s).
    for command in ["enable", "List", "Get", "delete", "approve"] {
        assert_eq!(
            remote(&["remote", "tenant-assignments", command], &[]),
            usage("unknown remote tenant-assignments command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "tenant-assignments"], &[]),
        usage("remote tenant-assignments needs a command (argument 3)")
    );
    for family in [
        "tenant-assignment",
        "tenant_assignments",
        "assignments",
        "audience-assignments",
    ] {
        assert_eq!(
            remote(&["remote", family, "list"], &[]),
            usage("unknown remote command (argument 2)"),
            "{family}"
        );
    }
}

// Mutant: the commands' lines or their paragraph dropped from the help;
// the family's help arms dropped.
#[test]
fn the_help_shows_the_tenant_assignment_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote tenant-assignments list CONN\n      \
         --resource-server ID [--after ID]                            (Unix only)",
        "skyoauth-operator remote tenant-assignments get CONN\n      \
         --resource-server ID --assignment ID                         (Unix only)",
        "remote tenant-assignments reads the tenant assignments of\n\
         --resource-server (required)",
        "get takes its ID as\n--assignment (an ID as --after is);",
        "operator_roles: N, resource_servers: N,\ntenant_assignments: N, actions: N, \
         checker_identities: N, tenants: N,\nprincipals: N, services: N, bindings: N, grants: N)",
        "a tenant assignment, an action or a checker of the --resource-server (its\n\
         resource_server_id);",
        "a tenant assignment's\ntenant_id not empty",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "tenant-assignments", "--help"],
        vec!["remote", "tenant-assignments", "help"],
        vec!["remote", "tenant-assignments", "list", "-h"],
        vec![
            "remote",
            "tenant-assignments",
            "get",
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
    use serde_json::Value;

    use super::{FAMILY, GET};
    use crate::{
        cli::{
            Run,
            remote::{
                UNCHANGED_NEXT,
                unix::{ask_read, failed, json_ok, ok, request, shared},
            },
        },
        remote::exchange::response,
    };

    // The shared bodies read here: `tenant_assignment`, whose lists hold
    // duplicates out of order and whose versions hold a negative fraction;
    // `tenant_assignment_disabled`, the short disable's answer, its
    // versions `null`.

    /// A tenant assignment `id` of the tenant `tenant` (JSON text) to
    /// `rsrv_1`.
    fn assignment(id: &str, tenant: &str) -> String {
        format!(
            r#"{{"id":"{id}","resource_server_id":"rsrv_1","tenant_id":{tenant},"allowed_profiles":["wif"],"allowed_scopes":["read"],"constraint_versions":[],"status":"enabled","revision":1}}"#
        )
    }

    /// A page of `assignments` with `next` (JSON).
    fn page(assignments: &[String], next: &str) -> String {
        format!(
            r#"{{"tenant_assignments":[{}],"next":{next}}}"#,
            assignments.join(",")
        )
    }

    /// The shared tenant assignment's text lines, without `result`.
    const ASSIGNMENT_TEXT: &str = "id: \"ata_1\"\n\
        resource_server_id: \"rsrv_1\"\n\
        tenant_id: \"ten_a\"\n\
        allowed_profiles: [\"wif\",\"human_session\",\"wif\"]\n\
        allowed_scopes: [\"write:all\",\"read\",\"read\"]\n\
        constraint_versions: [{\"v\":2},[],-1.5]\n\
        status: \"enabled\"\n\
        revision: 1\n";

    const ASSIGNMENTS: &str = "/admin/v1/resource-servers/rsrv_1/tenant-assignments";

    // Mutants: the list's or the get's path wrong (under a tenant, the
    // resource server or the assignment dropped); `after` not sent, or a
    // `limit` sent; a member printed in another form, out of order or left
    // out; a list's duplicates dropped or reordered; `--json` ignored; the
    // short disable's `null` versions refused; the page's `next` refused
    // although it is its last ID.
    #[test]
    fn each_tenant_assignment_read_sends_its_request_and_prints_its_answer() {
        let object = shared("tenant_assignment");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{ASSIGNMENT_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{ASSIGNMENTS}/ata_1"))
        );
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--resource-server=rsrv_1", "--assignment=ata_1", "--json"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["allowed_scopes"][2], "read");

        let disabled = shared("tenant_assignment_disabled");
        let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", &disabled), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.ends_with(
                "constraint_versions: null\nstatus: \"disabled\"\nrevision: 2\nresult: ok\n"
            ),
            "{run:?}"
        );

        let listed = page(
            &[object.clone(), assignment("ata_2", "\"ten_b\"")],
            r#""ata_2""#,
        );
        let list = ["--resource-server", "rsrv_1"];
        let (run, seen, host) = ask_read(FAMILY, "list", &list, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "tenant_assignments: 2\ntenant_assignments[0].id: \"ata_1\"\n\
                 tenant_assignments[0].resource_server_id: \"rsrv_1\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout
                .ends_with("tenant_assignments[1].revision: 1\nnext: \"ata_2\"\nresult: ok\n"),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, ASSIGNMENTS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for after in [
            ["--resource-server", "rsrv_1", "--after", "ata_0"],
            ["--after=ata_0", "--json", "--resource-server", "rsrv_1"],
        ] {
            let (run, seen, host) =
                ask_read(FAMILY, "list", &after, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if after[1] == "--json" {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "ata_2");
                assert_eq!(
                    shown["tenant_assignments"][0]["allowed_profiles"][1],
                    "human_session"
                );
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{ASSIGNMENTS}?after=ata_0"))
            );
        }
        // The last page, empty.
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--resource-server", "rsrv_1", "--after", "ata_2"],
            response("200 OK", r#"{"tenant_assignments":[],"next":null}"#),
            &[],
        );
        assert_eq!(
            run,
            ok("tenant_assignments: 0\nnext: null\nresult: ok\n".to_owned())
        );
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote tenant-assignments {command}: the request was sent, \
                 but its response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an empty tenant, a profile or a status outside their
    // names, a scope with a space, versions not an array or `null`, a
    // revision of 0, an empty ID); an assignment of another resource server
    // taken; a get's `id` not compared with `--assignment`; a page's IDs not
    // increasing, at or below `--after`, or its `next` not its last ID (an
    // empty page's included); a shape failure mapped to exit 1, or printing
    // a byte of the answer.
    #[test]
    fn every_shape_failure_of_a_tenant_assignment_read_is_exit_6() {
        let tenant = "\"leak-marker\"";
        let good = assignment("ata_1", tenant);
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let bad_assignments = [
            swap(tenant, "\"\""),
            swap(tenant, "null"),
            swap(r#""rsrv_1""#, r#""rsrv_2""#),
            swap(r#""rsrv_1""#, "null"),
            swap(r#"["wif"]"#, r#"["WIF"]"#),
            swap(r#"["read"]"#, r#"["a b"]"#),
            swap(r#""constraint_versions":[]"#, r#""constraint_versions":{}"#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"ata_1""#, r#""id":"""#),
            swap(r#","revision":1}"#, r#","revision":1,"audience":null}"#),
            swap(r#""allowed_scopes""#, r#""scopes""#),
            swap(
                r#""status":"enabled","revision":1"#,
                r#""revision":1,"status":"enabled""#,
            ),
        ];
        let hidden = ["leak-marker", "ata_", "rsrv_"];
        for element in &bad_assignments {
            let (run, _, _) = ask_read(
                FAMILY,
                "list",
                &["--resource-server", "rsrv_1"],
                response("200 OK", &page(std::slice::from_ref(element), "null")),
                &hidden,
            );
            assert_eq!(run, unchanged("list"), "{element}");
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", element), &hidden);
            assert_eq!(run, unchanged("get"), "{element}");
        }
        let two = [good.clone(), assignment("ata_2", tenant)];
        let list = ["--resource-server", "rsrv_1"];
        let after = ["--resource-server", "rsrv_1", "--after", "ata_1"];
        for (body, more) in [
            (page(&two, r#""ata_1""#), &list[..]),
            (page(&two, r#""ata_3""#), &list),
            (page(&[], r#""ata_1""#), &list),
            (page(&[two[1].clone(), two[0].clone()], "null"), &list),
            (page(&two, "null"), &after),
            (format!(r#"{{"assignments":[{good}],"next":null}}"#), &list),
            (good.clone(), &list),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another assignment or another resource server's, or
        // answered with a page.
        for (asked, body) in [
            (
                ["--resource-server", "rsrv_1", "--assignment", "ata_2"],
                good.clone(),
            ),
            (
                ["--resource-server", "rsrv_2", "--assignment", "ata_1"],
                good.clone(),
            ),
            (GET, page(std::slice::from_ref(&good), "null")),
        ] {
            let (run, _, _) = ask_read(
                FAMILY,
                "get",
                &asked,
                response("200 OK", &body),
                &["leak-marker"],
            );
            assert_eq!(run, unchanged("get"), "{asked:?} {body}");
        }
        // A list of another resource server's assignments.
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--resource-server", "rsrv_2"],
            response("200 OK", &page(&two, "null")),
            &["leak-marker"],
        );
        assert_eq!(run, unchanged("list"));
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_tenant_assignment_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [
                ("get", &GET[..]),
                ("list", &["--resource-server", "rsrv_1"]),
            ] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["ata_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!(
                            "remote tenant-assignments {command}: refused by the server: {code}"
                        )
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
