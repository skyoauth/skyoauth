//! The resource server reads (docs/proposals/operator-cli-remote.md,
//! S10b-1: `remote resource-servers list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--resource-server` required by the get, `--after` and
//! `--resource-server` checked as path values (either form), each flag of
//! another read refused (`--tenant` and `--limit` among them), each ID
//! once, no other command; and the help. Unix: against `exchange`'s
//! in-process TLS server, the request's exact path (`after` alone as its
//! query, never a `limit`), the shared fixture's resource servers printed
//! (`--json` too, the name as received and escaped as every string is, the
//! short disable's `null` versions), the page's `next` and advance rules,
//! the get's `--resource-server`, the column rules of a member, the
//! catalogue's refusals (exit 1) and a body of another shape (exit 6).
//! Every run is checked as `super::remote::remote` checks one, and a
//! failure prints no byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "resource-servers";

// Mutants: `--resource-server` made optional; `PathValue::parse` not
// called for `--resource-server` or `--after` (a bad ID taken), or its
// bound of 128 bytes off by one; the `--flag=VALUE` form refused; a flag of
// another read taken (a `--tenant` or a `--limit` among them, `--after` on
// the get, `--resource-server` on the list); the "more than once" check
// dropped; another command taken.
#[test]
fn a_resource_server_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &[]), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(
            &unread(FAMILY, "get", &["--resource-server", "rsrv_1"]),
            &[]
        ),
        parsed(FAMILY, "get")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &[]), &[]),
        usage("--resource-server is required")
    );
    let long = "a".repeat(128);
    let too_long = "a".repeat(129);
    for (command, flag) in [("list", "--after"), ("get", "--resource-server")] {
        for value in [long.as_str(), "rsrv_1", "-x", "a--"] {
            assert_eq!(
                remote(&unread(FAMILY, command, &[flag, value]), &[]),
                parsed(FAMILY, command),
                "{flag} {value}"
            );
        }
        assert_eq!(
            remote(&unread(FAMILY, command, &[&format!("{flag}=--x")]), &[]),
            parsed(FAMILY, command),
            "{flag}"
        );
        for value in ["Rsrv_1", "rsrv 1", "rsrv/1", "rsrv.1", "\u{e9}", &too_long] {
            assert_eq!(
                remote(&unread(FAMILY, command, &[flag, value]), &[]),
                usage(&format!(
                    "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
                )),
                "{flag} {value}"
            );
        }
        let name = format!("remote resource-servers {command}");
        let own: &[&str] = if command == "get" {
            &["--resource-server", "rsrv_1"]
        } else {
            &[]
        };
        let others: &[&str] = if command == "get" {
            &["--after", "--tenant", "--limit", "--entry", "--body"]
        } else {
            &["--resource-server", "--tenant", "--limit", "--binding"]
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
        assert_eq!(
            remote(
                &unread(FAMILY, command, &[flag, "rsrv_1", flag, "rsrv_1"]),
                &[]
            ),
            usage(&format!("{flag} is given more than once")),
            "{name}"
        );
    }
    // No other command (the writes are `remote_resource_server_writes`'s).
    for command in ["enable", "List", "Get", "delete", "approve"] {
        assert_eq!(
            remote(&["remote", "resource-servers", command], &[]),
            usage("unknown remote resource-servers command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "resource-servers"], &[]),
        usage("remote resource-servers needs a command (argument 3)")
    );
    for family in ["resource-server", "resource_servers", "resourceservers"] {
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
fn the_help_shows_the_resource_server_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote resource-servers list CONN [--after ID] (Unix only)",
        "skyoauth-operator remote resource-servers get CONN\n      \
         --resource-server ID                                         (Unix only)",
        "remote resource-servers reads the instance's resource servers (no\n--tenant)",
        "get takes its ID as --resource-server (an ID as\n--after is)",
        "operator_roles: N, resource_servers: N,\ntenant_assignments: N, actions: N, \
         checker_identities: N, tenants: N,\nprincipals: N, services: N, bindings: N, grants: N)",
        "its scopes each\nprintable ASCII but space",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "resource-servers", "--help"],
        vec!["remote", "resource-servers", "help"],
        vec!["remote", "resource-servers", "list", "-h"],
        vec![
            "remote",
            "resource-servers",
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

    use super::FAMILY;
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

    // The shared bodies read here: `resource_server`, whose name holds a
    // quote and a non-ASCII character and whose versions hold a number
    // with an exponent; `resource_server_disabled`, the short disable's
    // answer, its versions `null`.

    /// A resource server `id` of `audience` (JSON text).
    fn server(id: &str, audience: &str) -> String {
        format!(
            r#"{{"id":"{id}","audience":{audience},"name":"api","allowed_profiles":["wif"],"scopes":["read"],"constraint_versions":[],"status":"enabled","revision":1}}"#
        )
    }

    /// A page of `servers` with `next` (JSON).
    fn page(servers: &[String], next: &str) -> String {
        format!(
            r#"{{"resource_servers":[{}],"next":{next}}}"#,
            servers.join(",")
        )
    }

    /// The shared resource server's text lines, without `result`.
    const SERVER_TEXT: &str = "id: \"rsrv_1\"\n\
        audience: \"https://api.example.com\"\n\
        name: \"API \\\"one\\\" \\u{e9}\"\n\
        allowed_profiles: [\"human_session\",\"wif\"]\n\
        scopes: [\"read\",\"write:all\"]\n\
        constraint_versions: [{\"v\":1},null,1.8446744073709552e+19]\n\
        status: \"enabled\"\n\
        revision: 1\n";

    // Mutants: the list's or the get's path wrong (under a tenant, the
    // resource server dropped); `after` not sent, or a `limit` sent; a
    // member printed in another form, out of order or left out; the name
    // not printed as received (its quote or non-ASCII character not
    // escaped as every string is); `--json` ignored; the short disable's
    // `null` versions refused; the page's `next` refused although it is its
    // last ID.
    #[test]
    fn each_resource_server_read_sends_its_request_and_prints_its_answer() {
        let object = shared("resource_server");
        let (run, seen, host) = ask_read(
            FAMILY,
            "get",
            &["--resource-server", "rsrv_1"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(run, ok(format!("{SERVER_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/resource-servers/rsrv_1")
        );
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--resource-server=rsrv_1", "--json"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["name"], "API \"one\" \u{e9}");

        let disabled = shared("resource_server_disabled");
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--resource-server", "rsrv_1"],
            response("200 OK", &disabled),
            &[],
        );
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.ends_with(
                "constraint_versions: null\nstatus: \"disabled\"\nrevision: 2\nresult: ok\n"
            ),
            "{run:?}"
        );

        let listed = page(
            &[object.clone(), server("rsrv_2", "\"https://b.example\"")],
            r#""rsrv_2""#,
        );
        let (run, seen, host) = ask_read(FAMILY, "list", &[], response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "resource_servers: 2\nresource_servers[0].id: \"rsrv_1\"\n\
                 resource_servers[0].audience: \"https://api.example.com\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout
                .ends_with("resource_servers[1].revision: 1\nnext: \"rsrv_2\"\nresult: ok\n"),
            "{run:?}"
        );
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/resource-servers")
        );
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for after in [["--after", "rsrv_0"], ["--after=rsrv_0", "--json"]] {
            let (run, seen, host) =
                ask_read(FAMILY, "list", &after, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if after[1] == "--json" {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "rsrv_2");
                assert_eq!(shown["resource_servers"][0]["scopes"][1], "write:all");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, "/admin/v1/resource-servers?after=rsrv_0")
            );
        }
        // The last page, empty.
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--after", "rsrv_2"],
            response("200 OK", r#"{"resource_servers":[],"next":null}"#),
            &[],
        );
        assert_eq!(
            run,
            ok("resource_servers: 0\nnext: null\nresult: ok\n".to_owned())
        );
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote resource-servers {command}: the request was sent, but \
                 its response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an audience the column refuses, an empty name, a profile
    // or a status outside their names, a scope with a space, versions not
    // an array or `null`, a revision of 0, an empty ID); a get's `id` not
    // compared with `--resource-server`; a page's IDs not increasing, at
    // or below `--after`, or its `next` not its last ID (an empty page's
    // included); a shape failure mapped to exit 1, or printing a byte of
    // the answer.
    #[test]
    fn every_shape_failure_of_a_resource_server_read_is_exit_6() {
        let audience = "\"https://leak-marker.example/x\"";
        let good = server("rsrv_1", audience);
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let bad_servers = [
            swap(audience, "\"https://leak-marker.example/ x\""),
            swap(audience, "\"\""),
            swap(audience, "null"),
            swap(r#""name":"api""#, r#""name":"""#),
            swap(r#"["wif"]"#, r#"["WIF"]"#),
            swap(r#"["read"]"#, r#"["a b"]"#),
            swap(r#""constraint_versions":[]"#, r#""constraint_versions":{}"#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"rsrv_1""#, r#""id":"""#),
            swap(r#","revision":1}"#, r#","revision":1,"tenant_id":null}"#),
            swap(
                r#""status":"enabled","revision":1"#,
                r#""revision":1,"status":"enabled""#,
            ),
        ];
        let hidden = ["leak-marker", "rsrv_"];
        for element in &bad_servers {
            let (run, _, _) = ask_read(
                FAMILY,
                "list",
                &[],
                response("200 OK", &page(std::slice::from_ref(element), "null")),
                &hidden,
            );
            assert_eq!(run, unchanged("list"), "{element}");
            let (run, _, _) = ask_read(
                FAMILY,
                "get",
                &["--resource-server", "rsrv_1"],
                response("200 OK", element),
                &hidden,
            );
            assert_eq!(run, unchanged("get"), "{element}");
        }
        let two = [good.clone(), server("rsrv_2", audience)];
        for (body, more) in [
            (page(&two, r#""rsrv_1""#), &[][..]),
            (page(&two, r#""rsrv_3""#), &[]),
            (page(&[], r#""rsrv_1""#), &[]),
            (page(&[two[1].clone(), two[0].clone()], "null"), &[]),
            (page(&two, "null"), &["--after", "rsrv_1"]),
            (format!(r#"{{"servers":[{good}],"next":null}}"#), &[]),
            (good.clone(), &[]),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another resource server, or answered with a page.
        for (asked, body) in [
            ("rsrv_2", good.clone()),
            ("rsrv_1", page(std::slice::from_ref(&good), "null")),
        ] {
            let (run, _, _) = ask_read(
                FAMILY,
                "get",
                &["--resource-server", asked],
                response("200 OK", &body),
                &["leak-marker"],
            );
            assert_eq!(run, unchanged("get"), "{asked} {body}");
        }
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_resource_server_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &["--resource-server", "rsrv_1"][..]), ("list", &[])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["rsrv_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!(
                            "remote resource-servers {command}: refused by the server: {code}"
                        )
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
