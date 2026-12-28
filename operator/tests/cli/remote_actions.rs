//! The action reads (docs/proposals/operator-cli-remote.md, S10b-3:
//! `remote actions list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--resource-server` required by both, `--action` by the get,
//! `--resource-server`, `--action` and `--after` checked as path values
//! (either form), each flag of another read refused (`--tenant`,
//! `--assignment` and `--limit` among them), each ID once, no other
//! command (no `disable`); and the help. Unix: against `exchange`'s
//! in-process TLS server, the request's exact path (under the resource
//! server, `after` alone as its query, never a `limit`), the shared
//! fixture's action printed (`--json` too, the lists' duplicates and order
//! kept, `live_check_required` a boolean, the stream settings as stored),
//! the page's `next` and advance
//! rules, the get's IDs and the `resource_server_id` pinned to
//! `--resource-server`, the column rules of a member, the catalogue's
//! refusals (exit 1) and a body of another shape (exit 6). Every run is
//! checked as `super::remote::remote` checks one, and a failure prints no
//! byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "actions";

/// The flags of a get that parse.
const GET: [&str; 4] = ["--resource-server", "rsrv_1", "--action", "act_1"];

// Mutants: `--resource-server` or `--action` made optional;
// `PathValue::parse` not called for a flag (a bad ID taken), or its bound
// of 128 bytes off by one; the `--flag=VALUE` form refused; a flag of
// another read taken (a `--tenant`, an `--assignment` or a `--limit`
// among them, `--after` on the get, `--action` on the list); the "more
// than once" check dropped; another command taken (a `disable` among
// them).
#[test]
fn an_action_read_takes_its_own_flags_each_once() {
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
        ("list", &["--after", "act_1"]),
        ("get", &["--action", "act_1"]),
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
        usage("--action is required")
    );
    let long = "a".repeat(128);
    let too_long = "a".repeat(129);
    for (command, flag) in [
        ("list", "--after"),
        ("list", "--resource-server"),
        ("get", "--resource-server"),
        ("get", "--action"),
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
        for value in [long.as_str(), "act_1", "-x", "a--"] {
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
        for value in ["Act_1", "act 1", "act/1", "act.1", "\u{e9}", &too_long] {
            assert_eq!(
                run_with(&with(value)),
                usage(&format!(
                    "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
                )),
                "{command} {flag} {value}"
            );
        }
        let mut twice = with("act_1");
        twice.extend([flag.to_owned(), "act_1".to_owned()]);
        assert_eq!(
            run_with(&twice),
            usage(&format!("{flag} is given more than once")),
            "{command} {flag}"
        );
    }
    for (command, others) in [
        (
            "get",
            &["--after", "--tenant", "--limit", "--assignment", "--body"][..],
        ),
        ("list", &["--action", "--tenant", "--limit", "--assignment"]),
    ] {
        let name = format!("remote actions {command}");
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
    // No other command (the writes are `remote_action_writes`'s; the
    // service serves no short disable of an action).
    for command in ["disable", "enable", "List", "Get", "delete", "approve"] {
        assert_eq!(
            remote(&["remote", "actions", command], &[]),
            usage("unknown remote actions command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "actions"], &[]),
        usage("remote actions needs a command (argument 3)")
    );
    for family in ["action", "Actions", "resource-actions", "actions-list"] {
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
fn the_help_shows_the_action_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote actions list CONN --resource-server ID\n      {:<61}(Unix only)",
        "[--after ID]"
    );
    let get = format!(
        "skyoauth-operator remote actions get CONN --resource-server ID\n      {:<61}(Unix only)",
        "--action ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote tenant-assignments list and get, remote actions list and get,\nremote checkers \
         list and get, remote tenants list and get, remote\nprincipals list and get, remote \
         services list and get, remote bindings\nlist and get and remote grants list and get are \
         reads",
        "remote actions reads the actions of\n--resource-server (required)",
        "get takes its ID as --action (an ID as --after is);",
        "tenant_assignments: N, actions: N, checker_identities: N, tenants: N,\nprincipals: \
         N, services: N, bindings: N, grants: N),\nthe",
        "a tenant assignment, an action or a checker of the --resource-server (its\n\
         resource_server_id);",
        "an action's action_name as an\nentry's exact_destination",
        "required_resource_dimensions, live_check_required, stream_capable,\n\
         max_stream_duration_seconds, max_session_lease_seconds, status and\nrevision,",
        "its live_check_required and\nstream_capable true or false, its \
         max_stream_duration_seconds 1 to 3600 or\nnull, its max_session_lease_seconds 1 to 15, \
         no other member null;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "actions", "--help"],
        vec!["remote", "actions", "help"],
        vec!["remote", "actions", "list", "-h"],
        vec![
            "remote",
            "actions",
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

    // The shared body read here: `action`, whose `action_name` holds an
    // escaped quote and a non-ASCII character and whose lists hold
    // duplicates out of order.

    /// An action `id` named `name` (JSON text) of `rsrv_1`.
    fn action(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","resource_server_id":"rsrv_1","action_name":{name},"required_scopes":["read"],"accepted_profiles":["wif"],"required_resource_dimensions":[],"live_check_required":false,"stream_capable":false,"max_stream_duration_seconds":null,"max_session_lease_seconds":15,"status":"enabled","revision":1}}"#
        )
    }

    /// A page of `actions` with `next` (JSON).
    fn page(actions: &[String], next: &str) -> String {
        format!(r#"{{"actions":[{}],"next":{next}}}"#, actions.join(","))
    }

    /// The shared action's text lines, without `result`.
    const ACTION_TEXT: &str = "id: \"act_1\"\n\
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
        revision: 1\n";

    const ACTIONS: &str = "/admin/v1/resource-servers/rsrv_1/actions";

    // Mutants: the list's or the get's path wrong (under a tenant, the
    // resource server or the action dropped, the tenant assignments'
    // path); `after` not sent, or a `limit` sent; a member printed in
    // another form, out of order or left out; a list's duplicates dropped
    // or reordered; `--json` ignored; the page's `next` refused although it
    // is its last ID.
    #[test]
    fn each_action_read_sends_its_request_and_prints_its_answer() {
        let object = shared("action");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{ACTION_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{ACTIONS}/act_1"))
        );
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--resource-server=rsrv_1", "--action=act_1", "--json"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["required_resource_dimensions"][2], "tenant");
        assert_eq!(shown["live_check_required"], true);

        let listed = page(&[object.clone(), action("act_2", "\"b\"")], r#""act_2""#);
        let list = ["--resource-server", "rsrv_1"];
        let (run, seen, host) = ask_read(FAMILY, "list", &list, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "actions: 2\nactions[0].id: \"act_1\"\nactions[0].resource_server_id: \"rsrv_1\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "actions[1].live_check_required: false\nactions[1].stream_capable: false\n\
                 actions[1].max_stream_duration_seconds: null\n\
                 actions[1].max_session_lease_seconds: 15\nactions[1].status: \"enabled\"\n\
                 actions[1].revision: 1\nnext: \"act_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, ACTIONS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for after in [
            ["--resource-server", "rsrv_1", "--after", "act_0"],
            ["--after=act_0", "--json", "--resource-server", "rsrv_1"],
        ] {
            let (run, seen, host) =
                ask_read(FAMILY, "list", &after, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if after[1] == "--json" {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "act_2");
                assert_eq!(shown["actions"][0]["accepted_profiles"][1], "wif");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{ACTIONS}?after=act_0"))
            );
        }
        // The last page, empty.
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--resource-server", "rsrv_1", "--after", "act_2"],
            response("200 OK", r#"{"actions":[],"next":null}"#),
            &[],
        );
        assert_eq!(run, ok("actions: 0\nnext: null\nresult: ok\n".to_owned()));
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote actions {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an empty or spaced `action_name`, a profile or a status
    // outside their names, a scope with a space, an empty dimension or one
    // with a NUL, `live_check_required` or `stream_capable` not a boolean,
    // a duration or a lease out of its range, a `null` or missing lease, a
    // revision of 0, an empty ID);
    // an action of another resource server taken; a get's `id` not
    // compared with `--action`; a page's IDs not increasing, at or below
    // `--after`, or its `next` not its last ID (an empty page's included);
    // a shape failure mapped to exit 1, or printing a byte of the answer.
    #[test]
    fn every_shape_failure_of_an_action_read_is_exit_6() {
        let name = "\"leak-marker\"";
        let good = action("act_1", name);
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let bad_actions = [
            swap(name, "\"\""),
            swap(name, "\"leak marker\""),
            swap(name, "null"),
            swap(r#""rsrv_1""#, r#""rsrv_2""#),
            swap(r#""rsrv_1""#, "null"),
            swap(r#"["wif"]"#, r#"["WIF"]"#),
            swap(r#"["read"]"#, r#"["a b"]"#),
            swap(
                r#""required_resource_dimensions":[]"#,
                r#""required_resource_dimensions":[""]"#,
            ),
            swap(
                r#""required_resource_dimensions":[]"#,
                r#""required_resource_dimensions":null"#,
            ),
            // A NUL, which no `jsonb` string holds.
            swap(
                r#""required_resource_dimensions":[]"#,
                r#""required_resource_dimensions":["a\u0000b"]"#,
            ),
            swap(
                r#""live_check_required":false"#,
                r#""live_check_required":"false""#,
            ),
            swap(
                r#""live_check_required":false"#,
                r#""live_check_required":0"#,
            ),
            swap(r#""stream_capable":false"#, r#""stream_capable":null"#),
            // A duration on an action that admits no stream.
            swap(
                r#""max_stream_duration_seconds":null"#,
                r#""max_stream_duration_seconds":1"#,
            ),
            swap(
                r#""max_stream_duration_seconds":null"#,
                r#""max_stream_duration_seconds":0"#,
            ),
            swap(
                r#""max_stream_duration_seconds":null"#,
                r#""max_stream_duration_seconds":3601"#,
            ),
            swap(
                r#""max_session_lease_seconds":15"#,
                r#""max_session_lease_seconds":16"#,
            ),
            swap(
                r#""max_session_lease_seconds":15"#,
                r#""max_session_lease_seconds":0"#,
            ),
            swap(
                r#""max_session_lease_seconds":15"#,
                r#""max_session_lease_seconds":null"#,
            ),
            swap(r#","max_session_lease_seconds":15"#, ""),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"act_1""#, r#""id":"""#),
            swap(r#","revision":1}"#, r#","revision":1,"tenant_id":null}"#),
            swap(r#""required_scopes""#, r#""scopes""#),
            swap(
                r#""status":"enabled","revision":1"#,
                r#""revision":1,"status":"enabled""#,
            ),
        ];
        let hidden = ["leak-marker", "act_", "rsrv_"];
        for element in &bad_actions {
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
        let two = [good.clone(), action("act_2", name)];
        let list = ["--resource-server", "rsrv_1"];
        let after = ["--resource-server", "rsrv_1", "--after", "act_1"];
        for (body, more) in [
            (page(&two, r#""act_1""#), &list[..]),
            (page(&two, r#""act_3""#), &list),
            (page(&[], r#""act_1""#), &list),
            (page(&[two[1].clone(), two[0].clone()], "null"), &list),
            (page(&two, "null"), &after),
            (
                format!(r#"{{"resource_actions":[{good}],"next":null}}"#),
                &list,
            ),
            (good.clone(), &list),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another action or another resource server's, or
        // answered with a page.
        for (asked, body) in [
            (
                ["--resource-server", "rsrv_1", "--action", "act_2"],
                good.clone(),
            ),
            (
                ["--resource-server", "rsrv_2", "--action", "act_1"],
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
        // A list of another resource server's actions.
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
    fn each_refusal_of_an_action_read_is_exit_1() {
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
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["act_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote actions {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
