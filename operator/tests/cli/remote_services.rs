//! The service identity reads (docs/proposals/workload-admin-routes.md,
//! S10b-7: `remote services list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--tenant` required by both, `--service` by the get, each checked as a
//! path value with `--after`, each flag of another read refused, each ID
//! once, no other command (no `enable`, no `delete`, `audiences` only with
//! `add` or `remove`); and the help. Unix: against `exchange`'s in-process
//! TLS server, the request's exact path (the tenant's services, `after`
//! alone as its query), the shared fixture's service identities printed
//! (`--json` too), the page's `next` and advance rules, the get's IDs, the
//! column rules of a member (a name empty, over 2048 bytes or holding a
//! space or a control character, a scope outside the scope syntax,
//! constraints neither an object nor `null`, audiences out of order,
//! repeated, empty, over 255 bytes or holding a NUL), the catalogue's
//! refusals (exit 1) and a body of another shape (exit 6). Every run is
//! checked as `super::remote::remote` checks one, and a failure prints no
//! byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "services";

/// The flags of a list that parse.
const LIST: [&str; 2] = ["--tenant", "ten_a"];

/// The flags of a get that parse.
const GET: [&str; 4] = ["--tenant", "ten_a", "--service", "svc_1"];

// Mutants: `--tenant` made optional on either read, or `--service` on the
// get; `PathValue::parse` not called for a flag (a bad ID taken); a flag
// of another read taken (a `--principal`, a `--name` or a `--limit` among
// them, `--after` on the get, `--service` on the list); the "more than
// once" check dropped; another command taken (an `enable` among them).
#[test]
fn a_service_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &LIST), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(
            &unread(FAMILY, "list", &["--tenant=ten_a", "--after=svc_1"]),
            &[]
        ),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &GET), &[]),
        parsed(FAMILY, "get")
    );
    for (command, flags, missing) in [
        ("list", &[][..], "--tenant"),
        ("list", &["--after", "svc_1"][..], "--tenant"),
        ("get", &["--service", "svc_1"][..], "--tenant"),
        ("get", &["--tenant", "ten_a"][..], "--service"),
    ] {
        assert_eq!(
            remote(&unread(FAMILY, command, flags), &[]),
            usage(&format!("{missing} is required")),
            "{command} {flags:?}"
        );
    }
    for (command, at, value) in [
        ("list", 1, "Ten_a"),
        ("get", 1, "ten/a"),
        ("get", 3, "svc.1"),
        ("get", 3, "Svc_1"),
    ] {
        let mut flags = if command == "list" {
            LIST.to_vec()
        } else {
            GET.to_vec()
        };
        flags[at] = value;
        let flag = flags[at - 1];
        assert_eq!(
            remote(&unread(FAMILY, command, &flags), &[]),
            usage(&format!(
                "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
            )),
            "{command} {flag}"
        );
    }
    let mut after = LIST.to_vec();
    after.extend(["--after", "svc.1"]);
    assert_eq!(
        remote(&unread(FAMILY, "list", &after), &[]),
        usage("--after is refused: not 1 to 128 bytes of 0-9, a-z, _ and -")
    );
    for flag in ["--tenant", "--service"] {
        let mut twice = GET.to_vec();
        twice.extend([flag, "x_1"]);
        assert_eq!(
            remote(&unread(FAMILY, "get", &twice), &[]),
            usage(&format!("{flag} is given more than once")),
            "{flag}"
        );
    }
    for (command, own, others) in [
        (
            "get",
            &GET[..],
            &[
                "--after",
                "--resource-server",
                "--principal",
                "--limit",
                "--name",
                "--body",
            ][..],
        ),
        (
            "list",
            &LIST[..],
            &["--service", "--principal", "--resource-server", "--limit"],
        ),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote services {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    // No other command (the writes are `remote_service_writes`'s).
    for command in ["enable", "delete", "List", "add", "remove", "services"] {
        assert_eq!(
            remote(&["remote", "services", command], &[]),
            usage("unknown remote services command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "services"], &[]),
        usage("remote services needs a command (argument 3)")
    );
    for family in ["service", "Services", "service-identities"] {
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
fn the_help_shows_the_service_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote services list CONN --tenant ID\n      {:<61}(Unix only)",
        "[--after ID]"
    );
    let get = format!(
        "skyoauth-operator remote services get CONN --tenant ID\n      {:<61}(Unix only)",
        "--service ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "principals list and get, remote services list and get, remote bindings\nlist and get \
         and remote grants list and get are reads of the admin\nAPI",
        "remote services reads the\nservice identities of --tenant (required), each one's id, \
         tenant_id,\nname, max_scopes, max_resource_constraints (null for a stored value the\n\
         service cannot render), resource_server_ids (its audiences), status and\nrevision, and \
         get takes its ID as --service (an ID as --after is).",
        "principals: N, services: N, bindings: N, grants: N),",
        "tenants, principals, services, bindings\nor grants carries null",
        "actions, checkers, tenants, principals, services, bindings or grants\npage's the same",
        "a service's tenant_id the --tenant, its name as an entry's\nexact_destination, its \
         max_scopes as a resource server's scopes, its\nmax_resource_constraints an object or \
         null, its resource_server_ids each\n1 to 255 bytes without a NUL, in strictly \
         increasing byte order;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "services", "--help"],
        vec!["remote", "services", "help"],
        vec!["remote", "services", "list", "-h"],
        vec!["remote", "services", "get", "--tenant", "ten_a", "--help"],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use serde_json::Value;

    use super::{FAMILY, GET, LIST};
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

    // The shared bodies read here: `service` (`svc_1` of `ten_a`, enabled
    // at revision 1, with two scopes, constraints holding three lists of
    // strings, and two audiences) and `service_unrendered`
    // (the same identity disabled at revision 4, its constraints `null`
    // and no audience).

    /// A service identity `id` of `ten_a` named `name` (a JSON string's
    /// content).
    fn service(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","max_scopes":["orders:read"],"max_resource_constraints":{{"region":"eu"}},"resource_server_ids":["rsrv_1","rsrv_2"],"status":"enabled","revision":1}}"#
        )
    }

    /// A page of `services` with `next` (JSON).
    fn page(services: &[String], next: &str) -> String {
        format!(r#"{{"services":[{}],"next":{next}}}"#, services.join(","))
    }

    /// The shared `service`'s text lines, without `result`.
    const SERVICE_TEXT: &str = "id: \"svc_1\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"billing\"\n\
        max_scopes: [\"orders:read\",\"orders:write\"]\n\
        max_resource_constraints: {\"limit\":[\"1.5\"],\"n\":[\"100\"],\"region\":[\"eu\",\"us\"]}\n\
        resource_server_ids: [\"rsrv_1\",\"rsrv_2\"]\n\
        status: \"enabled\"\n\
        revision: 1\n";

    const SERVICES: &str = "/admin/v1/tenants/ten_a/services";

    // Mutants: the list's or the get's path wrong (the tenant or the
    // service dropped, a principal's path); `after` not sent, or a `limit`
    // sent; a member printed in another form, out of order or left out;
    // `--json` ignored; the page's `next` refused although it is its last
    // ID; `null` constraints refused.
    #[test]
    fn each_service_read_sends_its_request_and_prints_its_answer() {
        let object = shared("service");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{SERVICE_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{SERVICES}/svc_1"))
        );
        let mut json = GET.to_vec();
        json.push("--json");
        let (run, _, _) = ask_read(FAMILY, "get", &json, response("200 OK", &object), &[]);
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["max_resource_constraints"]["limit"][0], "1.5");
        assert_eq!(shown["resource_server_ids"][1], "rsrv_2");

        let unrendered = shared("service_unrendered");
        let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", &unrendered), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout
                .contains("max_resource_constraints: null\nresource_server_ids: []\n"),
            "{run:?}"
        );

        let listed = page(&[object.clone(), service("svc_2", "payroll")], r#""svc_2""#);
        let (run, seen, host) = ask_read(FAMILY, "list", &LIST, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "services: 2\nservices[0].id: \"svc_1\"\nservices[0].tenant_id: \
                 \"ten_a\"\nservices[0].name: \"billing\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "services[1].status: \"enabled\"\nservices[1].revision: 1\nnext: \
                 \"svc_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, SERVICES));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for json in [false, true] {
            let mut more = LIST.to_vec();
            more.extend(["--after", "svc_0"]);
            if json {
                more.push("--json");
            }
            let (run, seen, host) =
                ask_read(FAMILY, "list", &more, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if json {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "svc_2");
                assert_eq!(shown["services"][0]["max_scopes"][1], "orders:write");
                assert_eq!(shown["services"][1]["name"], "payroll");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{SERVICES}?after=svc_0"))
            );
        }
        // The last page, empty.
        let mut last = LIST.to_vec();
        last.extend(["--after", "svc_2"]);
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &last,
            response("200 OK", r#"{"services":[],"next":null}"#),
            &[],
        );
        assert_eq!(run, ok("services: 0\nnext: null\nresult: ok\n".to_owned()));
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote services {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an empty name, one over 2048 bytes or holding a space or
    // a control character, a scope outside the syntax, constraints an
    // array or a string, audiences out of order, repeated, empty, over 255
    // bytes or holding a NUL, a `tenant_id` not the `--tenant`, a status
    // outside its names, a revision of 0, an empty ID, a member other than
    // the constraints null, a `created_at` taken); a get's `id` not
    // compared with `--service`; a page's IDs not increasing, at or below
    // `--after`, or its `next` not its last ID; a page read under another
    // name; a shape failure mapped to exit 1, or printing a byte of the
    // answer.
    #[test]
    fn every_shape_failure_of_a_service_read_is_exit_6() {
        let good = service("svc_1", "leak-marker");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let long_name = format!("leak-marker{}", "a".repeat(2048 - 10));
        // Above `rsrv_1`, so only its length is wrong.
        let long_id = "z".repeat(256);
        let bad_services = [
            swap(r#""name":"leak-marker""#, r#""name":"""#),
            swap("leak-marker", r"leak\u0000marker"),
            swap("leak-marker", r"leak\u0001marker"),
            swap("leak-marker", "leak marker"),
            swap("leak-marker", r"leak\tmarker"),
            swap("leak-marker", "leak\u{7f}marker"),
            swap("leak-marker", "leak\u{85}marker"),
            swap("leak-marker", &long_name),
            swap(r#""name":"leak-marker""#, r#""name":null"#),
            swap(r#"["orders:read"]"#, r#"["orders read"]"#),
            swap(r#"["orders:read"]"#, r#"[""]"#),
            swap(r#"["orders:read"]"#, "null"),
            swap(r#"{"region":"eu"}"#, r#"["eu"]"#),
            swap(r#"{"region":"eu"}"#, r#""eu""#),
            swap(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_2","rsrv_1"]"#),
            swap(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1","rsrv_1"]"#),
            swap(r#"["rsrv_1","rsrv_2"]"#, r#"["","rsrv_2"]"#),
            swap(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1","rsrv\u0000"]"#),
            swap(r#""rsrv_2""#, &format!(r#""{long_id}""#)),
            swap(r#"["rsrv_1","rsrv_2"]"#, "null"),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"svc_1""#, r#""id":"""#),
            swap(
                "\"revision\":1}",
                r#""revision":1,"created_at":1790000000123456}"#,
            ),
            swap(r#""tenant_id""#, r#""tenant""#),
            swap(
                r#""max_scopes":["orders:read"],"max_resource_constraints":{"region":"eu"}"#,
                r#""max_resource_constraints":{"region":"eu"},"max_scopes":["orders:read"]"#,
            ),
        ];
        let hidden = ["leak-marker", "svc_", "rsrv_"];
        for element in &bad_services {
            let (run, _, _) = ask_read(
                FAMILY,
                "list",
                &LIST,
                response("200 OK", &page(std::slice::from_ref(element), "null")),
                &hidden,
            );
            assert_eq!(run, unchanged("list"), "{element}");
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", element), &hidden);
            assert_eq!(run, unchanged("get"), "{element}");
        }
        // The longest name and audience the columns store are read.
        let longest = format!("leak-marker{}", "a".repeat(2048 - 11));
        let longest_id = "z".repeat(255);
        for body in [
            swap("leak-marker", &longest),
            swap(r#""rsrv_2""#, &format!(r#""{longest_id}""#)),
        ] {
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", &body), &[]);
            assert_eq!(run.code, 0, "{run:?}");
        }
        // Two services of a tenant never share a name.
        let two = [good.clone(), service("svc_2", "leak-marker-two")];
        let mut after = LIST.to_vec();
        after.extend(["--after", "svc_1"]);
        for (body, more) in [
            (page(&two, r#""svc_1""#), &LIST[..]),
            (page(&two, r#""svc_3""#), &LIST),
            (page(&[], r#""svc_1""#), &LIST),
            (page(&[two[1].clone(), two[0].clone()], "null"), &LIST),
            (page(&two, "null"), &after),
            (format!(r#"{{"service":[{good}],"next":null}}"#), &LIST),
            (format!(r#"{{"principals":[{good}],"next":null}}"#), &LIST),
            (good.clone(), &LIST),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another service or tenant, or answered with a page.
        let other_tenant = ["--tenant", "ten_b", "--service", "svc_1"];
        let other_service = ["--tenant", "ten_a", "--service", "svc_2"];
        for (asked, body) in [
            (other_service, good.clone()),
            (other_tenant, good.clone()),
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
        // A list of another tenant's services.
        let mut other = LIST.to_vec();
        other[1] = "ten_b";
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &other,
            response("200 OK", &page(std::slice::from_ref(&good), "null")),
            &hidden,
        );
        assert_eq!(run, unchanged("list"));
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_service_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &GET[..]), ("list", &LIST[..])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["svc_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote services {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
