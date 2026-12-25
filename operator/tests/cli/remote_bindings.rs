//! The principal binding reads (docs/proposals/workload-admin-routes.md,
//! S10b-8: `remote bindings list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--tenant` required by both, `--binding` by the get, each checked as a
//! path value with `--after`, each flag of another read refused, each ID
//! once, no other command (no `enable`); and the help. Unix: against
//! `exchange`'s in-process TLS server, the request's exact path (the
//! tenant's bindings, `after` alone as its query), a binding printed
//! (`--json` too), the page's `next` and advance rules, the get's IDs, the
//! column rules of a member (a name empty, over 2048 bytes or holding a
//! space or a control character, a reference empty, over 255 bytes or
//! holding a NUL, a profile the service does not know, a claim policy
//! empty, out of order, holding a value that is not a string or is empty,
//! or lacking a claim its profile requires), the catalogue's refusals
//! (exit 1) and a body of another shape (exit 6). Every run is checked as
//! `super::remote::remote` checks one, and a failure prints no byte of the
//! answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "bindings";

/// The flags of a list that parse.
const LIST: [&str; 2] = ["--tenant", "ten_a"];

/// The flags of a get that parse.
const GET: [&str; 4] = ["--tenant", "ten_a", "--binding", "bnd_1"];

// Mutants: `--tenant` made optional on either read, or `--binding` on the
// get; `PathValue::parse` not called for a flag (a bad ID taken); a flag
// of another read taken (`--after` on the get, `--binding` on the list, a
// `--body` or a `--service`); the "more than once" check dropped; another
// command taken (an `enable` among them).
#[test]
fn a_binding_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &LIST), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(
            &unread(FAMILY, "list", &["--tenant=ten_a", "--after=bnd_1"]),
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
        ("list", &["--after", "bnd_1"][..], "--tenant"),
        ("get", &["--binding", "bnd_1"][..], "--tenant"),
        ("get", &["--tenant", "ten_a"][..], "--binding"),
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
        ("get", 3, "bnd.1"),
        ("get", 3, "Bnd_1"),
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
    after.extend(["--after", "bnd.1"]);
    assert_eq!(
        remote(&unread(FAMILY, "list", &after), &[]),
        usage("--after is refused: not 1 to 128 bytes of 0-9, a-z, _ and -")
    );
    for flag in ["--tenant", "--binding"] {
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
            &["--after", "--service", "--principal", "--body", "--limit"][..],
        ),
        ("list", &LIST[..], &["--binding", "--service", "--limit"]),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote bindings {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    // No other command (the writes are `remote_binding_writes`'s).
    for command in ["enable", "List", "add", "bindings"] {
        assert_eq!(
            remote(&["remote", "bindings", command], &[]),
            usage("unknown remote bindings command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "bindings"], &[]),
        usage("remote bindings needs a command (argument 3)")
    );
    for family in ["binding", "Bindings", "principal-bindings"] {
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
fn the_help_shows_the_binding_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote bindings list CONN --tenant ID\n      {:<61}(Unix only)",
        "[--after ID]"
    );
    let get = format!(
        "skyoauth-operator remote bindings get CONN --tenant ID\n      {:<61}(Unix only)",
        "--binding ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote services list and get, remote bindings\nlist and get and remote grants list and \
         get are reads of the admin\nAPI",
        "remote bindings reads the principal bindings of --tenant (required),\neach one's id, \
         tenant_id, name, trust_source_id, profile,\nclaim_match_policy, workload_principal_id, \
         status and revision, and get\ntakes its ID as --binding (an ID as --after is).",
        "principals: N, services: N, bindings: N, grants: N),",
        "principal binding's tenant_id the --tenant, its name as an entry's\nexact_destination",
        "generic_production:\nsub), no member null;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "bindings", "--help"],
        vec!["remote", "bindings", "help"],
        vec!["remote", "bindings", "list", "-h"],
        vec!["remote", "bindings", "get", "--tenant", "ten_a", "--help"],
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
                unix::{ask_read, failed, json_ok, ok, request},
            },
        },
        remote::exchange::response,
    };

    /// A `generic_production` binding `id` of `ten_a` named `name` (a JSON
    /// string's content), enabled at revision 1.
    fn binding(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{{"aud":"x","sub":"repo:o/r"}},"workload_principal_id":"wld_1","status":"enabled","revision":1}}"#
        )
    }

    /// A `kubernetes_production` binding of `ten_a`, disabled at revision 4,
    /// its name holding an escape and a character past ASCII.
    const KUBERNETES: &str = r#"{"id":"bnd_1","tenant_id":"ten_a","name":"deploy-\"main\"-é","trust_source_id":"tsrc_1","profile":"kubernetes_production","claim_match_policy":{"kubernetes.io/serviceaccount/namespace":"ci","kubernetes.io/serviceaccount/service-account.name":"deployer","kubernetes.io/serviceaccount/service-account.uid":"9f0c"},"workload_principal_id":"wld_1","status":"disabled","revision":4}"#;

    /// A page of `bindings` with `next` (JSON).
    fn page(bindings: &[String], next: &str) -> String {
        format!(r#"{{"bindings":[{}],"next":{next}}}"#, bindings.join(","))
    }

    /// [`KUBERNETES`]'s text lines, without `result` (the text form escapes
    /// a character past ASCII as `\u{..}`, not as JSON).
    const KUBERNETES_TEXT: &str = "id: \"bnd_1\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"deploy-\\\"main\\\"-\\u{e9}\"\n\
        trust_source_id: \"tsrc_1\"\n\
        profile: \"kubernetes_production\"\n\
        claim_match_policy: {\"kubernetes.io/serviceaccount/namespace\":\"ci\",\
        \"kubernetes.io/serviceaccount/service-account.name\":\"deployer\",\
        \"kubernetes.io/serviceaccount/service-account.uid\":\"9f0c\"}\n\
        workload_principal_id: \"wld_1\"\n\
        status: \"disabled\"\n\
        revision: 4\n";

    const BINDINGS: &str = "/admin/v1/tenants/ten_a/bindings";

    // Mutants: the list's or the get's path wrong (the tenant or the
    // binding dropped, a service's path); `after` not sent, or a `limit`
    // sent; a member printed in another form, out of order or left out;
    // `--json` ignored; the page's `next` refused although it is its last
    // ID.
    #[test]
    fn each_binding_read_sends_its_request_and_prints_its_answer() {
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", KUBERNETES), &[]);
        assert_eq!(run, ok(format!("{KUBERNETES_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{BINDINGS}/bnd_1"))
        );
        let mut json = GET.to_vec();
        json.push("--json");
        let (run, _, _) = ask_read(FAMILY, "get", &json, response("200 OK", KUBERNETES), &[]);
        assert_eq!(run, json_ok(KUBERNETES));

        let first = binding("bnd_1", "deploy-main");
        let listed = page(&[first, binding("bnd_2", "deploy-2")], r#""bnd_2""#);
        let (run, seen, host) = ask_read(FAMILY, "list", &LIST, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "bindings: 2\nbindings[0].id: \"bnd_1\"\nbindings[0].tenant_id: \
                 \"ten_a\"\nbindings[0].name: \"deploy-main\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "bindings[1].status: \"enabled\"\nbindings[1].revision: 1\nnext: \
                 \"bnd_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, BINDINGS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for json in [false, true] {
            let mut more = LIST.to_vec();
            more.extend(["--after", "bnd_0"]);
            if json {
                more.push("--json");
            }
            let (run, seen, host) =
                ask_read(FAMILY, "list", &more, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if json {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "bnd_2");
                assert_eq!(
                    shown["bindings"][0]["claim_match_policy"]["sub"],
                    "repo:o/r"
                );
                assert_eq!(shown["bindings"][1]["name"], "deploy-2");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{BINDINGS}?after=bnd_0"))
            );
        }
        // The last page, empty.
        let mut last = LIST.to_vec();
        last.extend(["--after", "bnd_2"]);
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &last,
            response("200 OK", r#"{"bindings":[],"next":null}"#),
            &[],
        );
        assert_eq!(run, ok("bindings: 0\nnext: null\nresult: ok\n".to_owned()));
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote bindings {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an empty name, one over 2048 bytes or holding a space or
    // a control character, a reference empty, over 255 bytes or holding a
    // NUL, a profile outside the three, a policy empty, an array, out of
    // order, with a value not a string or empty, or without a claim its
    // profile requires, a `tenant_id` not the `--tenant`, a status outside
    // its names, a revision of 0, an empty ID, a member null, a
    // `created_at` taken); a get's `id` not compared with `--binding`; a
    // page's IDs not increasing, at or below `--after`, or its `next` not
    // its last ID; a page read under another name; a shape failure mapped
    // to exit 1, or printing a byte of the answer.
    #[test]
    fn every_shape_failure_of_a_binding_read_is_exit_6() {
        let good = binding("bnd_1", "leak-marker");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let long_name = format!("leak-marker{}", "a".repeat(2048 - 10));
        let long_id = "t".repeat(256);
        let bad_bindings = [
            swap(r#""name":"leak-marker""#, r#""name":"""#),
            swap("leak-marker", r"leak\u0000marker"),
            swap("leak-marker", r"leak\u0001marker"),
            swap("leak-marker", "leak marker"),
            swap("leak-marker", "leak\u{85}marker"),
            swap("leak-marker", &long_name),
            swap(r#""name":"leak-marker""#, r#""name":null"#),
            swap(r#""tsrc_1""#, r#""""#),
            swap(r#""tsrc_1""#, &format!(r#""{long_id}""#)),
            swap(r#""wld_1""#, r#""wld\u0000""#),
            swap(r#""generic_production""#, r#""github""#),
            swap(r#"{"aud":"x","sub":"repo:o/r"}"#, "{}"),
            swap(r#"{"aud":"x","sub":"repo:o/r"}"#, r#"["sub"]"#),
            swap(
                r#"{"aud":"x","sub":"repo:o/r"}"#,
                r#"{"sub":"repo:o/r","aud":"x"}"#,
            ),
            swap(r#""aud":"x""#, r#""aud":1"#),
            swap(r#""sub":"repo:o/r""#, r#""sub":"""#),
            swap(r#""sub":"repo:o/r""#, r#""suc":"repo:o/r""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"bnd_1""#, r#""id":"""#),
            swap(
                "\"revision\":1}",
                r#""revision":1,"created_at":1790000000123456}"#,
            ),
            swap(
                r#""trust_source_id":"tsrc_1","profile":"generic_production""#,
                r#""profile":"generic_production","trust_source_id":"tsrc_1""#,
            ),
        ];
        let hidden = ["leak-marker", "bnd_", "tsrc_", "repo:"];
        for element in &bad_bindings {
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
        // The longest name and reference the columns store are read.
        let longest = format!("leak-marker{}", "a".repeat(2048 - 11));
        for body in [
            swap("leak-marker", &longest),
            swap(r#""tsrc_1""#, &format!(r#""{}""#, "t".repeat(255))),
        ] {
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", &body), &[]);
            assert_eq!(run.code, 0, "{run:?}");
        }
        // Two bindings of a tenant never share a name.
        let two = [good.clone(), binding("bnd_2", "leak-marker-two")];
        let mut after = LIST.to_vec();
        after.extend(["--after", "bnd_1"]);
        for (body, more) in [
            (page(&two, r#""bnd_1""#), &LIST[..]),
            (page(&two, r#""bnd_3""#), &LIST),
            (page(&[], r#""bnd_1""#), &LIST),
            (page(&[two[1].clone(), two[0].clone()], "null"), &LIST),
            (page(&two, "null"), &after),
            (format!(r#"{{"binding":[{good}],"next":null}}"#), &LIST),
            (format!(r#"{{"services":[{good}],"next":null}}"#), &LIST),
            (good.clone(), &LIST),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another binding or tenant, or answered with a page.
        let other_tenant = ["--tenant", "ten_b", "--binding", "bnd_1"];
        let other_binding = ["--tenant", "ten_a", "--binding", "bnd_2"];
        for (asked, body) in [
            (other_binding, good.clone()),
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
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_binding_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &GET[..]), ("list", &LIST[..])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["bnd_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote bindings {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
