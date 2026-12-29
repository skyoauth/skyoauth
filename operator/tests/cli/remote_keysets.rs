//! The trust keyset reads (IR-052: `remote keysets list` and `get`, the
//! parents of the keyset versions), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--tenant` required by both, `--keyset` by the get, each checked as a
//! path value with `--after`, each flag of another read or of a write
//! refused, each ID once, no other command (no `enable`, no `disable`, no
//! `delete`); and the help. Unix: against `exchange`'s in-process TLS
//! server, the request's exact path (the tenant's keysets, `after` alone as
//! its query), the shared fixture's keysets printed (`--json` too, the
//! name's escapes decoded), the page's `next` and advance rules, its names
//! each different, the get's IDs, the column rules of a member (an empty
//! name, one over 2048 bytes or with a space or a control character, a
//! status outside its names, a revision of 0), the catalogue's refusals
//! (exit 1) and a body of another shape (exit 6). Every run is checked as
//! `super::remote::remote` checks one, and a failure prints no byte of the
//! answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "keysets";

/// The flags of a list that parse.
const LIST: [&str; 2] = ["--tenant", "ten_a"];

/// The flags of a get that parse.
const GET: [&str; 4] = ["--tenant", "ten_a", "--keyset", "kset_1"];

// Mutants: `--tenant` made optional on either read, or `--keyset` on the
// get; `PathValue::parse` not called for a flag (a bad ID taken); a flag of
// another read or of a write taken (a `--version`, a `--name`, a `--status`
// or a `--limit` among them, `--after` on the get, `--keyset` on the list);
// the "more than once" check dropped; another command taken (an `enable`
// or a `disable` among them).
#[test]
fn a_keyset_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &LIST), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(
            &unread(FAMILY, "list", &["--tenant=ten_a", "--after=kset_1"]),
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
        ("list", &["--after", "kset_1"][..], "--tenant"),
        ("get", &["--keyset", "kset_1"][..], "--tenant"),
        ("get", &["--tenant", "ten_a"][..], "--keyset"),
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
        ("get", 3, "kset.1"),
        ("get", 3, "Kset_1"),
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
    after.extend(["--after", "kset.1"]);
    assert_eq!(
        remote(&unread(FAMILY, "list", &after), &[]),
        usage("--after is refused: not 1 to 128 bytes of 0-9, a-z, _ and -")
    );
    for flag in ["--tenant", "--keyset"] {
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
                "--version",
                "--limit",
                "--name",
                "--status",
                "--expected-revision",
                "--source",
            ][..],
        ),
        (
            "list",
            &LIST[..],
            &["--keyset", "--version", "--limit", "--name", "--status"],
        ),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote keysets {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    let mut switched = GET.to_vec();
    switched.push("--acknowledge-widening");
    assert_eq!(
        remote(&unread(FAMILY, "get", &switched), &[]),
        usage("remote keysets get has no flag --acknowledge-widening")
    );
    // No other command (the writes are `remote_keyset_parent_writes`'s).
    for command in ["enable", "disable", "delete", "List", "versions", "keysets"] {
        assert_eq!(
            remote(&["remote", "keysets", command], &[]),
            usage("unknown remote keysets command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "keysets"], &[]),
        usage("remote keysets needs a command (argument 3)")
    );
    for family in ["keyset", "Keysets", "trust-keysets"] {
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
fn the_help_shows_the_keyset_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote keysets list CONN --tenant ID\n      {:<61}(Unix only)",
        "[--after ID]"
    );
    let get = format!(
        "skyoauth-operator remote keysets get CONN --tenant ID\n      {:<61}(Unix only)",
        "--keyset ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote operations list and get, remote trust-sources list and get,\nremote keysets list \
         and get, remote keyset-versions list and get,",
        "remote keysets reads a tenant's trust keysets (--tenant\nrequired), the parents of \
         their versions, each one's id, tenant_id, name,\nstatus and revision, and get takes \
         its ID as --keyset (an ID as --after\nis)",
        "operations: N (sources: N, keysets: N, versions: N,",
        "an empty page of versions,\nkeysets,\nentries",
        "a keysets, entries, operators,",
        "a grants page's names each different, as a keysets\npage's are",
        "a keyset's name 1 to 2048 bytes with no space and no control character,\nno member null;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "keysets", "--help"],
        vec!["remote", "keysets", "help"],
        vec!["remote", "keysets", "list", "-h"],
        vec!["remote", "keysets", "get", "--tenant", "ten_a", "--help"],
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

    // The shared bodies read here: `keyset` (`kset_1` of `ten_a`, as a
    // create answers it, its name with an escaped quote and a non-ASCII
    // character) and `keyset_disabled` (`kset_2`, `legacy`, disabled, at
    // revision 3).

    /// An enabled keyset `id` of `ten_a` named `name` (a JSON string's
    /// content).
    fn keyset(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","status":"enabled","revision":1}}"#
        )
    }

    /// A page of `keysets` with `next` (JSON).
    fn page(keysets: &[String], next: &str) -> String {
        format!(r#"{{"keysets":[{}],"next":{next}}}"#, keysets.join(","))
    }

    /// The shared `keyset`'s text lines, without `result`.
    const KEYSET_TEXT: &str = "id: \"kset_1\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"partner-\\\"keys\\\"-\\u{e9}\"\n\
        status: \"enabled\"\n\
        revision: 1\n";

    const KEYSETS: &str = "/admin/v1/tenants/ten_a/keysets";

    // Mutants: the list's or the get's path wrong (the tenant or the keyset
    // dropped, the keyset versions' path); `after` not sent, or a `limit`
    // sent; a member printed in another form, out of order or left out;
    // `--json` ignored; the page's `next` refused although it is its last
    // ID.
    #[test]
    fn each_keyset_read_sends_its_request_and_prints_its_answer() {
        let object = shared("keyset");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{KEYSET_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{KEYSETS}/kset_1"))
        );
        let mut json = GET.to_vec();
        json.push("--json");
        let (run, _, _) = ask_read(FAMILY, "get", &json, response("200 OK", &object), &[]);
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["name"], "partner-\"keys\"-\u{e9}");
        assert_eq!(shown["status"], "enabled");

        let listed = page(&[object.clone(), shared("keyset_disabled")], r#""kset_2""#);
        let (run, seen, host) = ask_read(FAMILY, "list", &LIST, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "keysets: 2\nkeysets[0].id: \"kset_1\"\nkeysets[0].tenant_id: \"ten_a\"\n\
                 keysets[0].name: \"partner-\\\"keys\\\"-\\u{e9}\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "keysets[1].name: \"legacy\"\nkeysets[1].status: \"disabled\"\n\
                 keysets[1].revision: 3\nnext: \"kset_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, KEYSETS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for json in [false, true] {
            let mut more = LIST.to_vec();
            more.extend(["--after", "kset_0"]);
            if json {
                more.push("--json");
            }
            let (run, seen, host) =
                ask_read(FAMILY, "list", &more, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if json {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "kset_2");
                assert_eq!(shown["keysets"][1]["status"], "disabled");
                assert_eq!(shown["keysets"][0]["name"], "partner-\"keys\"-\u{e9}");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{KEYSETS}?after=kset_0"))
            );
        }
        // The last page, empty.
        let mut last = LIST.to_vec();
        last.extend(["--after", "kset_2"]);
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &last,
            response("200 OK", r#"{"keysets":[],"next":null}"#),
            &[],
        );
        assert_eq!(run, ok("keysets: 0\nnext: null\nresult: ok\n".to_owned()));
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote keysets {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an empty name, one over 2048 bytes or holding a space or a
    // control character, C1 ones among them, a `tenant_id` not the
    // `--tenant`, a status outside its names, a revision of 0 or a string,
    // an empty ID, a member null); a get's `id` not compared with
    // `--keyset`; a page's IDs not increasing, at or below `--after`, its
    // `next` not its last ID, or two of its names the same; a page read
    // under another name; a shape failure mapped to exit 1, or printing a
    // byte of the answer.
    #[test]
    fn every_shape_failure_of_a_keyset_read_is_exit_6() {
        let good = keyset("kset_1", "leak-marker");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let long_name = format!("leak-marker{}", "a".repeat(2048 - 10));
        let bad_keysets = [
            swap(r#""name":"leak-marker""#, r#""name":"""#),
            swap("leak-marker", "leak marker"),
            swap("leak-marker", r"leak\u0000marker"),
            swap("leak-marker", r"leak\tmarker"),
            swap("leak-marker", "leak\u{7f}marker"),
            swap("leak-marker", "leak\u{85}marker"),
            swap("leak-marker", &long_name),
            swap(r#""name":"leak-marker""#, r#""name":null"#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""enabled""#, r#""Enabled""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""revision":1"#, r#""revision":"1""#),
            swap(r#""id":"kset_1""#, r#""id":"""#),
            swap("\"revision\":1}", r#""revision":1,"keyset_id":"x"}"#),
            swap(r#","status":"enabled""#, ""),
            swap(r#""tenant_id""#, r#""tenant""#),
            swap(
                r#""name":"leak-marker","status":"enabled""#,
                r#""status":"enabled","name":"leak-marker""#,
            ),
        ];
        let hidden = ["leak-marker", "kset_"];
        for element in &bad_keysets {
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
        // The longest name the column stores is read.
        let longest = format!("leak-marker{}", "a".repeat(2048 - 11));
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &GET,
            response("200 OK", &swap("leak-marker", &longest)),
            &[],
        );
        assert_eq!(run.code, 0, "{run:?}");
        // Two keysets of a tenant never share a name.
        let two = [good.clone(), keyset("kset_2", "leak-marker-two")];
        let mut after = LIST.to_vec();
        after.extend(["--after", "kset_1"]);
        for (body, more) in [
            (page(&two, r#""kset_1""#), &LIST[..]),
            (page(&two, r#""kset_3""#), &LIST),
            (page(&[], r#""kset_1""#), &LIST),
            (page(&[two[1].clone(), two[0].clone()], "null"), &LIST),
            (page(&two, "null"), &after),
            (
                page(&[good.clone(), keyset("kset_2", "leak-marker")], "null"),
                &LIST,
            ),
            (format!(r#"{{"keyset":[{good}],"next":null}}"#), &LIST),
            (format!(r#"{{"versions":[{good}],"next":null}}"#), &LIST),
            (good.clone(), &LIST),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another keyset or tenant, or answered with a page.
        let other_tenant = ["--tenant", "ten_b", "--keyset", "kset_1"];
        let other_keyset = ["--tenant", "ten_a", "--keyset", "kset_2"];
        for (asked, body) in [
            (other_keyset, good.clone()),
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
        // A list of another tenant's keysets.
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

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed with
    // its body.
    #[test]
    fn each_refusal_of_a_keyset_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &GET[..]), ("list", &LIST[..])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["kset_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote keysets {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
