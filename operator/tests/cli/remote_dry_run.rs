//! `--dry-run` of the remote writes (docs/proposals/dry-run-and-diff.md,
//! section 6; docs/contracts/public-api.md API-164), run as a process.
//!
//! Portable: every remote write ([`WRITES`], with flags that parse) takes
//! `--dry-run`, once; every other remote command ([`OTHERS`]: the reads,
//! the decisions and `remote status`) refuses it as a flag it does not
//! have; and the two tables are exactly the remote commands of the help's
//! usage lines, so a write added without `--dry-run` fails here. Unix:
//! against `exchange`'s in-process TLS server, each dry run's request (the
//! write's method and body, at the write's path under `/admin/v1/dry-run`),
//! its applied and pending previews printed (text and `--json`), a
//! widening dry run without `--acknowledge-widening`, each refusal exit 1,
//! an answer that is not a dry run's exit 5, and a lost or malformed
//! answer exit 6: a dry run changes nothing, so no lost answer is reported
//! as a write that may have applied. Every write of the tables sends its
//! request to its dry-run path, and one preview of each family of runner
//! is taken; a body over 64 KiB is sent whole; an output that cannot be
//! written is exit 3, without the write's line. Every run is checked as
//! `super::remote::remote` checks one: the endpoint and a path never
//! printed.

use std::ffi::OsString;

use super::{
    Run,
    remote::{ENDPOINT, INSTANCE, NONE, parsed, remote, usage},
};

/// The switch under test.
const DRY_RUN: &str = "--dry-run";

/// One remote command: its words after `remote`, and the flags after CONN
/// that make it parse.
type Command = (&'static [&'static str], &'static [&'static str]);

/// `--expected-revision 7`.
const AT_7: [&str; 2] = ["--expected-revision", "7"];

/// Every remote write that has a dry run, with flags that parse: each
/// takes `--dry-run`.
const WRITES: [Command; 54] = [
    (
        &["trust-sources", "create"],
        &["--tenant", "ten_a", "--body", NONE],
    ),
    (
        &["trust-sources", "update"],
        &[
            "--tenant", "ten_a", "--source", "tsrc_1", "--body", NONE, AT_7[0], AT_7[1],
        ],
    ),
    (
        &["trust-sources", "disable"],
        &["--tenant", "ten_a", "--source", "tsrc_1", AT_7[0], AT_7[1]],
    ),
    (
        &["keysets", "create"],
        &[
            "--tenant", "ten_a", "--name", "partner", "--status", "enabled",
        ],
    ),
    (
        &["keysets", "update"],
        &[
            "--tenant", "ten_a", "--keyset", "kset_2", "--name", "legacy", "--status", "disabled",
            AT_7[0], AT_7[1],
        ],
    ),
    (
        &["keyset-versions", "create"],
        &["--tenant", "ten_a", "--keyset", "tks_1", "--body", NONE],
    ),
    (
        &["keyset-versions", "enable"],
        &[
            "--tenant",
            "ten_a",
            "--keyset",
            "tks_1",
            "--version",
            "tkv_1",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["keyset-versions", "disable"],
        &[
            "--tenant",
            "ten_a",
            "--keyset",
            "tks_1",
            "--version",
            "tkv_1",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["instance-security-policy", "update"],
        &["--widening-second-approver", "true", AT_7[0], AT_7[1]],
    ),
    (
        &["egress-allowlist", "create"],
        &[
            "--purpose",
            "jwks",
            "--exact-destination",
            "https://jwks.example/keys",
            "--status",
            "enabled",
        ],
    ),
    (
        &["egress-allowlist", "enable"],
        &["--entry", "egr_1", AT_7[0], AT_7[1]],
    ),
    (
        &["egress-allowlist", "disable"],
        &["--entry", "egr_1", AT_7[0], AT_7[1]],
    ),
    (&["operators", "disable"], &["--operator", "adm_1"]),
    (
        &["operators", "enroll"],
        &[
            "--public-key",
            NONE,
            "--trust-anchor-ref",
            "deployment/operator-ca",
        ],
    ),
    (
        &["credentials", "revoke"],
        &["--operator", "adm_1", "--credential", "crd_1"],
    ),
    (
        &["credentials", "add"],
        &[
            "--operator",
            "adm_1",
            "--public-key",
            NONE,
            "--trust-anchor-ref",
            "deployment/operator-ca",
        ],
    ),
    (
        &["operator-roles", "create"],
        &["--operator", "adm_1", "--role", "security_admin"],
    ),
    (
        &["operator-roles", "enable"],
        &["--binding", "arb_2", AT_7[0], AT_7[1]],
    ),
    (
        &["operator-roles", "disable"],
        &["--binding", "arb_2", AT_7[0], AT_7[1]],
    ),
    (&["resource-servers", "create"], &["--body", NONE]),
    (
        &["resource-servers", "update"],
        &[
            "--resource-server",
            "rsrv_1",
            "--body",
            NONE,
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["resource-servers", "disable"],
        &["--resource-server", "rsrv_1", AT_7[0], AT_7[1]],
    ),
    (
        &["tenant-assignments", "create"],
        &["--resource-server", "rsrv_1", "--body", NONE],
    ),
    (
        &["tenant-assignments", "update"],
        &[
            "--resource-server",
            "rsrv_1",
            "--assignment",
            "ata_1",
            "--body",
            NONE,
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["tenant-assignments", "disable"],
        &[
            "--resource-server",
            "rsrv_1",
            "--assignment",
            "ata_1",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["actions", "create"],
        &["--resource-server", "rsrv_1", "--body", NONE],
    ),
    (
        &["actions", "update"],
        &[
            "--resource-server",
            "rsrv_1",
            "--action",
            "act_1",
            "--body",
            NONE,
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["checkers", "create"],
        &[
            "--resource-server",
            "rsrv_1",
            "--public-key",
            NONE,
            "--status",
            "enabled",
        ],
    ),
    (
        &["checkers", "update"],
        &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--status",
            "disabled",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["checkers", "tenants", "add"],
        &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--tenant",
            "ten_a",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["checkers", "tenants", "remove"],
        &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--tenant",
            "ten_a",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["tenants", "create"],
        &["--name", "Tenant A", "--status", "enabled"],
    ),
    (
        &["tenants", "update"],
        &[
            "--tenant", "ten_1", "--name", "Tenant A", "--status", "disabled", AT_7[0], AT_7[1],
        ],
    ),
    (
        &["tenants", "disable"],
        &["--tenant", "ten_1", AT_7[0], AT_7[1]],
    ),
    (
        &["principals", "create"],
        &[
            "--tenant", "ten_a", "--name", "worker", "--status", "enabled",
        ],
    ),
    (
        &["principals", "update"],
        &[
            "--tenant",
            "ten_a",
            "--principal",
            "svc_1",
            "--name",
            "billing",
            "--status",
            "disabled",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["principals", "disable"],
        &[
            "--tenant",
            "ten_a",
            "--principal",
            "svc_1",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["services", "create"],
        &["--tenant", "ten_a", "--body", NONE],
    ),
    (
        &["services", "update"],
        &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--body",
            NONE,
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["services", "disable"],
        &["--tenant", "ten_a", "--service", "svc_1", AT_7[0], AT_7[1]],
    ),
    (
        &["services", "audiences", "add"],
        &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--resource-server",
            "rsrv_1",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["services", "audiences", "remove"],
        &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--resource-server",
            "rsrv_1",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["bindings", "create"],
        &["--tenant", "ten_a", "--body", NONE],
    ),
    (
        &["bindings", "update"],
        &[
            "--tenant",
            "ten_a",
            "--binding",
            "bnd_1",
            "--body",
            NONE,
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["bindings", "disable"],
        &["--tenant", "ten_a", "--binding", "bnd_1", AT_7[0], AT_7[1]],
    ),
    (
        &["bindings", "delete"],
        &["--tenant", "ten_a", "--binding", "bnd_1", AT_7[0], AT_7[1]],
    ),
    (
        &["grants", "create"],
        &["--tenant", "ten_a", "--body", NONE],
    ),
    (
        &["grants", "update"],
        &[
            "--tenant", "ten_a", "--grant", "grnt_1", "--body", NONE, AT_7[0], AT_7[1],
        ],
    ),
    (
        &["grants", "disable"],
        &["--tenant", "ten_a", "--grant", "grnt_1", AT_7[0], AT_7[1]],
    ),
    (
        &["grants", "delete"],
        &["--tenant", "ten_a", "--grant", "grnt_1", AT_7[0], AT_7[1]],
    ),
    (
        &["issuer-keys", "enroll"],
        &[
            "--algorithm",
            "ES256",
            "--public-key",
            NONE,
            "--signing-key-reference",
            "issuer-2.pem",
        ],
    ),
    (
        &["issuer-keys", "promote"],
        &["--kid", "isk_1", AT_7[0], AT_7[1]],
    ),
    (
        &["issuer-keys", "retire"],
        &["--kid", "isk_1", AT_7[0], AT_7[1]],
    ),
    (
        &["issuer-keys", "disable"],
        &["--kid", "isk_1", AT_7[0], AT_7[1]],
    ),
];

/// The grants' list-set writes, with flags that parse: each takes
/// `--dry-run` too (kept apart from [`WRITES`] for its length).
const SET_WRITES: [Command; 4] = [
    (
        &["grants", "bindings", "add"],
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--binding",
            "bnd_5",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["grants", "bindings", "remove"],
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--binding",
            "bnd_5",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["grants", "audiences", "add"],
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--resource-server",
            "rsrv_3",
            AT_7[0],
            AT_7[1],
        ],
    ),
    (
        &["grants", "audiences", "remove"],
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--resource-server",
            "rsrv_3",
            AT_7[0],
            AT_7[1],
        ],
    ),
];

/// Every other remote command: the reads, the decisions (approve, cancel
/// and reject have no dry run) and `remote status`. Each refuses
/// `--dry-run` as a flag it does not have, whatever else is given.
const OTHERS: [&[&str]; 37] = [
    &["status"],
    &["operations", "list"],
    &["operations", "get"],
    &["operations", "approve"],
    &["operations", "cancel"],
    &["operations", "reject"],
    &["trust-sources", "list"],
    &["trust-sources", "get"],
    &["keysets", "list"],
    &["keysets", "get"],
    &["keyset-versions", "list"],
    &["keyset-versions", "get"],
    &["instance-security-policy", "get"],
    &["egress-allowlist", "list"],
    &["egress-allowlist", "get"],
    &["operators", "list"],
    &["operators", "get"],
    &["credentials", "list"],
    &["credentials", "get"],
    &["operator-roles", "list"],
    &["operator-roles", "get"],
    &["resource-servers", "list"],
    &["resource-servers", "get"],
    &["tenant-assignments", "list"],
    &["tenant-assignments", "get"],
    &["actions", "list"],
    &["actions", "get"],
    &["checkers", "list"],
    &["checkers", "get"],
    &["tenants", "list"],
    &["tenants", "get"],
    &["principals", "list"],
    &["principals", "get"],
    &["services", "list"],
    &["services", "get"],
    &["bindings", "list"],
    &["bindings", "get"],
];

/// The reads of the grants and of the issuer keys (kept apart from
/// [`OTHERS`] for its length).
const GRANT_READS: [&[&str]; 4] = [
    &["grants", "list"],
    &["grants", "get"],
    &["issuer-keys", "list"],
    &["issuer-keys", "get"],
];

/// Every write: [`WRITES`] and [`SET_WRITES`].
fn writes() -> impl Iterator<Item = Command> {
    WRITES.into_iter().chain(SET_WRITES)
}

/// Every other command: [`OTHERS`] and [`GRANT_READS`].
fn others() -> impl Iterator<Item = &'static [&'static str]> {
    OTHERS.into_iter().chain(GRANT_READS)
}

/// `remote WORDS` with CONN at `endpoint` and the files `ca`, `cert` and
/// `key`, then `more`.
fn command_line<S: AsRef<std::ffi::OsStr>>(
    words: &[&str],
    endpoint: &str,
    files: [&OsString; 3],
    more: &[S],
) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = std::iter::once("remote")
        .chain(words.iter().copied())
        .chain(["--endpoint", endpoint])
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

/// [`command_line`] at [`ENDPOINT`] with files that do not exist.
fn unread(words: &[&str], more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    command_line(words, ENDPOINT, [&none, &none, &none], more)
}

/// [`parsed`] of `remote WORDS`.
fn parsed_words(words: &[&str]) -> Run {
    let (last, first) = words.split_last().unwrap();
    parsed(&first.join(" "), last)
}

// Mutants: `--dry-run` dropped from a write's switches, or taken twice;
// the switch taking a value.
#[test]
fn every_remote_write_takes_dry_run_once() {
    for (words, flags) in writes() {
        let name = words.join(" ");
        let mut more = flags.to_vec();
        more.push(DRY_RUN);
        assert_eq!(
            remote(&unread(words, &more), &[]),
            parsed_words(words),
            "{name}"
        );
        // First among the flags too.
        let mut first = vec![DRY_RUN];
        first.extend_from_slice(flags);
        assert_eq!(
            remote(&unread(words, &first), &[]),
            parsed_words(words),
            "{name}"
        );
        more.push(DRY_RUN);
        assert_eq!(
            remote(&unread(words, &more), &[]),
            usage("--dry-run is given more than once"),
            "{name}"
        );
        // A switch takes no value: what follows it is the next flag.
        let mut valued = flags.to_vec();
        valued.extend([DRY_RUN, "yes"]);
        let position = unread(words, &valued).len();
        assert_eq!(
            remote(&unread(words, &valued), &[]),
            usage(&format!(
                "argument {position} is not a flag of remote {name}"
            )),
            "{name}"
        );
    }
}

// Mutants: `--dry-run` taken by a read, a decision (approve, cancel or
// reject: the service has no dry run of a decision) or `remote status`.
#[test]
fn no_other_remote_command_takes_dry_run() {
    for words in others() {
        let name = words.join(" ");
        assert_eq!(
            remote(&unread(words, &[DRY_RUN]), &[]),
            usage(&format!("remote {name} has no flag --dry-run")),
            "{name}"
        );
    }
}

/// Each remote command of the help's usage lines: its words after
/// `remote`, up to CONN, one per alternative of a word `a|b`.
fn help_commands(help: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    for line in help.lines() {
        let Some(rest) = line.trim_start().strip_prefix("skyoauth-operator remote ") else {
            continue;
        };
        let words: Vec<&str> = rest.split(' ').take_while(|word| *word != "CONN").collect();
        let mut expanded = vec![Vec::new()];
        for word in words {
            expanded = expanded
                .into_iter()
                .flat_map(|start: Vec<String>| {
                    word.split('|').map(move |choice| {
                        let mut next = start.clone();
                        next.push(choice.to_owned());
                        next
                    })
                })
                .collect();
        }
        commands.extend(expanded);
    }
    commands
}

// Mutants: a remote write added to the help (and the command line) that
// neither table names, so its `--dry-run` would go untested; a table's
// command that is not the help's.
#[test]
fn the_tables_are_every_remote_command_of_the_help() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let mut shown = help_commands(&help.stdout);
    shown.sort();
    let mut tabled: Vec<Vec<String>> = writes()
        .map(|(words, _)| words)
        .chain(others())
        .map(|words| words.iter().map(|word| (*word).to_owned()).collect())
        .collect();
    tabled.sort();
    assert_eq!(shown, tabled);
}

// Mutants: the dry run's paragraph dropped from the help, or not naming
// the decisions it excludes, the acknowledgement, the output or the exits.
#[test]
fn the_help_shows_the_dry_run() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "--dry-run, a switch of every remote write above but approve, cancel and\nreject (which \
         refuse it, as do the reads and remote status)",
        "sent to the write's dry run\n(/admin/v1/dry-run/...), which runs the write and rolls \
         it back, so\nnothing is changed.",
        "--acknowledge-widening is not needed for it",
        "after result: dry run, not applied: nothing was changed",
        "with --json, one object of the answer and \"result\":\"dry_run\".",
        "Exit 0 either way; 1 refused, as the write would be",
        "6 any other\nfailure, a 200 lost or cut off and a 204 included, since nothing was\n\
         changed; 5 only for an answer that is not a dry run's, which may be the\nwrite's own: \
         another 2xx (a 201 or 202), whole or cut off, or a 200 whose\nbody is not a dry run's.",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs};

    use serde_json::Value;

    use super::{DRY_RUN, NONE, command_line};
    use crate::{
        cli::{
            Run,
            remote::{
                INSTANCE, UNCHANGED_NEXT, remote,
                unix::{Files, failed, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    /// Runs `remote WORDS` with `flags` and `--dry-run` against a server
    /// answering the instance read, then `answer`: the run and what the
    /// server saw. `body`, when given, is written to the file `--body`
    /// names (`BODY` among the flags). The endpoint is never printed.
    fn run(words: &[&str], flags: &[&str], body: Option<&str>, answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let body_path = files.ca.with_file_name("body.json");
        let body_path = body_path.to_str().unwrap().to_owned();
        if let Some(body) = body {
            fs::write(&body_path, body).unwrap();
        }
        let mut more: Vec<&str> = flags
            .iter()
            .map(|flag| {
                if *flag == "BODY" {
                    body_path.as_str()
                } else {
                    flag
                }
            })
            .collect();
        more.push(DRY_RUN);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = command_line(words, &host, [&paths[0], &paths[1], &paths[2]], &more);
        let mut hidden = files.hidden.clone();
        hidden.extend([host, OTHER_INSTANCE.to_owned(), body_path]);
        let printed = remote(&arguments, &hidden);
        (printed, server.seen())
    }

    /// The dry run's request, after the instance read: its start (method
    /// and path) and its body, exactly.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    fn ok(stdout: &str) -> Run {
        Run {
            code: 0,
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The first line of an applied preview.
    const APPLIES: &str =
        "result: dry run, not applied: nothing was changed; the write would apply now\n";

    /// The first line of a pending preview.
    const PENDS: &str = "result: dry run, not applied: nothing was changed; the write would be \
                         left pending for a distinct security_admin's approval\n";

    /// The tenant create flags.
    const CREATE: [&str; 4] = ["--name", "Tenant \"A\" \u{e9}", "--status", "enabled"];

    /// The service's preview of the tenant create (its bytes as the
    /// service writes them: the members of a change and of an object
    /// sorted, the generated IDs null).
    const CREATED: &str = r#"{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["tenant.create"],"changes":[{"after":{"created_at":1790000000123456,"id":null,"name":"Tenant \"A\" é","revision":1,"secret_namespace":null,"single_actor_mode":false,"status":"enabled","widening_second_approver":false},"before":null,"id":null,"kind":"tenant"}],"not_shown":[],"generated":["changes.0.after.id","changes.0.after.secret_namespace","changes.0.id"]}"#;

    /// [`CREATED`] printed.
    const CREATED_TEXT: &str = "result: dry run, not applied: nothing was changed; the write \
        would apply now\n\
        dry_run: true\n\
        mode: \"success\"\n\
        acknowledgement_required: false\n\
        events: [\"tenant.create\"]\n\
        changes: 1\n\
        changes[0].kind: \"tenant\"\n\
        changes[0].id: null\n\
        changes[0].before: null\n\
        changes[0].after: {\"created_at\":1790000000123456,\"id\":null,\"name\":\"Tenant \\\"A\\\" \
        \\u{e9}\",\"revision\":1,\"secret_namespace\":null,\"single_actor_mode\":false,\"status\":\
        \"enabled\",\"widening_second_approver\":false}\n\
        not_shown: []\n\
        generated: [\"changes.0.after.id\",\"changes.0.after.secret_namespace\",\"changes.0.id\"]\n";

    /// The tenant update of `ten_1` at 2.
    const UPDATE: [&str; 8] = [
        "--tenant",
        "ten_1",
        "--name",
        "Tenant B",
        "--status",
        "enabled",
        "--expected-revision",
        "2",
    ];

    /// The service's preview of [`UPDATE`]: the members that differ.
    const UPDATED: &str = r#"{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["tenant.update"],"changes":[{"after":{"name":"Tenant B","revision":3},"before":{"name":"Tenant A","revision":2},"id":"ten_1","kind":"tenant"}],"not_shown":[],"generated":[]}"#;

    /// The binding delete of `bnd_1` at 3.
    const DELETE: [&str; 6] = [
        "--tenant",
        "ten_a",
        "--binding",
        "bnd_1",
        "--expected-revision",
        "3",
    ];

    /// The service's preview of [`DELETE`], applied at once (the gate
    /// off): widening, the binding as it was.
    const DELETED: &str = r#"{"dry_run":true,"mode":"success_widening","acknowledgement_required":true,"events":["principal_binding.delete"],"changes":[{"after":null,"before":{"claim_match_policy":{"sub":"repo:o/r"},"id":"bnd_1","name":"deploy","profile":"generic_production","revision":3,"status":"disabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"},"id":"bnd_1","kind":"principal_binding"}],"not_shown":[],"generated":[]}"#;

    /// The service's preview of a binding create left pending (the gate
    /// on): the operation it would store, its binding ID generated.
    const QUEUED: &str = r#"{"dry_run":true,"mode":"pending","acknowledgement_required":true,"operation":{"tenant_id":"ten_a","kind":"principal_binding_create","expected_revision":0,"expires_at":1790086400123456,"plan":"{\"binding_id\":null,\"name\":\"deploy\",\"requester_credential_id\":\"cred_1\",\"status\":\"enabled\"}"},"generated":["binding_id"]}"#;

    /// [`QUEUED`] printed.
    const QUEUED_TEXT: &str = "result: dry run, not applied: nothing was changed; the write \
        would be left pending for a distinct security_admin's approval\n\
        dry_run: true\n\
        mode: \"pending\"\n\
        acknowledgement_required: true\n\
        operation.tenant_id: \"ten_a\"\n\
        operation.kind: \"principal_binding_create\"\n\
        operation.expected_revision: 0\n\
        operation.expires_at: 1790086400123456\n\
        operation.plan: \"{\\\"binding_id\\\":null,\\\"name\\\":\\\"deploy\\\",\\\"requester_\
        credential_id\\\":\\\"cred_1\\\",\\\"status\\\":\\\"enabled\\\"}\"\n\
        generated: [\"binding_id\"]\n";

    /// A binding create's file.
    const BINDING_FILE: &str = r#"{"name":"deploy","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{"sub":"repo:o/r"},"workload_principal_id":"wld_1","status":"enabled"}"#;

    /// The service's preview of a grant's binding add: the list and the
    /// revision that change.
    const ADDED: &str = r#"{"dry_run":true,"mode":"success_widening","acknowledgement_required":true,"events":["service_grant.update"],"changes":[{"after":{"allowed_binding_ids":["bnd_1","bnd_5"],"revision":5},"before":{"allowed_binding_ids":["bnd_1"],"revision":4},"id":"grnt_1","kind":"service_grant"}],"not_shown":[],"generated":[]}"#;

    /// The service's preview of a grant's audience removal.
    const REMOVED: &str = r#"{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["service_grant.update"],"changes":[{"after":{"resource_server_ids":["rsrv_1"],"revision":5},"before":{"resource_server_ids":["rsrv_1","rsrv_2"],"revision":4},"id":"grnt_1","kind":"service_grant"}],"not_shown":[],"generated":[]}"#;

    /// The service's preview of the policy toggle to `false`, always
    /// pending, its acknowledgement the toggle's.
    const TOGGLED: &str = r#"{"dry_run":true,"mode":"pending","acknowledgement_required":true,"operation":{"tenant_id":null,"kind":"instance_security_policy_update","expected_revision":1,"expires_at":1790086400123456,"plan":"{\"requester_credential_id\":\"cred_1\",\"widening_second_approver\":false}"},"generated":[]}"#;

    /// `ten_a`'s grant `grnt_1` at 4, then `more`.
    fn grant_at_4(more: [&'static str; 2]) -> Vec<&'static str> {
        let mut flags = vec![
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--expected-revision",
            "4",
        ];
        flags.extend(more);
        flags
    }

    // Mutants: a dry run sent to the write's own path, or to another; its
    // method or body not the write's (the name not escaped as the service
    // writes JSON, the revision dropped); the preview printed in another
    // form or order, `nothing was changed` left out, a string not escaped
    // for the terminal; `--json` ignored or without `"result":"dry_run"`.
    #[test]
    fn a_dry_run_sends_the_writes_request_to_its_dry_run_path() {
        let (printed, seen) = run(
            &["tenants", "create"],
            &CREATE,
            None,
            response("200 OK", CREATED),
        );
        assert_eq!(printed, ok(CREATED_TEXT));
        sent(
            &seen,
            "POST /admin/v1/dry-run/tenants HTTP/1.1\r\n",
            "{\"name\":\"Tenant \\\"A\\\" \u{e9}\",\"status\":\"enabled\"}",
        );
        let mut json = UPDATE.to_vec();
        json.push("--json");
        let (printed, seen) = run(
            &["tenants", "update"],
            &json,
            None,
            response("200 OK", UPDATED),
        );
        assert_eq!(
            printed,
            ok(&format!(
                "{},\"result\":\"dry_run\"}}\n",
                &UPDATED[..UPDATED.len() - 1]
            ))
        );
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        assert_eq!(shown["dry_run"], true);
        sent(
            &seen,
            "PATCH /admin/v1/dry-run/tenants/ten_1 HTTP/1.1\r\n",
            r#"{"name":"Tenant B","status":"enabled","expected_revision":2}"#,
        );
        let (printed, _) = run(
            &["tenants", "update"],
            &UPDATE,
            None,
            response("200 OK", UPDATED),
        );
        assert_eq!(
            printed,
            ok(&format!(
                "{APPLIES}dry_run: true\nmode: \"success\"\nacknowledgement_required: false\n\
                 events: [\"tenant.update\"]\nchanges: 1\nchanges[0].kind: \"tenant\"\n\
                 changes[0].id: \"ten_1\"\nchanges[0].before: {{\"name\":\"Tenant A\",\
                 \"revision\":2}}\nchanges[0].after: {{\"name\":\"Tenant B\",\"revision\":3}}\n\
                 not_shown: []\ngenerated: []\n"
            ))
        );
    }

    // Mutants: `--acknowledge-widening` required for a dry run, or sent
    // when not given, or dropped when given; a delete's preview (the
    // object removed, `after` null) or a list-set write's refused; a
    // widening preview's acknowledgement not printed.
    #[test]
    fn a_delete_and_a_list_set_write_are_previewed_as_sent() {
        for (flags, body) in [
            (DELETE.to_vec(), r#"{"expected_revision":3}"#),
            (
                DELETE
                    .iter()
                    .copied()
                    .chain(["--acknowledge-widening"])
                    .collect(),
                r#"{"expected_revision":3,"acknowledge_widening":true}"#,
            ),
        ] {
            let (printed, seen) = run(
                &["bindings", "delete"],
                &flags,
                None,
                response("200 OK", DELETED),
            );
            assert_eq!(printed.code, 0, "{printed:?}");
            assert!(printed.stdout.starts_with(APPLIES), "{printed:?}");
            for line in [
                "mode: \"success_widening\"\n",
                "acknowledgement_required: true\n",
                "changes[0].id: \"bnd_1\"\n",
                "changes[0].after: null\n",
                "changes[0].before: {\"claim_match_policy\":{\"sub\":\"repo:o/r\"},\"id\":\
                 \"bnd_1\",",
            ] {
                assert!(printed.stdout.contains(line), "{line}: {printed:?}");
            }
            sent(
                &seen,
                "DELETE /admin/v1/dry-run/tenants/ten_a/bindings/bnd_1 HTTP/1.1\r\n",
                body,
            );
        }
        let (printed, seen) = run(
            &["grants", "bindings", "add"],
            &grant_at_4(["--binding", "bnd_5"]),
            None,
            response("200 OK", ADDED),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.contains(
                "changes[0].before: {\"allowed_binding_ids\":[\"bnd_1\"],\"revision\":4}\n\
                 changes[0].after: {\"allowed_binding_ids\":[\"bnd_1\",\"bnd_5\"],\"revision\":5}\n"
            ),
            "{printed:?}"
        );
        sent(
            &seen,
            "POST /admin/v1/dry-run/tenants/ten_a/grants/grnt_1/bindings HTTP/1.1\r\n",
            r#"{"binding_id":"bnd_5","expected_revision":4}"#,
        );
        let (printed, seen) = run(
            &["grants", "audiences", "remove"],
            &grant_at_4(["--resource-server", "rsrv_2"]),
            None,
            response("200 OK", REMOVED),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(printed.stdout.starts_with(APPLIES), "{printed:?}");
        sent(
            &seen,
            "DELETE /admin/v1/dry-run/tenants/ten_a/grants/grnt_1/audiences/rsrv_2 HTTP/1.1\r\n",
            r#"{"expected_revision":4}"#,
        );
    }

    // Mutants: a pending preview not exit 0, printed as applied, or
    // without the operation it would store; its `--json` not one object;
    // the policy toggle's acknowledgement taken from the mode rather than
    // the toggle; another kind, tenant or revision taken.
    #[test]
    fn a_pending_preview_is_exit_0_and_names_its_operation() {
        let (printed, seen) = run(
            &["bindings", "create"],
            &["--tenant", "ten_a", "--body", "BODY"],
            Some(BINDING_FILE),
            response("200 OK", QUEUED),
        );
        assert_eq!(printed, ok(QUEUED_TEXT));
        sent(
            &seen,
            "POST /admin/v1/dry-run/tenants/ten_a/bindings HTTP/1.1\r\n",
            BINDING_FILE,
        );
        let (printed, _) = run(
            &["bindings", "create"],
            &["--tenant", "ten_a", "--body", "BODY", "--json"],
            Some(BINDING_FILE),
            response("200 OK", QUEUED),
        );
        assert_eq!(
            printed,
            ok(&format!(
                "{},\"result\":\"dry_run\"}}\n",
                &QUEUED[..QUEUED.len() - 1]
            ))
        );
        let flags = [
            "--widening-second-approver",
            "false",
            "--expected-revision",
            "1",
        ];
        let (printed, seen) = run(
            &["instance-security-policy", "update"],
            &flags,
            None,
            response("200 OK", TOGGLED),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(printed.stdout.starts_with(PENDS), "{printed:?}");
        assert!(
            printed.stdout.contains("acknowledgement_required: true\n"),
            "{printed:?}"
        );
        sent(
            &seen,
            "PATCH /admin/v1/dry-run/instance-security-policy HTTP/1.1\r\n",
            r#"{"widening_second_approver":false,"expected_revision":1}"#,
        );
        // The toggle's plan the other value's: exit 6.
        let reversed = TOGGLED.replace(
            r#"\"widening_second_approver\":false"#,
            r#"\"widening_second_approver\":true"#,
        );
        assert_ne!(reversed, TOGGLED);
        let (printed, _) = run(
            &["instance-security-policy", "update"],
            &flags,
            None,
            response("200 OK", &reversed),
        );
        assert_eq!(printed.code, 6, "{printed:?}");
        // A preview of another kind or revision than the write's is not
        // taken: exit 6.
        for (from, to) in [
            ("principal_binding_create", "principal_binding_update"),
            (r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            (r#""expected_revision":0"#, r#""expected_revision":1"#),
        ] {
            let (printed, _) = run(
                &["bindings", "create"],
                &["--tenant", "ten_a", "--body", "BODY"],
                Some(BINDING_FILE),
                response("200 OK", &QUEUED.replace(from, to)),
            );
            assert_eq!(printed.code, 6, "{to}: {printed:?}");
        }
    }

    /// The service's preview of a keyset version create.
    const VERSION_CREATED: &str = r#"{"dry_run":true,"mode":"success_widening","acknowledgement_required":true,"events":["trust_keyset_version.create"],"changes":[{"after":{"id":null,"status":"enabled"},"before":null,"id":null,"kind":"trust_keyset_version"}],"not_shown":["public_jwks"],"generated":["changes.0.after.id","changes.0.id"]}"#;

    // Mutants: a dry run handed to the TLS writer at once, as a read is,
    // which takes at most 64 KiB of it (WriteZero, exit 6, never sent);
    // a body cut or padded on the way.
    #[test]
    fn a_dry_run_of_a_body_over_64_kib_is_sent_whole() {
        for size in [65_537, skyoauth_operator::remote::MAX_KEYSET_BODY_BYTES] {
            let body = format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8));
            assert_eq!(body.len(), size);
            let (printed, seen) = run(
                &["keyset-versions", "create"],
                &["--tenant", "ten_a", "--keyset", "tks_1", "--body", "BODY"],
                Some(&body),
                response("200 OK", VERSION_CREATED),
            );
            assert_eq!(printed.code, 0, "{size}: {printed:?}");
            assert!(printed.stdout.starts_with(APPLIES), "{size}: {printed:?}");
            let request = &seen.requests[1];
            assert!(
                request.starts_with(
                    b"POST /admin/v1/dry-run/tenants/ten_a/keysets/tks_1/versions HTTP/1.1\r\n"
                ),
                "{size}"
            );
            assert!(
                request.ends_with(format!("\r\n\r\n{body}").as_bytes()),
                "{size}"
            );
        }
    }

    /// One write of each of the 18 families (each a runner of its own in
    /// the binary): the kind of the object it changes and its ID, `None`
    /// for the credential it creates.
    const FAMILIES: [(&[&str], &str, Option<&str>); 18] = [
        (
            &["trust-sources", "disable"],
            "trust_source",
            Some("tsrc_1"),
        ),
        (&["keysets", "update"], "trust_keyset", Some("kset_2")),
        (
            &["keyset-versions", "disable"],
            "trust_keyset_version",
            Some("tkv_1"),
        ),
        (
            &["instance-security-policy", "update"],
            "instance_security_policy",
            Some(INSTANCE),
        ),
        (
            &["egress-allowlist", "disable"],
            "egress_allowlist_entry",
            Some("egr_1"),
        ),
        (
            &["operator-roles", "disable"],
            "admin_role_binding",
            Some("arb_2"),
        ),
        (&["operators", "disable"], "admin_identity", Some("adm_1")),
        (&["credentials", "add"], "admin_credential", None),
        (
            &["resource-servers", "disable"],
            "resource_server",
            Some("rsrv_1"),
        ),
        (
            &["tenant-assignments", "disable"],
            "audience_tenant_assignment",
            Some("ata_1"),
        ),
        (&["actions", "update"], "resource_action", Some("act_1")),
        (
            &["checkers", "tenants", "add"],
            "resource_server_checker",
            Some("chk_1"),
        ),
        (&["tenants", "disable"], "tenant", Some("ten_1")),
        (&["principals", "disable"], "principal", Some("svc_1")),
        (&["services", "disable"], "service_identity", Some("svc_1")),
        (&["bindings", "disable"], "principal_binding", Some("bnd_1")),
        (&["grants", "disable"], "service_grant", Some("grnt_1")),
        (
            &["issuer-keys", "disable"],
            "issuer_key_version",
            Some("isk_1"),
        ),
    ];

    /// The service's applied preview of a write that changes the object
    /// `id` of `kind` (`None`: creates one, its ID generated, its key not
    /// shown).
    fn preview_of(kind: &str, id: Option<&str>) -> String {
        match id {
            Some(id) => format!(
                r#"{{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["{kind}.update"],"changes":[{{"after":{{"revision":8}},"before":{{"revision":7}},"id":"{id}","kind":"{kind}"}}],"not_shown":[],"generated":[]}}"#
            ),
            None => format!(
                r#"{{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["{kind}.create"],"changes":[{{"after":{{"id":null,"revision":1}},"before":null,"id":null,"kind":"{kind}"}}],"not_shown":["public_key_der"],"generated":["changes.0.after.id","changes.0.id"]}}"#
            ),
        }
    }

    /// An Ed25519 public key's DER (RFC 8032's first test key).
    const ED25519: [u8; 44] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98,
        0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
        0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    /// The method a write sends (`<METHOD> /admin/v1/...`).
    fn method(words: &[&str]) -> &'static str {
        match words.last().copied() {
            Some("create" | "enroll" | "add") => "POST",
            Some("delete" | "remove") => "DELETE",
            _ => "PATCH",
        }
    }

    // Mutants: a runner's `--dry-run` taken but its write sent (the
    // write's own path, a real write), or another write's dry run sent;
    // a family's preview refused, or printed as anything but a preview.
    #[test]
    fn every_write_sends_its_dry_run_and_each_family_takes_its_preview() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let body = files.ca.with_file_name("body.json");
        fs::write(&body, "{}").unwrap();
        let key = files.ca.with_file_name("public-key.der");
        fs::write(&key, ED25519).unwrap();
        let mut previewed = 0;
        for (words, flags) in super::writes() {
            let family = FAMILIES.iter().find(|(named, ..)| *named == words);
            let answer = match family {
                Some((_, kind, id)) => response("200 OK", &preview_of(kind, *id)),
                None => error("409 Conflict", "stale_revision"),
            };
            let server = Server::start(Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
            ));
            let host = server.endpoint();
            let mut more: Vec<OsString> = Vec::new();
            let mut last = "";
            for flag in flags {
                more.push(match (last, *flag) {
                    ("--body", NONE) => body.clone().into(),
                    ("--public-key", NONE) => key.clone().into(),
                    _ => (*flag).into(),
                });
                last = flag;
            }
            more.push(DRY_RUN.into());
            let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
            let arguments = command_line(words, &host, [&paths[0], &paths[1], &paths[2]], &more);
            let printed = remote(&arguments, &[host]);
            let seen = server.seen();
            assert_eq!(seen.requests.len(), 2, "{words:?}: {printed:?}");
            let request = String::from_utf8_lossy(&seen.requests[1]).into_owned();
            let start = format!("{} /admin/v1/dry-run/", method(words));
            assert!(request.starts_with(&start), "{words:?}: {request}");
            if family.is_some() {
                assert_eq!(printed.code, 0, "{words:?}: {printed:?}");
                assert!(
                    printed.stdout.starts_with(APPLIES),
                    "{words:?}: {printed:?}"
                );
                previewed += 1;
            } else {
                assert_eq!(printed.code, 1, "{words:?}: {printed:?}");
            }
        }
        assert_eq!(previewed, FAMILIES.len());
    }

    // Mutants: a dry run whose output cannot be written given the write's
    // line (the tenant create "applied ... do not run it again"), or exit
    // 5 when standard error cannot be written either (as a write that
    // committed is); either not exit 3.
    #[test]
    fn a_dry_run_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let read_only = files.ca.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        for stderr_read_only in [false, true] {
            let server = Server::start(Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", CREATED)]),
            ));
            let host = server.endpoint();
            let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
            let mut flags = CREATE.to_vec();
            flags.push(DRY_RUN);
            let arguments = command_line(
                &["tenants", "create"],
                &host,
                [&paths[0], &paths[1], &paths[2]],
                &flags,
            );
            let stderr = if stderr_read_only {
                std::process::Stdio::from(fs::File::open(&read_only).unwrap())
            } else {
                std::process::Stdio::piped()
            };
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
                .args(&arguments)
                .stdin(std::process::Stdio::null())
                .stdout(fs::File::open(&read_only).unwrap())
                .stderr(stderr)
                .output()
                .unwrap();
            assert_eq!(server.seen().requests.len(), 2);
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(
                output.status.code(),
                Some(3),
                "{stderr_read_only}: {stderr}"
            );
            if stderr_read_only {
                assert!(stderr.is_empty(), "{stderr}");
            } else {
                assert!(
                    stderr.starts_with("skyoauth-operator: the output cannot be written ("),
                    "{stderr}"
                );
                assert!(stderr.ends_with(")\n"), "{stderr}");
                assert_eq!(stderr.lines().count(), 1, "{stderr}");
            }
        }
        assert!(fs::read(&read_only).unwrap().is_empty());
    }

    /// The line after a dry run's 503 `auth_unavailable`.
    const AGAIN: &str = "Nothing was changed. The object the dry run read changed while it \
                         ran, or the service could not check the request: run the dry run again.";

    // Mutants: a refused dry run not exit 1, or given the write's reconcile
    // or hint; a 503 `auth_unavailable` (the dry run's basis check) not
    // saying that nothing was changed and that it may be run again.
    #[test]
    fn a_refused_dry_run_is_exit_1() {
        for (status, code) in [
            ("409 Conflict", "stale_revision"),
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("422 Unprocessable Content", "widening_not_acknowledged"),
            ("400 Bad Request", "invalid_request"),
        ] {
            let (printed, seen) = run(&["tenants", "update"], &UPDATE, None, error(status, code));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("remote tenants update --dry-run: refused by the server: {code}")
                ),
                "{code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, _) = run(
            &["tenants", "update"],
            &UPDATE,
            None,
            error("503 Service Unavailable", "auth_unavailable"),
        );
        assert_eq!(
            printed,
            failed(
                1,
                &format!(
                    "remote tenants update --dry-run: refused by the server: \
                     auth_unavailable\n{AGAIN}"
                )
            )
        );
    }

    /// The reconcile after an answer that is not a dry run's.
    const NOT_DRY_RUN: &str = "Reconcile first: the server answered this dry run as it answers \
                               the write itself, which a dry run never is, so the write may have \
                               been applied.";

    // Mutants: the write's own answer (201 or 200 applied, 202 pending) or
    // a 200 whose body is not a dry run's taken as a preview, or printed
    // as applied; such an answer not exit 5, or without the reconcile.
    #[test]
    fn an_answer_that_is_not_a_dry_runs_is_exit_5() {
        let applied = r#"{"result":"applied","object":{"id":"ten_1"}}"#;
        // A write's status, its answer cut off.
        let mut created = response("201 Created", applied);
        created.truncate(created.len() - 5);
        let mut queued = response("202 Accepted", applied);
        queued.truncate(20);
        for answer in [
            created,
            queued,
            response("201 Created", CREATED),
            response("201 Created", applied),
            response("200 OK", applied),
            response(
                "202 Accepted",
                r#"{"result":"pending","operation":{"id":"op_1"}}"#,
            ),
            response(
                "200 OK",
                &CREATED.replace(r#""dry_run":true"#, r#""dry_run":false"#),
            ),
            response(
                "200 OK",
                &CREATED.replace(r#"{"dry_run":true,"mode""#, r#"{"mode""#),
            ),
            response("200 OK", "[]"),
            response("200 OK", "not json"),
        ] {
            let (printed, seen) = run(&["tenants", "create"], &CREATE, None, answer);
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed
                    .stderr
                    .starts_with("skyoauth-operator: remote tenants create --dry-run: "),
                "{printed:?}"
            );
            assert!(printed.stderr.contains("is not a dry run's"), "{printed:?}");
            assert!(printed.stderr.contains(NOT_DRY_RUN), "{printed:?}");
            assert_eq!(seen.requests.len(), 2);
        }
    }

    // Mutants: a lost answer (cut off, a status the client never takes, or
    // a dry run's of another shape) reported as an unknown outcome, or as
    // a write that may have applied, or not exit 6; a preview of another
    // shape taken.
    #[test]
    fn a_lost_or_malformed_answer_is_exit_6_and_unchanged() {
        let mut cut = response("200 OK", CREATED);
        cut.truncate(cut.len() - 5);
        let start = CREATED.find(r#""changes":["#).unwrap() + r#""changes":["#.len();
        let end = CREATED.find(r#"],"not_shown""#).unwrap();
        let (head, change, tail) = (&CREATED[..start], &CREATED[start..end], &CREATED[end..]);
        let malformed = [
            // No change, or two.
            format!("{head}{tail}"),
            format!("{head}{change},{change}{tail}"),
            // Another member, or one missing.
            CREATED.replace(r#","generated":"#, r#","more":1,"generated":"#),
            CREATED.replace(r#","not_shown":[]"#, ""),
            // A mode, an event or a generated path outside their bounds.
            CREATED.replace(r#""mode":"success""#, r#""mode":"applied""#),
            CREATED.replace(r#""tenant.create""#, r#""Tenant create""#),
            CREATED.replace(
                r#""changes.0.after.id","changes.0.after.secret_namespace""#,
                r#""changes.0.after.secret_namespace","changes.0.after.id""#,
            ),
            CREATED.replace(r#""changes.0.id"]"#, r#""changes.0.kind"]"#),
            // A change of another kind, or the acknowledgement not the mode's.
            CREATED.replace(r#""kind":"tenant""#, r#""kind":"principal""#),
            CREATED.replace(
                r#""acknowledgement_required":false"#,
                r#""acknowledgement_required":true"#,
            ),
        ];
        let mut answers = vec![Vec::new(), cut, response("204 No Content", "")];
        answers.extend(malformed.iter().map(|body| response("200 OK", body)));
        for answer in answers {
            let (printed, seen) = run(&["tenants", "create"], &CREATE, None, answer);
            assert_eq!(printed.code, 6, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed
                    .stderr
                    .starts_with("skyoauth-operator: remote tenants create --dry-run: "),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(UNCHANGED_NEXT), "{printed:?}");
            assert!(!printed.stderr.contains("Reconcile"), "{printed:?}");
            assert!(!printed.stderr.contains("may have"), "{printed:?}");
            assert_eq!(seen.requests.len(), 2);
        }
    }
}
