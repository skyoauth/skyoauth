//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the keyset version reads of `docs/proposals/operator-cli-remote.md`
//! ("S9b PR 2a, the keyset-version reads, as built"), `remote
//! keyset-versions list` and `get`, run as a process over real mutual TLS on
//! the stage of [`super::binary_tenant_fixture`] ([`untoggled`]: `ten_a`'s
//! `trust_admin` `REQUESTER`, the instance `security_admin`s `SECOND` and
//! `OTHER`, the keyset `ks_a1` of `ten_a`). The operator's own tests
//! (`operator/tests/remote/reads.rs`, `operator/tests/cli/remote_keyset*.rs`)
//! run the same commands against scripted bytes; here the service's own
//! routes answer (`service/src/admin_http/keysets.rs`), so a route, a
//! member, the page rule or an error code that the binary and the service
//! read differently fails.
//!
//! **The versions** are seeded with the registry's bare writer
//! (`registry::test_support::create_trust_keyset_version`), stored as a
//! create stores them (the projection and fingerprint of
//! `jwk::validate_keyset`): `ks_a1`'s, one enabled with an expiry and the
//! others disabled with none; `ks_a2` (`ten_a`) and `ks_b1` (`ten_b`) hold
//! one version each, the off-scope reads' targets. No write is sent.
//!
//! **What is asserted**, from the contract (`docs/contracts/public-api.md`,
//! the rows `/admin/v1/tenants/{tenant}/keysets/{keyset}/versions` and
//! `.../versions/{version}`) and the proposal: a `--json` read prints the
//! listener's body for the same request byte for byte with `"result":"ok"`
//! last; a text get prints the nine members as `NAME: value` lines in the
//! contract's order and `result: ok`, a text list `versions: N`, each
//! version's members as `versions[I].NAME: value`, `next:` and `result: ok`;
//! the pages list every version by ID byte-wise, the server's default page
//! of 100, `next` the last ID of a page a version follows, else `null`. The
//! reads are the tenant `trust_admin`'s only: an instance `security_admin`,
//! another tenant and a tenant that does not exist are 403 `forbidden`; a
//! keyset the tenant does not hold and a version the path's keyset does not
//! hold are 404 `not_found`. Each refusal is exit 1 with the code and
//! nothing on standard output, the ledger unchanged, after a positive
//! control.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`).

use std::{collections::BTreeSet, time::Duration};

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::KEYSET_VERSIONS,
    jwk::{KNOWN_ALGORITHMS, validate_keyset},
    persistence::registry::{self, NewTrustKeyset, NewTrustKeysetVersion, Status},
};

use super::{
    a22_binary::{Run, refused},
    a22_tls_writes::Stage,
    binary_tenant_fixture::{ED25519_X, KEYSET, REQUESTER, TENANT, untoggled, version_uri},
    ledger::{assert_unchanged, ledger},
    wire_fixture::at,
};

const FAMILY: &str = "keyset-versions";
/// The server's default page (a list sends no `limit`).
const PAGE: usize = 100;
/// The members of a version, in the contract's order.
const MEMBERS: [&str; 9] = [
    "id",
    "tenant_id",
    "keyset_id",
    "fingerprint",
    "effective_at",
    "expires_at",
    "status",
    "provenance",
    "revision",
];

/// The `n`th seeded version of `ks_a1`.
fn id(n: usize) -> String {
    format!("kv_r{n:03}")
}

/// Writes the keyset `keyset` of `tenant`, enabled.
async fn keyset(stage: &Stage, tenant: &str, keyset: &str) {
    registry::test_support::create_trust_keyset(
        &stage.pool,
        &NewTrustKeyset {
            id: keyset.into(),
            tenant_id: tenant.into(),
            name: format!("keyset-{keyset}"),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// Writes the version `id` of `tenant`'s `keyset`: the one Ed25519 key as
/// `kid` `id`; enabled from the bootstrap for 30 days when `enabled`, else
/// disabled with no expiry.
async fn version(stage: &Stage, tenant: &str, keyset: &str, id: &str, enabled: bool) {
    let jwks = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": id, "x": ED25519_X}]});
    let keys = validate_keyset(&jwks, &KNOWN_ALGORITHMS).unwrap();
    let Value::Object(provenance) = json!({"supplied_by": "a22", "n": id}) else {
        unreachable!()
    };
    let (status, expires_at) = if enabled {
        (
            Status::Enabled,
            Some(at(0) + Duration::from_secs(30 * 86_400)),
        )
    } else {
        (Status::Disabled, None)
    };
    registry::test_support::create_trust_keyset_version(
        &stage.pool,
        &NewTrustKeysetVersion {
            id: id.into(),
            tenant_id: tenant.into(),
            keyset_id: keyset.into(),
            public_jwks: serde_json::from_str(keys.public_json()).unwrap(),
            fingerprint: keys.fingerprint().as_str().into(),
            effective_at: at(0),
            expires_at,
            status,
            provenance,
        },
    )
    .await
    .unwrap();
}

/// `body` with `"result":"ok"` as its last member, and a new line: a
/// `--json` read's output.
fn printed_ok(body: &str) -> String {
    let head = body.strip_suffix('}').unwrap_or_else(|| panic!("{body}"));
    format!("{head},\"result\":\"ok\"}}\n")
}

/// The `NAME: value` lines of `version`'s members in the contract's order,
/// each prefixed `prefix` (every value here is printable ASCII, so its
/// JSON is the binary's quoting; objects compact on one line).
fn member_lines(version: &Value, prefix: &str) -> String {
    let object = version.as_object().unwrap();
    assert_eq!(object.len(), MEMBERS.len(), "{version}");
    MEMBERS
        .iter()
        .map(|name| format!("{prefix}{name}: {}\n", object[*name]))
        .collect()
}

/// Exit 0, `stdout`, nothing on standard error.
fn ok(stdout: String) -> Run {
    Run {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

/// The versions read's URI of `ks_a1`, after `after` when given.
fn versions_uri(after: Option<&str>) -> String {
    let uri = KEYSET_VERSIONS
        .replace("{tenant}", TENANT)
        .replace("{keyset}", KEYSET);
    match after {
        Some(after) => format!("{uri}?after={after}"),
        None => uri,
    }
}

// ---------------------------------------------------------------------------
// The tests

/// The keyset versions through the binary, as the listener serves them. An
/// empty keyset's text list is `versions: 0`, `next: null`, `result: ok`.
/// With an enabled version (an expiry) and a disabled one (none): the text
/// list is each version's nine members as `versions[I].NAME: value`, in ID
/// order, then `next: null` and `result: ok`; `--json` the listener's body
/// with `"result":"ok"` last; each `get` is the version's members as
/// `NAME: value` lines and, with `--json`, its read's body. With 101
/// versions the list walked through `next` and `--after` is a page of 100
/// whose `next` is its last ID, then a page of 1 with `next` `null`, each
/// page the listener's body for the same request byte for byte, exactly
/// `versions`, `next` and `result`.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_lists_and_gets_the_keyset_versions_the_listener_serves() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    let keyset_flags = ["--tenant", TENANT, "--keyset", KEYSET];
    let run = tenancy.requester.run(&[FAMILY, "list"], &keyset_flags);
    assert_eq!(run, ok("versions: 0\nnext: null\nresult: ok\n".into()));

    version(stage, TENANT, KEYSET, &id(0), true).await;
    version(stage, TENANT, KEYSET, &id(1), false).await;
    let body = tenancy.raw(REQUESTER, &versions_uri(None)).await;
    let page: Value = serde_json::from_str(&body).unwrap();
    let versions = page["versions"].as_array().unwrap();
    let ids: Vec<&Value> = versions.iter().map(|version| &version["id"]).collect();
    assert_eq!(ids, [&json!(id(0)), &json!(id(1))], "{body}");
    assert_eq!(versions[0]["status"], "enabled", "{body}");
    assert!(versions[0]["expires_at"].is_i64(), "{body}");
    assert_eq!(
        (&versions[1]["status"], &versions[1]["expires_at"]),
        (&json!("disabled"), &Value::Null),
        "{body}"
    );
    let mut text = format!("versions: {}\n", versions.len());
    for (n, version) in versions.iter().enumerate() {
        text.push_str(&member_lines(version, &format!("versions[{n}].")));
    }
    text.push_str("next: null\nresult: ok\n");
    let run = tenancy.requester.run(&[FAMILY, "list"], &keyset_flags);
    assert_eq!(run, ok(text));
    let json_flags = [&keyset_flags[..], &["--json"]].concat();
    let run = tenancy.requester.run(&[FAMILY, "list"], &json_flags);
    assert_eq!(run, ok(printed_ok(&body)));
    for (n, element) in versions.iter().enumerate() {
        let version = id(n);
        let read = tenancy.raw(REQUESTER, &version_uri(&version)).await;
        let object: Value = serde_json::from_str(&read).unwrap();
        assert_eq!(&object, element, "the get is the page's element");
        let get = [&keyset_flags[..], &["--version", &version]].concat();
        let run = tenancy.requester.run(&[FAMILY, "get"], &get);
        assert_eq!(
            run,
            ok(format!("{}result: ok\n", member_lines(&object, "")))
        );
        let get = [&get[..], &["--json"]].concat();
        let run = tenancy.requester.run(&[FAMILY, "get"], &get);
        assert_eq!(run, ok(printed_ok(&read)));
    }

    for n in 2..=PAGE {
        version(stage, TENANT, KEYSET, &id(n), false).await;
    }
    let mut pages: Vec<(Vec<String>, Value)> = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let mut flags: Vec<String> = json_flags.iter().map(|flag| (*flag).to_owned()).collect();
        if let Some(after) = &after {
            flags.push(format!("--after={after}"));
        }
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        let run = tenancy.requester.run(&[FAMILY, "list"], &flags);
        let body = tenancy
            .raw(REQUESTER, &versions_uri(after.as_deref()))
            .await;
        assert_eq!(run, ok(printed_ok(&body)), "after {after:?}");
        let page: Value = serde_json::from_str(&run.stdout).unwrap();
        let members: BTreeSet<&str> = page
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(members, BTreeSet::from(["next", "result", "versions"]));
        let ids = page["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|version| version["id"].as_str().unwrap().to_owned())
            .collect();
        pages.push((ids, page["next"].clone()));
        assert!(pages.len() <= 3, "the pages do not end: {pages:?}");
        match page["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => break,
        }
    }
    let all: Vec<String> = (0..=PAGE).map(id).collect();
    assert_eq!(
        pages,
        [
            (all[..PAGE].to_vec(), json!(id(PAGE - 1))),
            (all[PAGE..].to_vec(), Value::Null)
        ]
    );
    tenancy.finish().await;
}

/// The keyset version reads off their scope through the binary. The
/// controls: `ten_a`'s `trust_admin` lists `ks_a1` and gets its version
/// (exit 0). Then, each exit 1 with nothing on standard output: a version
/// of `ks_a2` asked under `ks_a1`, and a version that does not exist, are
/// `not_found` ("a version the path's keyset does not hold, another
/// keyset's or another tenant's included, is 404 `not_found`"); a keyset
/// the tenant does not hold (`ks_b1`, `ten_b`'s, and `ks_zzz`, none) is
/// `not_found` for the list and the get; `ten_b` (which exists, and whose
/// `trust_admin` it is not) and `ten_zzz` (which does not) are `forbidden`
/// for both; and the instance `security_admin` `SECOND` is `forbidden` on
/// `ten_a`'s own keyset (the route is the tenant `trust_admin`'s, "for the
/// `GET` too"). The ledger is unchanged, and the requester's list still
/// reads.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_keyset_version_reads_off_their_scope_are_refused() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    version(stage, TENANT, KEYSET, &id(0), true).await;
    keyset(stage, TENANT, "ks_a2").await;
    version(stage, TENANT, "ks_a2", "kv_a2", true).await;
    keyset(stage, "ten_b", "ks_b1").await;
    version(stage, "ten_b", "ks_b1", "kv_b1", true).await;
    let list = |tenant: &'static str, keyset: &'static str| {
        vec!["--tenant", tenant, "--keyset", keyset, "--json"]
    };
    let get = |tenant: &'static str, keyset: &'static str, version: &'static str| {
        vec![
            "--tenant",
            tenant,
            "--keyset",
            keyset,
            "--version",
            version,
            "--json",
        ]
    };
    let control = |run: Run| {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        run
    };
    let listed = control(
        tenancy
            .requester
            .run(&[FAMILY, "list"], &list(TENANT, KEYSET)),
    );
    control(
        tenancy
            .requester
            .run(&[FAMILY, "get"], &get(TENANT, KEYSET, "kv_r000")),
    );
    control(
        tenancy
            .requester
            .run(&[FAMILY, "get"], &get(TENANT, "ks_a2", "kv_a2")),
    );

    let before = ledger(&stage.pool).await;
    let requester = &tenancy.requester;
    let cases: Vec<(&str, Run, &str)> = vec![
        (
            "another keyset's version",
            requester.run(&[FAMILY, "get"], &get(TENANT, KEYSET, "kv_a2")),
            "keyset-versions get",
        ),
        (
            "another tenant's version",
            requester.run(&[FAMILY, "get"], &get(TENANT, KEYSET, "kv_b1")),
            "keyset-versions get",
        ),
        (
            "a version that does not exist",
            requester.run(&[FAMILY, "get"], &get(TENANT, KEYSET, "kv_absent")),
            "keyset-versions get",
        ),
        (
            "another tenant's keyset, listed",
            requester.run(&[FAMILY, "list"], &list(TENANT, "ks_b1")),
            "keyset-versions list",
        ),
        (
            "another tenant's keyset, got",
            requester.run(&[FAMILY, "get"], &get(TENANT, "ks_b1", "kv_b1")),
            "keyset-versions get",
        ),
        (
            "a keyset that does not exist, listed",
            requester.run(&[FAMILY, "list"], &list(TENANT, "ks_zzz")),
            "keyset-versions list",
        ),
        (
            "a keyset that does not exist, got",
            requester.run(&[FAMILY, "get"], &get(TENANT, "ks_zzz", "kv_r000")),
            "keyset-versions get",
        ),
    ];
    for (what, run, command) in cases {
        assert_eq!(run, refused(command, "not_found"), "{what}");
    }
    let forbidden: Vec<(&str, Run, &str)> = vec![
        (
            "ten_b, listed",
            requester.run(&[FAMILY, "list"], &list("ten_b", "ks_b1")),
            "keyset-versions list",
        ),
        (
            "ten_b, got",
            requester.run(&[FAMILY, "get"], &get("ten_b", "ks_b1", "kv_b1")),
            "keyset-versions get",
        ),
        (
            "ten_zzz, listed",
            requester.run(&[FAMILY, "list"], &list("ten_zzz", KEYSET)),
            "keyset-versions list",
        ),
        (
            "ten_zzz, got",
            requester.run(&[FAMILY, "get"], &get("ten_zzz", KEYSET, "kv_r000")),
            "keyset-versions get",
        ),
        (
            "an instance security_admin, listed",
            tenancy
                .approver
                .run(&[FAMILY, "list"], &list(TENANT, KEYSET)),
            "keyset-versions list",
        ),
        (
            "an instance security_admin, got",
            tenancy
                .approver
                .run(&[FAMILY, "get"], &get(TENANT, KEYSET, "kv_r000")),
            "keyset-versions get",
        ),
    ];
    for (what, run, command) in forbidden {
        assert_eq!(run, refused(command, "forbidden"), "{what}");
    }
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    assert_eq!(
        tenancy
            .requester
            .run(&[FAMILY, "list"], &list(TENANT, KEYSET)),
        listed
    );
    tenancy.finish().await;
}
