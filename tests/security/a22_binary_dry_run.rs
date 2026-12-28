//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: `--dry-run` of every remote write command (public-api
//! API-164, T13.3), on the stage of [`super::a22_tls_write_refusals`].
//! The operator's own tests run the binary against a canned server, and
//! `security::a22_dry_run` asks the router directly: here a command whose
//! request or answer the binary and the service understand differently
//! fails.
//!
//! **What is asserted.** For each command of [`rows`], the dry run the
//! binary prints with `--json` is the router's answer to the same request
//! (the command's body as the binary sends it: no `acknowledge_widening`),
//! then `"result":"dry_run"`, the times of each run apart; the text output
//! says whether the write would apply now or be left pending, as the
//! answer's `mode` does; exit 0 and nothing on standard error. The rows
//! name every route of `ADMIN_DRY_RUN_ROUTES`. After each the tables and
//! the audit chain's head are as before (`security::ledger`). All of it
//! with the second approver off, with it on, and under
//! `single_actor_mode`. A refused dry run is exit 1 with the write's code
//! and prints no preview.
//!
//! The workstation and what every run may print are
//! [`super::a22_binary`]'s.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use std::{collections::BTreeSet, fs};

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use skyoauth_service::admin_http::{
    ADMIN_DRY_RUN_ROUTES, BINDING, BINDINGS, CHECKER_IDENTITIES, CHECKER_IDENTITY, CHECKER_TENANT,
    CHECKER_TENANTS, EGRESS_ALLOWLIST, EGRESS_ENTRY, GRANT, GRANT_AUDIENCE, GRANT_AUDIENCES,
    GRANT_BINDING, GRANT_BINDINGS, GRANTS, INSTANCE_SECURITY_POLICY, KEYSET, KEYSET_VERSION,
    KEYSET_VERSIONS, KEYSETS, OPERATOR, OPERATOR_CREDENTIAL, OPERATOR_CREDENTIALS, OPERATOR_ROLE,
    OPERATOR_ROLES, OPERATORS, PRINCIPAL, PRINCIPALS, RESOURCE_ACTION, RESOURCE_ACTIONS,
    RESOURCE_SERVER, RESOURCE_SERVERS, SERVICE, SERVICE_AUDIENCE, SERVICE_AUDIENCES, SERVICES,
    TENANT, TENANT_ASSIGNMENT, TENANT_ASSIGNMENTS, TENANTS, TRUST_SOURCE, TRUST_SOURCES,
};
use skyoauth_service::persistence::registry::{self, AdminRole, NewAdminRoleBinding, Status};

use super::{
    a22_binary::Workstation,
    a22_tls_write_refusals::{
        ASSIGNMENT_ID, BINDING_IDS, BINDING_SOURCE_ID, CHECKERS, Case, EGRESS_ID,
        GRANT_BINDING_IDS, GRANT_IDS, INSTANCE_ID, PRINCIPAL_ID, RESOURCE_SERVER_ID, SEC,
        SERVICE_IDS, Stage, TRUST_A, cases, stage,
    },
    a49_wire::base64url,
    ledger::{assert_unchanged, ledger},
    local_fixture::spki,
    tls_fixture::{CLIENT_CA_REF, PrivateDir},
};

/// How a command's request body reaches the binary.
enum Sent {
    /// By its flags alone, but `--expected-revision`, which is the body's.
    Flags,
    /// By `--body FILE` (without `expected_revision`, the flag's).
    File,
    /// Its `public_key_der`, the SPKI of the key of this seed, by
    /// `--public-key FILE`; its other members by their flags.
    Key(u8),
}

/// One remote write command and the request it sends to its write's route.
struct Row {
    /// The command's words after `remote`.
    words: &'static [&'static str],
    /// Its flags but `--body`, `--public-key` and `--expected-revision`.
    flags: Vec<&'static str>,
    sent: Sent,
    /// The write's route and request: the case of the write route, or that
    /// URI with a body of this module.
    case: Case,
    /// The write applied, as `SEC`, before this row's dry run.
    after: Option<Case>,
}

impl Row {
    /// The request of the command: the case's without the acknowledgement,
    /// which a dry run does not send.
    fn request(&self) -> Case {
        let mut body: Value = serde_json::from_str(&self.case.body).unwrap();
        body.as_object_mut().unwrap().remove("acknowledge_widening");
        Case {
            uri: self
                .case
                .uri
                .replacen("/admin/v1/", "/admin/v1/dry-run/", 1),
            body: body.to_string(),
            ..self.case.clone()
        }
    }

    /// The command's flags, `--body`'s and `--public-key`'s files written
    /// under `dir`.
    fn arguments(&self, dir: &PrivateDir) -> Vec<String> {
        let mut body: Value = serde_json::from_str(&self.request().body).unwrap();
        let members = body.as_object_mut().unwrap();
        let mut arguments: Vec<String> = self.flags.iter().map(|flag| (*flag).to_owned()).collect();
        if let Some(revision) = members.remove("expected_revision") {
            arguments.extend(["--expected-revision".to_owned(), revision.to_string()]);
        }
        match self.sent {
            Sent::Flags => {}
            Sent::File => {
                let file = dir.file("body.json", &body.to_string());
                arguments.extend(["--body".to_owned(), file.display().to_string()]);
            }
            Sent::Key(seed) => {
                let file = dir.path("key.der");
                fs::write(&file, spki(seed)).unwrap();
                arguments.extend(["--public-key".to_owned(), file.display().to_string()]);
            }
        }
        arguments
    }
}

/// Every remote write command, on the objects of `stage`. The three enables
/// come last, each after its object's disable.
fn rows(stage: &Stage) -> Vec<Row> {
    let cases = cases(stage, "ten_a");
    let case = |method: Method, route: &str| -> Case {
        cases
            .iter()
            .find(|case| case.method == method && case.route == route)
            .unwrap_or_else(|| panic!("no case of {method} {route}"))
            .clone()
    };
    let with = |method: Method, route: &str, body: Value| Case {
        body: body.to_string(),
        ..case(method, route)
    };
    let row = |words, flags: &[&'static str], sent, case| Row {
        words,
        flags: flags.to_vec(),
        sent,
        case,
        after: None,
    };
    let (post, patch, delete) = (|| Method::POST, || Method::PATCH, || Method::DELETE);
    let disable = |revision: i64| json!({"status": "disabled", "expected_revision": revision});
    let enable = |revision: i64| json!({"status": "enabled", "expected_revision": revision});

    // The stage's case of the source's `PATCH` names a source it does not
    // seed.
    let source = |mut case: Case| {
        case.uri = case.uri.replace("tsrc_a1", BINDING_SOURCE_ID);
        case
    };
    let key_of = |seed| base64url(&spki(seed));
    let enrollment =
        |seed| json!({"public_key_der": key_of(seed), "trust_anchor_ref": CLIENT_CA_REF});

    let ten_a: &[&'static str] = &["--tenant", "ten_a"];
    let tenant = |more: &[&'static str]| [ten_a, more].concat();
    let rs = |more: &[&'static str]| [&["--resource-server", RESOURCE_SERVER_ID], more].concat();

    let mut rows = vec![
        row(
            &["trust-sources", "create"],
            ten_a,
            Sent::File,
            case(post(), TRUST_SOURCES),
        ),
        row(
            &["trust-sources", "update"],
            &tenant(&["--source", BINDING_SOURCE_ID]),
            Sent::File,
            source(case(patch(), TRUST_SOURCE)),
        ),
        row(
            &["trust-sources", "disable"],
            &tenant(&["--source", BINDING_SOURCE_ID]),
            Sent::Flags,
            source(with(patch(), TRUST_SOURCE, disable(1))),
        ),
        row(
            &["keysets", "create"],
            &tenant(&["--name", "keyset-new", "--status", "enabled"]),
            Sent::Flags,
            case(post(), KEYSETS),
        ),
        row(
            &["keysets", "update"],
            &tenant(&[
                "--keyset",
                "ks_a1",
                "--name",
                "keyset-ks_a1",
                "--status",
                "disabled",
            ]),
            Sent::Flags,
            with(
                patch(),
                KEYSET,
                json!({"name": "keyset-ks_a1", "status": "disabled", "expected_revision": 1}),
            ),
        ),
        row(
            &["keyset-versions", "create"],
            &tenant(&["--keyset", "ks_a1"]),
            Sent::File,
            case(post(), KEYSET_VERSIONS),
        ),
        row(
            &["keyset-versions", "disable"],
            &tenant(&["--keyset", "ks_a1", "--version", "kv_a1"]),
            Sent::Flags,
            with(patch(), KEYSET_VERSION, disable(1)),
        ),
        row(
            &["instance-security-policy", "update"],
            &["--widening-second-approver", "true"],
            Sent::Flags,
            case(patch(), INSTANCE_SECURITY_POLICY),
        ),
        row(
            &["egress-allowlist", "create"],
            &[
                "--purpose",
                "oidc_discovery",
                "--exact-destination",
                "https://other-issuer.example/.well-known/openid-configuration",
                "--status",
                "enabled",
            ],
            Sent::Flags,
            case(post(), EGRESS_ALLOWLIST),
        ),
        row(
            &["egress-allowlist", "disable"],
            &["--entry", EGRESS_ID],
            Sent::Flags,
            with(patch(), EGRESS_ENTRY, disable(1)),
        ),
        row(
            &["operators", "disable"],
            &["--operator", "adm_target"],
            Sent::Flags,
            case(patch(), OPERATOR),
        ),
        row(
            &["operators", "enroll"],
            &["--trust-anchor-ref", CLIENT_CA_REF],
            Sent::Key(0x71),
            with(post(), OPERATORS, enrollment(0x71)),
        ),
        row(
            &["credentials", "revoke"],
            &["--operator", "adm_target", "--credential", "crd_target"],
            Sent::Flags,
            case(patch(), OPERATOR_CREDENTIAL),
        ),
        row(
            &["credentials", "add"],
            &[
                "--operator",
                "adm_target",
                "--trust-anchor-ref",
                CLIENT_CA_REF,
            ],
            Sent::Key(0x72),
            with(post(), OPERATOR_CREDENTIALS, enrollment(0x72)),
        ),
        row(
            &["operator-roles", "create"],
            &[
                "--operator",
                "adm_target",
                "--role",
                "trust_admin",
                "--tenant",
                "ten_a",
            ],
            Sent::Flags,
            case(post(), OPERATOR_ROLES),
        ),
        row(
            &["operator-roles", "disable"],
            &["--binding", "rb_target"],
            Sent::Flags,
            with(patch(), OPERATOR_ROLE, disable(1)),
        ),
        row(
            &["resource-servers", "create"],
            &[],
            Sent::File,
            case(post(), RESOURCE_SERVERS),
        ),
        row(
            &["resource-servers", "update"],
            &rs(&[]),
            Sent::File,
            with(
                patch(),
                RESOURCE_SERVER,
                json!({
                    "name": "a22 renamed",
                    "allowed_profiles": ["wif"],
                    "scopes": ["read"],
                    "constraint_versions": [],
                    "status": "enabled",
                    "expected_revision": 1,
                }),
            ),
        ),
        row(
            &["resource-servers", "disable"],
            &rs(&[]),
            Sent::Flags,
            with(patch(), RESOURCE_SERVER, disable(1)),
        ),
        row(
            &["tenant-assignments", "create"],
            &rs(&[]),
            Sent::File,
            case(post(), TENANT_ASSIGNMENTS),
        ),
        row(
            &["tenant-assignments", "update"],
            &rs(&["--assignment", ASSIGNMENT_ID]),
            Sent::File,
            with(
                patch(),
                TENANT_ASSIGNMENT,
                json!({
                    "allowed_profiles": ["wif"],
                    "allowed_scopes": [],
                    "constraint_versions": [],
                    "status": "enabled",
                    "expected_revision": 1,
                }),
            ),
        ),
        row(
            &["tenant-assignments", "disable"],
            &rs(&["--assignment", ASSIGNMENT_ID]),
            Sent::Flags,
            with(patch(), TENANT_ASSIGNMENT, disable(1)),
        ),
        row(
            &["actions", "create"],
            &rs(&[]),
            Sent::File,
            case(post(), RESOURCE_ACTIONS),
        ),
        row(
            &["actions", "update"],
            &rs(&["--action", "act_x"]),
            Sent::File,
            case(patch(), RESOURCE_ACTION),
        ),
        row(
            &["checkers", "create"],
            &rs(&["--status", "enabled"]),
            Sent::Key(0x66),
            case(post(), CHECKER_IDENTITIES),
        ),
        row(
            &["checkers", "update"],
            &rs(&["--checker", CHECKERS[0].0, "--status", "disabled"]),
            Sent::Flags,
            case(patch(), CHECKER_IDENTITY),
        ),
        row(
            &["checkers", "tenants", "add"],
            &rs(&["--checker", CHECKERS[1].0, "--tenant", "ten_a"]),
            Sent::Flags,
            case(post(), CHECKER_TENANTS),
        ),
        row(
            &["checkers", "tenants", "remove"],
            &rs(&["--checker", CHECKERS[2].0, "--tenant", "ten_a"]),
            Sent::Flags,
            case(delete(), CHECKER_TENANT),
        ),
        row(
            &["tenants", "create"],
            &["--name", "a22 new", "--status", "disabled"],
            Sent::Flags,
            case(post(), TENANTS),
        ),
        row(
            &["tenants", "update"],
            &[
                "--tenant", "ten_b", "--name", "Tenant B", "--status", "enabled",
            ],
            Sent::Flags,
            with(
                patch(),
                TENANT,
                json!({"name": "Tenant B", "status": "enabled", "expected_revision": 1}),
            ),
        ),
        row(
            &["tenants", "disable"],
            &["--tenant", "ten_b"],
            Sent::Flags,
            with(patch(), TENANT, disable(1)),
        ),
        row(
            &["principals", "create"],
            &tenant(&["--name", "a22 new", "--status", "enabled"]),
            Sent::Flags,
            case(post(), PRINCIPALS),
        ),
        row(
            &["principals", "update"],
            &tenant(&[
                "--principal",
                PRINCIPAL_ID,
                "--name",
                "renamed",
                "--status",
                "enabled",
            ]),
            Sent::Flags,
            with(
                patch(),
                PRINCIPAL,
                json!({"name": "renamed", "status": "enabled", "expected_revision": 1}),
            ),
        ),
        row(
            &["principals", "disable"],
            &tenant(&["--principal", PRINCIPAL_ID]),
            Sent::Flags,
            case(patch(), PRINCIPAL),
        ),
        row(
            &["services", "create"],
            ten_a,
            Sent::File,
            case(post(), SERVICES),
        ),
        row(
            &["services", "update"],
            &tenant(&["--service", SERVICE_IDS[0]]),
            Sent::File,
            with(
                patch(),
                SERVICE,
                json!({
                    "name": "a22-renamed",
                    "max_scopes": ["read"],
                    "max_resource_constraints": {},
                    "status": "enabled",
                    "expected_revision": 1,
                }),
            ),
        ),
        row(
            &["services", "disable"],
            &tenant(&["--service", SERVICE_IDS[0]]),
            Sent::Flags,
            case(patch(), SERVICE),
        ),
        row(
            &["services", "audiences", "add"],
            &tenant(&[
                "--service",
                SERVICE_IDS[1],
                "--resource-server",
                RESOURCE_SERVER_ID,
            ]),
            Sent::Flags,
            case(post(), SERVICE_AUDIENCES),
        ),
        row(
            &["services", "audiences", "remove"],
            &tenant(&[
                "--service",
                SERVICE_IDS[2],
                "--resource-server",
                RESOURCE_SERVER_ID,
            ]),
            Sent::Flags,
            case(delete(), SERVICE_AUDIENCE),
        ),
        row(
            &["bindings", "create"],
            ten_a,
            Sent::File,
            case(post(), BINDINGS),
        ),
        row(
            &["bindings", "update"],
            &tenant(&["--binding", BINDING_IDS[0]]),
            Sent::File,
            with(
                patch(),
                BINDING,
                json!({
                    "name": "a22-renamed",
                    "profile": "generic_production",
                    "claim_match_policy": {"sub": "a22-renamed"},
                    "status": "enabled",
                    "expected_revision": 1,
                }),
            ),
        ),
        row(
            &["bindings", "disable"],
            &tenant(&["--binding", BINDING_IDS[0]]),
            Sent::Flags,
            case(patch(), BINDING),
        ),
        row(
            &["bindings", "delete"],
            &tenant(&["--binding", BINDING_IDS[1]]),
            Sent::Flags,
            case(delete(), BINDING),
        ),
        row(
            &["grants", "create"],
            ten_a,
            Sent::File,
            case(post(), GRANTS),
        ),
        row(
            &["grants", "update"],
            &tenant(&["--grant", GRANT_IDS[0]]),
            Sent::File,
            with(
                patch(),
                GRANT,
                json!({
                    "name": "a22-renamed",
                    "scopes": ["read"],
                    "default_scopes": null,
                    "resource_constraints": {},
                    "max_ttl": 120,
                    "valid_until": null,
                    "status": "enabled",
                    "activation_state": "not_required",
                    "expected_revision": 1,
                }),
            ),
        ),
        row(
            &["grants", "disable"],
            &tenant(&["--grant", GRANT_IDS[0]]),
            Sent::Flags,
            case(patch(), GRANT),
        ),
        row(
            &["grants", "delete"],
            &tenant(&["--grant", GRANT_IDS[1]]),
            Sent::Flags,
            case(delete(), GRANT),
        ),
        row(
            &["grants", "bindings", "add"],
            &tenant(&["--grant", GRANT_IDS[2], "--binding", GRANT_BINDING_IDS[1]]),
            Sent::Flags,
            case(post(), GRANT_BINDINGS),
        ),
        row(
            &["grants", "bindings", "remove"],
            &tenant(&["--grant", GRANT_IDS[3], "--binding", GRANT_BINDING_IDS[1]]),
            Sent::Flags,
            case(delete(), GRANT_BINDING),
        ),
        row(
            &["grants", "audiences", "add"],
            &tenant(&[
                "--grant",
                GRANT_IDS[4],
                "--resource-server",
                RESOURCE_SERVER_ID,
            ]),
            Sent::Flags,
            case(post(), GRANT_AUDIENCES),
        ),
        row(
            &["grants", "audiences", "remove"],
            &tenant(&[
                "--grant",
                GRANT_IDS[5],
                "--resource-server",
                RESOURCE_SERVER_ID,
            ]),
            Sent::Flags,
            case(delete(), GRANT_AUDIENCE),
        ),
    ];
    for (words, flags, route) in [
        (
            &["keyset-versions", "enable"][..],
            tenant(&["--keyset", "ks_a1", "--version", "kv_a1"]),
            KEYSET_VERSION,
        ),
        (
            &["egress-allowlist", "enable"],
            vec!["--entry", EGRESS_ID],
            EGRESS_ENTRY,
        ),
        (
            &["operator-roles", "enable"],
            vec!["--binding", "rb_target"],
            OPERATOR_ROLE,
        ),
    ] {
        rows.push(Row {
            words,
            flags,
            sent: Sent::Flags,
            case: with(patch(), route, enable(2)),
            after: Some(with(patch(), route, disable(1))),
        });
    }
    rows
}

/// `value` with every time of a run (`created_at`, `expires_at` and the
/// like) replaced by `null`.
fn timeless(value: &mut Value) {
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                if name.ends_with("_at") && !member.is_null() {
                    *member = Value::Null;
                } else {
                    timeless(member);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(timeless),
        // A pending operation's plan is JSON in a string.
        Value::String(text) if text.starts_with('{') => {
            if let Ok(mut plan) = serde_json::from_str::<Value>(text) {
                timeless(&mut plan);
                *text = plan.to_string();
            }
        }
        _ => {}
    }
}

/// Every command's dry run by the binary on `stage`, a fresh one, after the
/// `policy` updates of its instance security policy, as `TRUST_A` for the
/// tenant's routes and `SEC` for the others. Returns the `mode` of each.
async fn dry_runs(stage: Stage, policy: &[&'static str]) -> Vec<(String, String)> {
    for &update in policy {
        sqlx::query(update).execute(&stage.pool).await.unwrap();
    }
    let gated = !policy.is_empty();
    let address = stage.address();
    let sec = Workstation::at(&stage.tls, address, INSTANCE_ID, SEC);
    let trust_a = Workstation::at(&stage.tls, address, INSTANCE_ID, TRUST_A);
    let mut modes = Vec::new();
    let mut routes = BTreeSet::new();
    for mut row in rows(&stage) {
        // With the toggle on, the policy row is at revision 2 and the
        // command turns it off.
        if gated && row.case.route == INSTANCE_SECURITY_POLICY {
            row.flags = vec!["--widening-second-approver", "false"];
            row.case.body =
                json!({"widening_second_approver": false, "expected_revision": 2}).to_string();
        }
        let what = row.words.join(" ");
        let request = row.request();
        let tenants = request.route.starts_with("/admin/v1/tenants/{tenant}/");
        let (leaf, workstation) = if tenants {
            (TRUST_A, &trust_a)
        } else {
            (SEC, &sec)
        };
        let identity = stage.identity(leaf);
        if let Some(write) = &row.after {
            let written = stage.oneshot(Some(&identity), write, &[]).await;
            assert_eq!(written.status, StatusCode::OK, "{what}: {written:?}");
        }
        let dry_route = ADMIN_DRY_RUN_ROUTES
            .iter()
            .find(|(method, route)| {
                *method == request.method
                    && *route
                        == request
                            .route
                            .replacen("/admin/v1/", "/admin/v1/dry-run/", 1)
            })
            .unwrap_or_else(|| panic!("{what}: no dry run"));
        routes.insert((dry_route.0.to_string(), dry_route.1));

        let before = ledger(&stage.pool).await;
        let answer = stage.oneshot(Some(&identity), &request, &[]).await;
        assert_eq!(answer.status, StatusCode::OK, "{what}: {answer:?}");
        let mut expected = answer.json();
        let mode = expected["mode"].as_str().unwrap().to_owned();
        expected["result"] = json!("dry_run");
        timeless(&mut expected);

        let dir = PrivateDir::new();
        let mut arguments = row.arguments(&dir);
        arguments.push("--dry-run".to_owned());
        let text: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let run = workstation.run(row.words, &text);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{what}: {run:?}");
        let effect = if mode == "pending" {
            "be left pending for a distinct security_admin's approval"
        } else {
            "apply now"
        };
        let header = format!(
            "result: dry run, not applied: nothing was changed; the write would {effect}\n\
             dry_run: true\nmode: \"{mode}\"\n"
        );
        assert!(run.stdout.starts_with(&header), "{what}: {run:?}");

        let json = [&text[..], &["--json"]].concat();
        let run = workstation.run(row.words, &json);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{what}: {run:?}");
        assert!(
            run.stdout.ends_with(",\"result\":\"dry_run\"}\n"),
            "{what}: {run:?}"
        );
        let mut printed: Value = serde_json::from_str(&run.stdout).unwrap();
        timeless(&mut printed);
        assert_eq!(printed, expected, "{what}");

        assert_unchanged(&what, &before, &ledger(&stage.pool).await);
        modes.push((what, mode));
    }
    assert_eq!(routes.len(), ADMIN_DRY_RUN_ROUTES.len());
    stage.finish().await;
    modes
}

/// The second approver turned on.
const GATE: &str = "UPDATE instance_security_policy \
                    SET widening_second_approver = true, revision = revision + 1";

/// The `mode`s seen.
fn seen(modes: &[(String, String)]) -> BTreeSet<&str> {
    modes.iter().map(|(_, mode)| mode.as_str()).collect()
}

/// With the second approver off, every command's dry run says the write
/// would apply now, the widening ones without `--acknowledge-widening`, but
/// the one that turns the approver on, which always goes pending.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_dry_runs_every_write_and_writes_nothing() {
    let modes = dry_runs(stage(None).await, &[]).await;
    assert_eq!(
        seen(&modes),
        BTreeSet::from(["pending", "success", "success_widening"]),
        "{modes:?}"
    );
    let pending: Vec<&str> = modes
        .iter()
        .filter(|(_, mode)| mode == "pending")
        .map(|(command, _)| command.as_str())
        .collect();
    assert_eq!(pending, ["instance-security-policy update"]);
}

/// With it on, the widening ones say they would be left pending, and store
/// no operation.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_dry_runs_a_gated_write_as_pending() {
    let modes = dry_runs(stage(None).await, &[GATE]).await;
    assert_eq!(
        seen(&modes),
        BTreeSet::from(["pending", "success"]),
        "{modes:?}"
    );
}

/// Under `single_actor_mode`, the gated write of a caller who also holds
/// instance `security_admin` says it would apply now: `SEC`'s, and
/// `TRUST_A`'s once it holds that role too.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_dry_runs_a_single_actor_write_as_applied() {
    let stage = stage(None).await;
    registry::test_support::create_admin_role_binding(
        &stage.pool,
        &NewAdminRoleBinding {
            id: "rb_trust_a_sec".into(),
            admin_id: "adm_trust_a".into(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    // The mode is the configured one the row mirrors, which no update
    // sets together with the toggle.
    let mode = "UPDATE instance_security_policy SET single_actor_mode = true";
    let modes = dry_runs(stage, &[mode, GATE]).await;
    assert_eq!(
        seen(&modes),
        BTreeSet::from(["success", "success_single_actor"]),
        "{modes:?}"
    );
}

/// A refused dry run is exit 1 with the write's code, prints no preview and
/// writes nothing: a stale revision, and a role that may not write.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_prints_no_preview_of_a_refused_dry_run() {
    let stage = stage(None).await;
    let address = stage.address();
    let before = ledger(&stage.pool).await;
    let stale: &[&str] = &["--entry", EGRESS_ID, "--expected-revision", "9"];
    for (leaf, code) in [(SEC, "stale_revision"), (TRUST_A, "forbidden")] {
        let workstation = Workstation::at(&stage.tls, address, INSTANCE_ID, leaf);
        let words: &[&str] = &["egress-allowlist", "disable"];
        let write = workstation.run(words, stale);
        let dry = workstation.run(words, &[stale, &["--dry-run"]].concat());
        for (run, name) in [
            (&write, "remote egress-allowlist disable"),
            (&dry, "remote egress-allowlist disable --dry-run"),
        ] {
            assert_eq!((run.code, run.stdout.as_str()), (1, ""), "{run:?}");
            assert!(
                run.stderr.contains(name) && run.stderr.contains(code),
                "{leaf}: {run:?}"
            );
        }
    }
    assert_unchanged("refused", &before, &ledger(&stage.pool).await);
    stage.finish().await;
}
