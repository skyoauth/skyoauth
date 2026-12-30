//! A22 over the admin router, the dry runs of the writes (public-api
//! API-164, T13.3): every route of `admin_http::ADMIN_DRY_RUN_ROUTES` is
//! authorized exactly as its write, shows nothing the caller could not read,
//! and writes and audits nothing. That a preview lists every row its write
//! changes is the service's own test (`service/tests/admin_http_dry_run.rs`).
//!
//! **The fixtures.** The body references of another tenant are probed on
//! `security::a49_workload_wire`'s stage. For the rest it is `security::a22_tls_write_refusals`'s ([`stage`]) and
//! its one well-formed case of every write route ([`cases`]); a dry run is
//! the same request on the `/admin/v1/dry-run/` path. An operation's
//! approve, cancel and reject have none. The requests are `oneshot` through
//! the router with a verified peer (the fake acceptor's): the dry-run routes
//! are served by the listener and router whose TLS equivalence those tests
//! pin for the writes.
//!
//! **What is asserted.** A refusal of a dry run is its write's answer
//! (status, headers but `date`, body bytes), for every caller and every
//! state of the caller: no peer, an unknown or revoked credential, a
//! disabled operator or role binding, no role, another role, another
//! tenant, another tenant's objects. Where the write applies or goes
//! pending, the dry run answers 200, its `mode` the write's. Around every
//! dry run the tables and the audit chain's head are as before
//! (`security::ledger`).
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::{Method, StatusCode};
use serde_json::Value;
use skyoauth_service::{
    admin_http::{
        ADMIN_DRY_RUN_ROUTES, INSTANCE_APPROVE, INSTANCE_CANCEL, INSTANCE_REJECT,
        INSTANCE_SECURITY_POLICY, OPERATOR_CREDENTIALS, TENANT, TENANT_APPROVE, TENANT_CANCEL,
        TENANT_REJECT, TRUST_SOURCE,
    },
    persistence::registry::{self, AdminRole, AdminRoleBindingChanges, Status},
};

use super::a22_tls_write_refusals::{
    AUDITOR, BINDING_SOURCE_ID, Case, REVOKED, ROLELESS, SEC, Stage, TRUST_A, UNENROLLED, cases,
    stage,
};
use super::a49_workload_wire::{
    self, Field, Of, RIGHTFUL, Write, references, tenant, tenant_routes, tenant_write,
};
use super::ledger::{assert_unchanged, ledger};
use super::tls_fixture::{CLIENT_CA_REF, enroll, same_answer_modulo_date};
use super::wire_fixture::{Answer, assert_wire_error, get_with, key, wire_error};

/// The key of `adm_trust_b`, `ten_b`'s `trust_admin`, which the stage does
/// not have.
const TRUST_B_KEY: u8 = 0x5b;

/// One write route's case and the same request on its dry run.
struct Twin {
    write: Case,
    dry: Case,
}

/// A twin of every dry-run route, its tenant routes on `tenant`'s path.
/// Fails unless the dry runs are exactly the writes but the operations'.
fn twins(stage: &Stage, tenant: &str) -> Vec<Twin> {
    const OPERATIONS: [&str; 6] = [
        INSTANCE_APPROVE,
        INSTANCE_CANCEL,
        INSTANCE_REJECT,
        TENANT_APPROVE,
        TENANT_CANCEL,
        TENANT_REJECT,
    ];
    let dry_path = |path: &str| path.replacen("/admin/v1/", "/admin/v1/dry-run/", 1);
    let twins: Vec<Twin> = cases(stage, tenant)
        .into_iter()
        .filter(|write| !OPERATIONS.contains(&write.route))
        .map(|write| {
            let route = dry_path(write.route);
            let (_, route) = ADMIN_DRY_RUN_ROUTES
                .iter()
                .find(|(method, path)| *method == write.method && *path == route)
                .unwrap_or_else(|| panic!("no dry run of {}", write.what()));
            let dry = Case {
                route,
                uri: dry_path(&write.uri),
                ..write.clone()
            };
            Twin { write, dry }
        })
        .collect();
    assert_eq!(twins.len(), ADMIN_DRY_RUN_ROUTES.len());
    twins
}

/// A route on a tenant's path, the tenant's own `PATCH` (an instance route)
/// not included.
fn on_tenant_path(twin: &Twin) -> bool {
    twin.write.route.starts_with("/admin/v1/tenants/{tenant}/")
}

/// Each twin's dry run and write refused with one answer, which is the
/// catalogue's `code`; nothing written by either.
async fn refused_alike(
    stage: &Stage,
    who: &str,
    peer: Option<&str>,
    twins: &[Twin],
    code: &'static str,
) {
    let expected = wire_error(code);
    let before = ledger(&stage.pool).await;
    for twin in twins {
        let what = format!("{} as {who}", twin.dry.what());
        let dry = stage.oneshot(peer, &twin.dry, &[]).await;
        assert_wire_error(&dry, &expected, &what);
        let write = stage.oneshot(peer, &twin.write, &[]).await;
        same_answer_modulo_date(&dry, &write)
            .unwrap_or_else(|diff| panic!("{what}: not the write's answer:\n{diff}"));
    }
    assert_unchanged(who, &before, &ledger(&stage.pool).await);
}

/// Every dry run is its write's 401 or 403 for a caller the write refuses:
/// no peer, a credential no one holds, a revoked one, no binding, an
/// `auditor`, and `ten_a`'s `trust_admin` on the instance routes, on
/// `ten_b`'s paths and on a tenant that does not exist. Then the same
/// `trust_admin` on its own tenant's paths after its role binding is
/// disabled (403), and after its operator is disabled (401), and an
/// instance `security_admin` with a disabled operator (401) on every route.
#[tokio::test]
async fn a22_neg_each_dry_run_is_its_writes_401_or_403() {
    let stage = stage(None).await;
    let all = twins(&stage, "ten_a");
    refused_alike(&stage, "no peer", None, &all, "unauthenticated").await;
    for (leaf, code) in [
        (UNENROLLED, "unauthenticated"),
        (REVOKED, "unauthenticated"),
        (ROLELESS, "forbidden"),
        (AUDITOR, "forbidden"),
    ] {
        let identity = stage.identity(leaf);
        refused_alike(&stage, leaf, Some(&identity), &all, code).await;
    }

    let trust_a = stage.identity(TRUST_A);
    let (own, instance): (Vec<Twin>, Vec<Twin>) =
        twins(&stage, "ten_a").into_iter().partition(on_tenant_path);
    assert!(!own.is_empty() && !instance.is_empty());
    let who = "ten_a's trust_admin on the instance routes";
    refused_alike(&stage, who, Some(&trust_a), &instance, "forbidden").await;
    for tenant in ["ten_b", "ten_zzz"] {
        let theirs: Vec<Twin> = twins(&stage, tenant)
            .into_iter()
            .filter(on_tenant_path)
            .collect();
        let who = format!("ten_a's trust_admin on {tenant}'s paths");
        refused_alike(&stage, &who, Some(&trust_a), &theirs, "forbidden").await;
    }

    registry::test_support::update_admin_role_binding(
        &stage.pool,
        "rb_trust_a",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    let who = "a trust_admin whose role binding is disabled";
    refused_alike(&stage, who, Some(&trust_a), &own, "forbidden").await;

    registry::test_support::disable_admin_identity(&stage.pool, "adm_trust_a")
        .await
        .unwrap();
    let who = "a disabled trust_admin";
    refused_alike(&stage, who, Some(&trust_a), &own, "unauthenticated").await;

    registry::test_support::disable_admin_identity(&stage.pool, "adm_first")
        .await
        .unwrap();
    let sec = stage.identity(SEC);
    let who = "a disabled security_admin";
    refused_alike(&stage, who, Some(&sec), &all, "unauthenticated").await;
    stage.finish().await;
}

/// What the writes of one run of [`run_twins`] answered.
#[derive(Default)]
struct Outcomes {
    /// The dry routes whose write applied (200 or 201).
    applied: BTreeSet<(String, &'static str)>,
    /// The dry routes whose write went pending (202).
    pending: BTreeSet<(String, &'static str)>,
    /// The other statuses but 403, by dry route.
    refused: BTreeMap<(String, &'static str), StatusCode>,
}

/// Each twin in order as `leaf`: the dry run, which changes nothing, then
/// the write on the same state. A refused write's dry run is its answer; an
/// applied or pending one's is a 200 whose preview shows nothing the caller
/// could not read ([`assert_applied`], [`assert_pending`]).
async fn run_twins(stage: &Stage, leaf: &str, tenant: &str, outcomes: &mut Outcomes) {
    let identity = stage.identity(leaf);
    for twin in twins(stage, tenant) {
        let what = format!("{} as {leaf}", twin.dry.what());
        let route = (twin.dry.method.to_string(), twin.dry.route);
        let before = ledger(&stage.pool).await;
        let dry = stage.oneshot(Some(&identity), &twin.dry, &[]).await;
        assert_unchanged(&what, &before, &ledger(&stage.pool).await);
        // What the caller reads before the write, for an applied preview.
        let read = match dry.status {
            StatusCode::OK => reads(stage, &identity, &twin, &dry.json()).await,
            _ => Vec::new(),
        };
        let write = stage.oneshot(Some(&identity), &twin.write, &[]).await;
        match write.status {
            StatusCode::OK | StatusCode::CREATED => {
                assert_eq!(dry.status, StatusCode::OK, "{what}: {dry:?}");
                assert_applied(stage, &identity, &twin, &dry, &write, &read).await;
                outcomes.applied.insert(route);
            }
            StatusCode::ACCEPTED => {
                assert_eq!(dry.status, StatusCode::OK, "{what}: {dry:?}");
                assert_pending(&what, &dry.json(), &write.json());
                outcomes.pending.insert(route);
            }
            status => {
                same_answer_modulo_date(&dry, &write)
                    .unwrap_or_else(|diff| panic!("{what}: not the write's answer:\n{diff}"));
                if status != StatusCode::FORBIDDEN {
                    outcomes.refused.insert(route, status);
                }
            }
        }
    }
}

/// The `GET` path of the object of `kind` and `id` that `twin`'s write
/// changes: the write's URI names its parents, but for the credential of an
/// enroll, whose operator is `admin`.
fn object_path(twin: &Twin, kind: &str, id: &str, admin: Option<&str>) -> String {
    if kind == "instance_security_policy" {
        return "/admin/v1/instance-security-policy".to_owned();
    }
    // The URI up to and including `collection`'s next segment.
    let parent = |collection: &str| -> String {
        let segments: Vec<&str> = twin.write.uri.split('/').collect();
        let at = segments.iter().position(|s| *s == collection).unwrap();
        segments[..at + 2].join("/")
    };
    match kind {
        "trust_keyset" => format!("{}/keysets/{id}", parent("tenants")),
        "trust_keyset_version" => format!("{}/versions/{id}", parent("keysets")),
        "trust_source" => format!("{}/trust-sources/{id}", parent("tenants")),
        "admin_identity" => format!("/admin/v1/operators/{id}"),
        "admin_credential" => match admin {
            Some(admin) => format!("/admin/v1/operators/{admin}/credentials/{id}"),
            None => format!("{}/credentials/{id}", parent("operators")),
        },
        "admin_role_binding" => format!("/admin/v1/operator-roles/{id}"),
        "egress_allowlist_entry" => format!("/admin/v1/egress-allowlist/{id}"),
        "resource_server" => format!("/admin/v1/resource-servers/{id}"),
        "audience_tenant_assignment" => {
            format!("{}/tenant-assignments/{id}", parent("resource-servers"))
        }
        "resource_action" => format!("{}/actions/{id}", parent("resource-servers")),
        "resource_server_checker" => {
            format!("{}/checker-identities/{id}", parent("resource-servers"))
        }
        "tenant" => format!("/admin/v1/tenants/{id}"),
        "principal" => format!("{}/principals/{id}", parent("tenants")),
        "service_identity" => format!("{}/services/{id}", parent("tenants")),
        "principal_binding" => format!("{}/bindings/{id}", parent("tenants")),
        "service_grant" => format!("{}/grants/{id}", parent("tenants")),
        "issuer_key_version" => format!("/admin/v1/issuer-keys/{id}"),
        other => panic!("a change of an unknown kind: {other}"),
    }
}

/// The `GET` path of the object of `change`, as `write`, the write's answer,
/// names it where the preview's ID is `null` (a created object): an enroll
/// answers an operator and its credential, a service create the service,
/// whose principal has its ID.
fn changed_path(twin: &Twin, change: &Value, write: &Value) -> String {
    let kind = change["kind"].as_str().unwrap();
    if kind == "instance_security_policy" {
        return object_path(twin, kind, "", None);
    }
    if let Some(id) = change["id"].as_str() {
        return object_path(twin, kind, id, None);
    }
    let object = &write["object"];
    let operator = object["operator"]["id"].as_str();
    let answered = match kind {
        "admin_identity" if operator.is_some() => &object["operator"],
        "admin_credential" if operator.is_some() => &object["credential"],
        _ => object,
    };
    object_path(twin, kind, answered["id"].as_str().unwrap(), operator)
}

/// `previewed`, a value of an applied preview at `path`, is `actual`, the
/// same value of the object after the write: `null` for an ID that
/// `generated` lists, and for a time of the write (`created_at`,
/// `revoked_at`) another run's time.
fn assert_shows(what: &str, path: &str, previewed: &Value, actual: &Value, generated: &[&str]) {
    if generated.contains(&path) {
        assert!(previewed.is_null(), "{what}: {path} is {previewed}");
        assert!(actual.is_string(), "{what}: {path} stored {actual}");
        return;
    }
    match (previewed, actual) {
        (Value::Object(previewed), Value::Object(actual)) => {
            assert_eq!(
                previewed.keys().collect::<Vec<_>>(),
                actual.keys().collect::<Vec<_>>(),
                "{what}: {path}"
            );
            for (name, value) in previewed {
                let path = format!("{path}.{name}");
                assert_shows(what, &path, value, &actual[name], generated);
            }
        }
        (Value::Array(previewed), Value::Array(actual)) => {
            assert_eq!(previewed.len(), actual.len(), "{what}: {path}");
            for (index, value) in previewed.iter().enumerate() {
                let path = format!("{path}.{index}");
                assert_shows(what, &path, value, &actual[index], generated);
            }
        }
        (Value::Number(_), Value::Number(_))
            if path.ends_with(".created_at") || path.ends_with(".revoked_at") => {}
        _ => assert_eq!(previewed, actual, "{what}: {path}"),
    }
}

/// The paths `preview` lists in `generated`, each of them `null` in `within`.
fn generated_paths<'a>(what: &str, preview: &'a Value, within: &Value) -> Vec<&'a str> {
    preview["generated"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| {
            let path = path.as_str().unwrap();
            let pointer = format!("/{}", path.replace('.', "/"));
            assert_eq!(
                within.pointer(&pointer),
                Some(&Value::Null),
                "{what}: {path}"
            );
            path
        })
        .collect()
}

/// The preview's changes of objects that exist before the write, each as
/// `identity`'s `GET` answers it now.
async fn reads(stage: &Stage, identity: &str, twin: &Twin, preview: &Value) -> Vec<Value> {
    let mut reads = Vec::new();
    for change in preview["changes"].as_array().into_iter().flatten() {
        if change["before"].is_null() {
            continue;
        }
        let path = changed_path(twin, change, &Value::Null);
        let answer = get_with(&stage.router, Some(identity), &path, &[]).await;
        assert_eq!(answer.status, StatusCode::OK, "GET {path}: {answer:?}");
        reads.push(answer.json());
    }
    reads
}

fn names_of(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, _)| name.as_str())
        .collect()
}

/// An applied preview shows nothing but what the caller reads: its members
/// are API-164's; each object's `before` is what the caller's `GET` answered
/// before the write (`read`, in the changes' order), and its `after` is,
/// member by member, what that `GET` answers after the write, a created
/// object's every member.
async fn assert_applied(
    stage: &Stage,
    identity: &str,
    twin: &Twin,
    dry: &Answer,
    write: &Answer,
    read: &[Value],
) {
    let what = twin.dry.what();
    let preview = dry.json();
    assert_eq!(
        names_of(&preview),
        BTreeSet::from([
            "acknowledgement_required",
            "changes",
            "dry_run",
            "events",
            "generated",
            "mode",
            "not_shown",
        ]),
        "{what}"
    );
    assert_eq!(preview["dry_run"], true, "{what}");
    assert_ne!(preview["mode"], "pending", "{what}");
    let generated = generated_paths(&what, &preview, &preview);
    let write = write.json();
    let changes = preview["changes"].as_array().unwrap();
    assert!(!changes.is_empty(), "{what}");
    let mut read = read.iter();
    for (index, change) in changes.iter().enumerate() {
        assert_eq!(
            names_of(change),
            BTreeSet::from(["after", "before", "id", "kind"]),
            "{what}"
        );
        let before = change["before"].as_object();
        let object = before.map(|before| {
            let object = read.next().unwrap();
            for (name, value) in before {
                assert_eq!(&object[name], value, "{what}: before.{name}");
            }
            object
        });
        let path = changed_path(twin, change, &write);
        let now = get_with(&stage.router, Some(identity), &path, &[]).await;
        let Some(after) = change["after"].as_object() else {
            assert_eq!(Some(&change["before"]), object, "{what}: a delete's before");
            assert_eq!(now.status, StatusCode::NOT_FOUND, "GET {path}");
            continue;
        };
        assert_eq!(now.status, StatusCode::OK, "GET {path}: {now:?}");
        let now = now.json();
        if before.is_none() {
            assert_eq!(names_of(&change["after"]), names_of(&now), "{what}");
        }
        for (name, value) in after {
            let path = format!("changes.{index}.after.{name}");
            assert_shows(&what, &path, value, &now[name], &generated);
        }
    }
}

/// A pending preview shows nothing but what the write's 202 operation does:
/// its tenant, kind, expected revision and plan, each plan member the
/// stored one or `null` for a generated ID.
fn assert_pending(what: &str, preview: &Value, write: &Value) {
    assert_eq!(
        names_of(preview),
        BTreeSet::from([
            "acknowledgement_required",
            "dry_run",
            "generated",
            "mode",
            "operation",
        ]),
        "{what}"
    );
    assert_eq!(preview["mode"], "pending", "{what}");
    let (previewed, stored) = (&preview["operation"], &write["operation"]);
    assert_eq!(
        names_of(previewed),
        BTreeSet::from([
            "expected_revision",
            "expires_at",
            "kind",
            "plan",
            "tenant_id"
        ]),
        "{what}"
    );
    for name in ["tenant_id", "kind", "expected_revision"] {
        assert_eq!(previewed[name], stored[name], "{what}: {name}");
    }
    let plan = |operation: &Value| -> Value {
        serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap()
    };
    let (previewed, mut expected) = (plan(previewed), plan(stored));
    for path in generated_paths(what, preview, &previewed) {
        let pointer = format!("/{}", path.replace('.', "/"));
        let id = expected.pointer_mut(&pointer).expect(path);
        assert!(id.is_string(), "{what}: {path} stored {id}");
        *id = Value::Null;
    }
    assert_eq!(previewed, expected, "{what}");
}

/// A dry route as [`Outcomes`] names it: `route` is a write's.
pub(super) fn dry_route(method: Method, route: &str) -> (String, &'static str) {
    let dry = route.replacen("/admin/v1/", "/admin/v1/dry-run/", 1);
    let (_, dry) = ADMIN_DRY_RUN_ROUTES
        .iter()
        .find(|(m, path)| *m == method && *path == dry)
        .unwrap();
    (method.to_string(), dry)
}

/// With the gate off, the instance `security_admin` and `ten_a`'s
/// `trust_admin` send every route's dry run and then its write. Between them
/// they apply every write but the toggle, which always goes pending, and the
/// three the fixture's cases are refused (the credential of the key the
/// enroll before it took, the tenant update's stale revision, the trust
/// source the stage does not seed).
#[tokio::test]
async fn a22_neg_a_dry_run_writes_nothing_and_shows_no_more_than_its_caller_reads() {
    let mut outcomes = Outcomes::default();
    for leaf in [SEC, TRUST_A] {
        let stage = stage(None).await;
        run_twins(&stage, leaf, "ten_a", &mut outcomes).await;
        stage.finish().await;
    }
    assert_eq!(
        outcomes.pending,
        BTreeSet::from([dry_route(Method::PATCH, INSTANCE_SECURITY_POLICY)])
    );
    assert_eq!(
        outcomes.refused,
        BTreeMap::from([
            // The enroll before it took the same key.
            (
                dry_route(Method::POST, OPERATOR_CREDENTIALS),
                StatusCode::CONFLICT
            ),
            (dry_route(Method::PATCH, TENANT), StatusCode::CONFLICT),
            (
                dry_route(Method::PATCH, TRUST_SOURCE),
                StatusCode::NOT_FOUND
            ),
        ])
    );
    assert_eq!(
        outcomes.applied.len(),
        ADMIN_DRY_RUN_ROUTES.len() - outcomes.pending.len() - outcomes.refused.len()
    );
}

/// The same with the second approver required: the writes that go pending
/// preview the pending operation, and store none.
#[tokio::test]
async fn a22_neg_a_gated_dry_run_stores_no_operation() {
    let mut outcomes = Outcomes::default();
    for leaf in [SEC, TRUST_A] {
        let stage = stage(None).await;
        sqlx::query(
            "UPDATE instance_security_policy \
             SET widening_second_approver = true, revision = revision + 1",
        )
        .execute(&stage.pool)
        .await
        .unwrap();
        run_twins(&stage, leaf, "ten_a", &mut outcomes).await;
        stage.finish().await;
    }
    assert!(outcomes.pending.len() > 1, "{:?}", outcomes.pending);
}

/// `ten_b`'s `trust_admin` naming `ten_a`'s objects on its own tenant's
/// paths gets each write's answer from the dry run, and no preview of an
/// object of `ten_a`.
#[tokio::test]
async fn a22_neg_a_dry_run_shows_nothing_of_another_tenants_objects() {
    let stage = stage(None).await;
    let identity = key(TRUST_B_KEY);
    enroll(
        &stage.pool,
        "trust_b",
        &identity,
        CLIENT_CA_REF,
        Some((AdminRole::TrustAdmin, Some("ten_b"))),
    )
    .await;
    let trust_a = stage.identity(TRUST_A);
    // A path with an object ID names one of `ten_a`'s: the cases are built
    // for `ten_a`'s objects, but for the trust source, which the stage does
    // not seed.
    let named = |tenant| -> Vec<Twin> {
        twins(&stage, tenant)
            .into_iter()
            .filter(on_tenant_path)
            .filter(|twin| twin.write.route.matches('{').count() > 1)
            .map(|mut twin| {
                for case in [&mut twin.write, &mut twin.dry] {
                    case.uri = case.uri.replace("tsrc_a1", BINDING_SOURCE_ID);
                }
                twin
            })
            .collect()
    };
    let (own, theirs) = (named("ten_a"), named("ten_b"));
    assert!(!theirs.is_empty());
    for (own, twin) in own.iter().zip(&theirs) {
        // The control: the object exists, for its own tenant.
        let found = stage.oneshot(Some(&trust_a), &own.dry, &[]).await;
        assert_ne!(found.status, StatusCode::NOT_FOUND, "{}", own.dry.what());
        let what = twin.dry.what();
        let before = ledger(&stage.pool).await;
        let dry = stage.oneshot(Some(&identity), &twin.dry, &[]).await;
        assert!(dry.status.is_client_error(), "{what}: {dry:?}");
        let write = stage.oneshot(Some(&identity), &twin.write, &[]).await;
        same_answer_modulo_date(&dry, &write)
            .unwrap_or_else(|diff| panic!("{what}: not the write's answer:\n{diff}"));
        assert_unchanged(&what, &before, &ledger(&stage.pool).await);
    }
    stage.finish().await;
}

/// Each tenant's `trust_admin`, on its own path, naming in one reference of
/// a tenant write's body (or, for a removal, its path) the other tenant's
/// object, gets from the dry run the very answer to the same request naming
/// a missing one, which is the write's; naming its own object, a preview.
/// The fixture, requests and references are `security::a49_workload_refs`'s.
#[tokio::test]
async fn a22_neg_a_dry_run_reference_to_another_tenants_object_is_the_answer_to_a_missing_one() {
    let fixture = a49_workload_wire::stage().await;
    let dry_of = |(method, uri, body): &Write| -> Write {
        let dry = uri.replacen("/admin/v1/", "/admin/v1/dry-run/", 1);
        (method.clone(), dry, body.clone())
    };
    let before = ledger(&fixture.pool).await;
    let mut probed = 0;
    for (who, seed, own) in RIGHTFUL {
        let other = if own == "a" { "b" } else { "a" };
        for (method, route) in tenant_routes() {
            for field in references(route) {
                let tag = format!("{own}-{field:?}").to_lowercase();
                let write_of = |letter| {
                    let of = Of::all(own).with(*field, letter);
                    tenant_write(&method, route, tenant(own), of, &tag)
                };
                let missing = fixture.write(seed, &dry_of(&write_of("z"))).await;
                let what = format!("{who} {method} {route} {field:?}");
                assert!(missing.status.is_client_error(), "{what}: {missing:?}");
                let mut foreign = vec![other];
                if *field == Field::Audience {
                    foreign.push("n");
                }
                for letter in foreign {
                    let write = write_of(letter);
                    let dry = fixture.write(seed, &dry_of(&write)).await;
                    assert_eq!(dry, missing, "{what}: not the answer to a missing one");
                    let written = fixture.write(seed, &write).await;
                    assert_eq!(dry, written, "{what}: not the write's answer");
                    probed += 1;
                }
                let own = fixture.write(seed, &dry_of(&write_of(own))).await;
                assert_eq!(own.status, StatusCode::OK, "{what}: {own:?}");
            }
        }
    }
    assert!(probed > 0);
    assert_unchanged("the references", &before, &ledger(&fixture.pool).await);
    fixture.drop().await;
}
