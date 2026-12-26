//! A43 over the served admin routes: tenant B's (and tenant A's own)
//! `trust_admin` writes, assigns or grants on an audience over real mutual
//! TLS, through the service's admin listener (`admin_http::AdminListener`).
//! Expected: a resource server and its tenant assignments are instance
//! objects that only an instance `security_admin` registers, assigns or
//! changes (identity-registry IR-070, IR-071; public-api API-147; the route
//! table of `admin_http`: `/admin/v1/resource-servers`, `.../{rs}` and
//! `.../{rs}/tenant-assignments[/{assignment}]`, instance `security_admin`
//! only), so a tenant's admin does not self-assign, shadow or re-register an
//! audience, nor change or disable an assignment or a resource server
//! (T14.1, "scoped tenant admins cannot self-assign or shadow another
//! audience"); a tenant's service or grant names an audience only through
//! an enabled assignment of that tenant (IR-080; T14.2), so tenant B
//! cannot put tenant A's audience on its own service or grant; and A uses
//! its own audience.
//!
//! **A43 M1a (`implemented`): the tenant-admin negative over the served
//! routes.** Part of the stage's evidence, beside `security::a43`'s (whose
//! module docs say what the stage claims), `security::a43_admin`'s and
//! [`super::a43_wire_recheck`]'s. The lead's ruling (2026-12-26) puts this
//! negative in A43, proven over the served assignment and resource server
//! routes; the row's harness names the admin listener for it.
//!
//! **The stage** is A48's grant chain stage ([`super::a48_grants_fixture`]):
//! one fresh database per test, the instance bootstrapped with `adm_first`
//! (instance `security_admin`, [`SEC`]), the tenants `ten_a` and `ten_b`,
//! `ten_a`'s `trust_admin` [`TRUST_A`], `ten_b`'s `trust_admin` [`TRUST_B`]
//! and the second instance `security_admin` [`APPROVER`], each presenting a
//! fixture leaf of its own, and the listener serving the database from the
//! server's runtime role. [`audiences`] then provisions, every object
//! through a served route with the gate off: the chain of
//! `a48_grants_fixture::provision` (`adm_first`'s resource server `rs_a`,
//! audience [`AUD_A`], and its assignment to `ten_a`; `ten_a`'s trust
//! source, workload principal and service identity holding `rs_a`);
//! `adm_first`'s resource servers `rs_b` ([`AUD_B`], assigned to `ten_b`)
//! and `rs_free` ([`AUD_FREE`], assigned to no tenant); `ten_a`'s binding
//! and a grant with no audience; `ten_b`'s trust source, workload
//! principal, service identity with no audience, binding and grant with no
//! audience. [`MISSING`] is an ID no row holds.
//!
//! **What is asserted.** A refusal is the wire catalogue's error (status,
//! `Content-Type`, `Cache-Control`, body bytes); the refusals of one family
//! are one answer, modulo `date` (`tls_fixture::same_answer_modulo_date`),
//! whether the target exists or not; and after each the whole database is
//! as before (`security::ledger`: every table's rows and the audit chain
//! head, so no operation was stored either). Every refused request has a
//! control by the rightful caller (the instance `security_admin` on the
//! instance routes, the tenant's own `trust_admin` on the tenant routes):
//! the same bytes, or the same body on the other target where two writes
//! of one target at revision 1 cannot both apply, or on a tenant route the
//! same body naming the tenant's own audience, is applied, and the same
//! bytes on a missing target are 404; so no refusal passes for a malformed
//! body, a stale revision, a missing ID or a value check. Each test's docs
//! say what it sends and expects; the headline negative is
//! [`a43_neg_tenant_trust_admins_cannot_assign_or_change_an_assignment_over_tls`].
//!
//! **Exact audiences only.** These tests name resource servers by ID and the
//! shadow by the exact bytes of a registered audience; they claim the
//! isolation of that exact registered audience and nothing about a variant
//! spelling. Audience syntax and comparison are open (OQ-IR-9): the
//! registry accepts the NFD spelling of an NFC audience, a no-break space
//! and a zero-width space as new audiences, the known gap that
//! `security::a43` asserts under that label, and a tenant admin could not
//! register one over these routes anyway (403 for every audience).
//!
//! **Not covered here.** The approve's recheck, a disabled assignment and
//! delegation grants are [`super::a43_wire_recheck`]'s. Not covered: the
//! A31 live check of a disabled resource server behind an enabled
//! assignment; the
//! checker and action writes of a resource server (A22's write refusals
//! refuse their roles, `security::a22_tls_write_refusals`); tenant roles
//! other than `trust_admin` and the instance `auditor` (A22's
//! `a22_neg_scope_and_role_never_inherit` and the library writers'
//! `security::a43_admin`); the built `skyoauth-operator`'s `remote
//! resource-servers` and `remote tenant-assignments` families (S10b) as a
//! tenant `trust_admin`; issuance and the backend (A43 M2).
//!
//! **Overlap.** `security::a22_tls_write_refusals` refuses every write
//! route, these included, to a role-less, an auditor and a revoked
//! operator, one seeded target each, and
//! (`a22_neg_each_write_route_is_one_403_for_a_usable_credential_without_its_role_over_tls`)
//! a tenant's `trust_admin` on every instance route and on another tenant's
//! path; `security::a48_grants_tls` refuses
//! `ten_b`'s `trust_admin` the chain's steps on `ten_a`'s path;
//! `security::a48_chain_workload` refuses the built operator's resource
//! server and assignment creates to a tenant's `trust_admin`. These tests
//! add what is about the audience: both tenants' `trust_admin`s, existing
//! and missing targets as one answer, the cross-tenant audience as a
//! missing one, and the gate on.

use axum::http::StatusCode;
use serde_json::{Value, json};
use skyoauth_service::admin_http::{
    BINDINGS, GRANT, GRANT_AUDIENCES, GRANTS, PRINCIPALS, RESOURCE_SERVER, RESOURCE_SERVERS,
    SERVICE_AUDIENCES, SERVICES, TENANT_APPROVE, TENANT_ASSIGNMENT, TENANT_ASSIGNMENTS,
};

use super::a22_tls_writes::{assert_ok, assert_pending_of};
use super::a48_grants_fixture::{
    APPROVER, Provisioned, REQUESTED, SEC, Stage, TRUST_A, TRUST_B, admin, assert_applied,
    assert_changed, binding_body, grant_body, id, provision, send, stage, uri,
};
use super::a49_wire::source_writes;
use super::ledger::{assert_unchanged, ledger};
use super::tls_fixture::same_answer_modulo_date;
use super::wire_fixture::{Answer, assert_wire_error, wire_error};
use crate::harness::admin_tls::Request;

/// A's audience: `a48_grants_fixture::provision`'s resource server's.
const AUD_A: &str = "https://api.a48.example";
/// `rs_b`'s audience, assigned to `ten_b`.
const AUD_B: &str = "https://api-b.a43.example";
/// `rs_free`'s audience, assigned to no tenant.
const AUD_FREE: &str = "https://free.a43.example";
/// An audience no resource server has.
const AUD_NEW: &str = "https://new.a43.example";
/// An ID no row holds, wherever an ID is expected.
pub(super) const MISSING: &str = "a43_missing";

/// The tenant `trust_admin`s: of the audience's owner and of the other
/// tenant.
const TRUST_ADMINS: [&str; 2] = [TRUST_A, TRUST_B];

/// The tables an applied write of `tables` changes: those and its event's.
pub(super) fn written(tables: &[&'static str]) -> Vec<&'static str> {
    [&["audit_chain_head", "audit_event"], tables].concat()
}

/// The IDs [`audiences`] provisions.
pub(super) struct Audiences {
    /// `rs_a`, its assignment to `ten_a` and `ten_a`'s chain.
    pub(super) a: Provisioned,
    pub(super) assignment_a: String,
    /// `ten_a`'s grant and its binding.
    pub(super) grant_a: (String, String),
    pub(super) rs_b: String,
    pub(super) assignment_b: String,
    pub(super) service_b: String,
    pub(super) principal_b: String,
    /// `ten_b`'s grant and its binding.
    pub(super) grant_b: (String, String),
    pub(super) rs_free: String,
}

impl Audiences {
    pub(super) fn rs_a(&self) -> &str {
        &self.a.server
    }

    /// `ten_a`'s service, grant, binding and principal, for
    /// [`audience_writes`].
    pub(super) fn of_a(&self) -> Writer<'_> {
        (
            &self.a.service,
            &self.grant_a.0,
            &self.grant_a.1,
            &self.a.principal,
        )
    }

    /// `ten_b`'s, likewise.
    pub(super) fn of_b(&self) -> Writer<'_> {
        (
            &self.service_b,
            &self.grant_b.0,
            &self.grant_b.1,
            &self.principal_b,
        )
    }
}

/// A tenant's service, grant, binding and workload principal.
pub(super) type Writer<'a> = (&'a str, &'a str, &'a str, &'a str);

/// A grant's audience add, applied: its status and tables.
pub(super) const GRANT_AUDIENCE_ADDED: (StatusCode, &[&str]) = (
    StatusCode::OK,
    &["service_grant", "service_grant_resource_server"],
);
/// The table of an assignment write.
pub(super) const ASSIGNMENT: &[&str] = &["audience_tenant_assignment"];

/// A resource server create body of `audience`: both profiles, `read` and
/// `write`, no schema version, enabled.
fn server_body(audience: &str) -> Value {
    json!({
        "audience": audience, "name": "a43", "allowed_profiles": ["wif", "human_cli"],
        "scopes": ["read", "write"], "constraint_versions": [], "status": "enabled",
    })
}

/// An assignment create body of `tenant`: `wif`, `read` and `write`, no
/// schema version, enabled (within every resource server here).
fn assignment_body(tenant: &str) -> Value {
    json!({
        "tenant_id": tenant, "allowed_profiles": ["wif"], "allowed_scopes": ["read", "write"],
        "constraint_versions": [], "status": "enabled",
    })
}

/// A service create body `name` of `audiences`.
fn service_body(name: &str, audiences: &[&str]) -> Value {
    json!({
        "name": name, "max_scopes": ["read", "write"], "max_resource_constraints": {},
        "resource_server_ids": audiences, "status": "enabled",
    })
}

/// `POST` of the audience `rs` to a list set at `revision`, acknowledged
/// for a grant (`acknowledge`).
pub(super) fn audience_add(target: &str, rs: &str, revision: i64, acknowledge: bool) -> Request {
    let mut body = json!({"resource_server_id": rs, "expected_revision": revision});
    if acknowledge {
        body["acknowledge_widening"] = json!(true);
    }
    send("POST", target, &body)
}

fn assignments_uri(rs: &str) -> String {
    TENANT_ASSIGNMENTS.replace("{rs}", rs)
}

pub(super) fn assignment_uri(rs: &str, assignment: &str) -> String {
    TENANT_ASSIGNMENT
        .replace("{rs}", rs)
        .replace("{assignment}", assignment)
}

/// `leaf`'s create of `body` on `collection`, read back by
/// [`Stage::created`], writing `tables` and its event: the new ID.
async fn create_as(
    stage: &Stage,
    leaf: &'static str,
    collection: &str,
    body: &Value,
    tables: &[&'static str],
) -> String {
    let request = send("POST", collection, body);
    let what = format!("{collection} by {}", admin(leaf));
    let object = stage
        .created(leaf, request, collection, &written(tables), &what)
        .await;
    id(&object)
}

/// The objects of the module docs, every one through a served route, each
/// read back.
pub(super) async fn audiences(stage: &Stage) -> Audiences {
    let a = provision(stage).await;
    let page = stage.read(SEC, &assignments_uri(&a.server)).await;
    let [assignment_a] = page["tenant_assignments"].as_array().unwrap().as_slice() else {
        panic!("one assignment of rs_a: {page}");
    };
    assert_eq!(assignment_a["tenant_id"], "ten_a", "{page}");
    let assignment_a = id(assignment_a);
    let mut servers = Vec::new();
    for audience in [AUD_B, AUD_FREE] {
        let body = server_body(audience);
        servers.push(create_as(stage, SEC, RESOURCE_SERVERS, &body, &["resource_server"]).await);
    }
    let [rs_b, rs_free] = <[String; 2]>::try_from(servers).unwrap();
    let mut narrow = assignment_body("ten_b");
    narrow["allowed_scopes"] = json!(["read"]);
    let assignment_b = create_as(stage, SEC, &assignments_uri(&rs_b), &narrow, ASSIGNMENT).await;
    let grant_a = grant_of(stage, TRUST_A, "ten_a", &a.source, &a.principal).await;

    let [(_, sources, source_body), _] = source_writes("ten_b", "");
    let source_body: Value = serde_json::from_str(&source_body).unwrap();
    let source = create_as(stage, TRUST_B, &sources, &source_body, &["trust_source"]).await;
    let principals = uri(PRINCIPALS, "ten_b", &[]);
    let body = json!({"name": "a43-b", "status": "enabled"});
    let principal = create_as(stage, TRUST_B, &principals, &body, &["principal"]).await;
    let services = uri(SERVICES, "ten_b", &[]);
    let body = service_body("a43-b-api", &[]);
    let tables = ["principal", "service_identity"];
    let service_b = create_as(stage, TRUST_B, &services, &body, &tables).await;
    let grant_b = grant_of(stage, TRUST_B, "ten_b", &source, &principal).await;
    Audiences {
        a,
        assignment_a,
        grant_a,
        rs_b,
        assignment_b,
        service_b,
        principal_b: principal,
        grant_b,
        rs_free,
    }
}

/// `leaf`'s binding of `source` and `principal` on `tenant`, then its grant
/// of that binding with no audience, both acknowledged with the gate off:
/// the grant's ID and the binding's.
async fn grant_of(
    stage: &Stage,
    leaf: &'static str,
    tenant: &str,
    source: &str,
    principal: &str,
) -> (String, String) {
    let name = format!("a43-{tenant}");
    let body = binding_body(&name, source, principal);
    let bindings = uri(BINDINGS, tenant, &[]);
    let binding = create_as(stage, leaf, &bindings, &body, &["principal_binding"]).await;
    let body = grant_body(&name, principal, &[&binding], &[]);
    let tables = ["service_grant", "service_grant_binding"];
    let grant = create_as(stage, leaf, &uri(GRANTS, tenant, &[]), &body, &tables).await;
    (grant, binding)
}

/// Each of `requests` as each of `leaves` is `code`'s catalogue error and
/// writes nothing (the ledger after it is the one before), and every answer
/// is the first one's bytes, modulo `date`: one answer for the family.
pub(super) async fn assert_one_refusal(
    stage: &Stage,
    leaves: &[&'static str],
    requests: &[(Request, String)],
    code: &'static str,
) -> Answer {
    let expected = wire_error(code);
    let mut first: Option<Answer> = None;
    for &leaf in leaves {
        for (request, label) in requests {
            let what = format!("{label} by {}", admin(leaf));
            let before = ledger(&stage.pool).await;
            let answer = stage.once(leaf, request.clone()).await;
            assert_wire_error(&answer, &expected, &what);
            assert_unchanged(&what, &before, &ledger(&stage.pool).await);
            match &first {
                None => first = Some(answer),
                Some(first) => same_answer_modulo_date(first, &answer)
                    .unwrap_or_else(|difference| panic!("{what}: {difference}")),
            }
        }
    }
    first.expect("no request was sent")
}

/// `leaf`'s `request` is `code`'s catalogue error and writes nothing: the
/// control of a refusal whose target does not exist.
async fn assert_refused_alone(
    stage: &Stage,
    leaf: &'static str,
    request: Request,
    code: &'static str,
    what: &str,
) {
    assert_one_refusal(stage, &[leaf], &[(request, what.to_owned())], code).await;
}

/// `leaf`'s `request` is applied with `status`, writing exactly `tables`:
/// the object.
pub(super) async fn assert_control(
    stage: &Stage,
    leaf: &'static str,
    request: Request,
    (status, tables): (StatusCode, &[&'static str]),
    what: &str,
) -> Value {
    let before = ledger(&stage.pool).await;
    let answer = stage.once(leaf, request).await;
    let object = assert_applied(&answer, status, what);
    assert_changed(&before, &ledger(&stage.pool).await, &written(tables), what);
    object
}

/// The resource server writes as each tenant `trust_admin`. The creates of
/// A's audience (a shadow), of B's (a re-registration by its tenant), of the
/// unassigned audience and of a new one (a self-registration), and the full
/// replace (renamed, both profiles) and the short disable
/// (`{"status":"disabled","expected_revision":1}`) of `rs_a`, of `rs_b` and
/// of [`MISSING`], are one 403 `forbidden` for `ten_a`'s and `ten_b`'s
/// `trust_admin`, the existing and the missing server alike, each writing
/// nothing. Controls, the same bytes as `adm_first`: the new audience's
/// create is 201; the full replace of `rs_b` and the short disable of `rs_a`
/// are 200 at revision 2 (one write per server at revision 1, so the
/// replace of `rs_a` and the disable of `rs_b` are controlled by the same
/// body on the other server); both of [`MISSING`] are 404 `not_found`,
/// nothing written; and A's audience's create is 409 `conflict` (one
/// resource server per exact audience, whoever asks), nothing written.
#[tokio::test]
async fn a43_neg_tenant_trust_admins_cannot_register_shadow_or_change_a_resource_server_over_tls() {
    let stage = stage().await;
    let x = audiences(&stage).await;
    let create = |audience: &str| send("POST", RESOURCE_SERVERS, &server_body(audience));
    let replace = |rs: &str| {
        let mut body = server_body("");
        let members = body.as_object_mut().unwrap();
        members.remove("audience");
        members.insert("name".into(), json!("a43-renamed"));
        members.insert("expected_revision".into(), json!(1));
        send("PATCH", &RESOURCE_SERVER.replace("{rs}", rs), &body)
    };
    let disable = |rs: &str| {
        let body = json!({"status": "disabled", "expected_revision": 1});
        send("PATCH", &RESOURCE_SERVER.replace("{rs}", rs), &body)
    };
    let mut requests = Vec::new();
    for audience in [AUD_A, AUD_B, AUD_FREE, AUD_NEW] {
        requests.push((create(audience), format!("the create of {audience}")));
    }
    for (rs, label) in [
        (x.rs_a(), "rs_a"),
        (&x.rs_b, "rs_b"),
        (MISSING, "a missing server"),
    ] {
        requests.push((replace(rs), format!("the full replace of {label}")));
        requests.push((disable(rs), format!("the short disable of {label}")));
    }
    assert_one_refusal(&stage, &TRUST_ADMINS, &requests, "forbidden").await;

    let server = assert_control(
        &stage,
        SEC,
        create(AUD_NEW),
        (StatusCode::CREATED, &["resource_server"]),
        "the new audience by adm_first",
    )
    .await;
    assert_eq!(server["audience"], AUD_NEW);
    for (request, label) in [
        (replace(&x.rs_b), "full replace"),
        (disable(x.rs_a()), "short disable"),
    ] {
        let what = format!("the {label} by adm_first");
        let server = assert_control(
            &stage,
            SEC,
            request,
            (StatusCode::OK, &["resource_server"]),
            &what,
        )
        .await;
        assert_eq!(server["revision"], 2, "{what}: {server}");
    }
    assert_eq!(
        stage
            .read(SEC, &RESOURCE_SERVER.replace("{rs}", x.rs_a()))
            .await["status"],
        "disabled"
    );
    for (request, label) in [
        (replace(MISSING), "full replace"),
        (disable(MISSING), "short disable"),
    ] {
        let what = format!("adm_first's {label} of a missing server");
        assert_refused_alone(&stage, SEC, request, "not_found", &what).await;
    }
    assert_refused_alone(
        &stage,
        SEC,
        create(AUD_A),
        "conflict",
        "adm_first's shadow of A's audience",
    )
    .await;
    stage.finish().await;
}

/// The assignment writes as each tenant `trust_admin` (the headline
/// negative). The creates of A's audience to `ten_b` (a self-assignment of
/// another tenant's audience), of the unassigned audience to `ten_a` and to
/// `ten_b`, of B's audience to `ten_a`, and under a missing resource server;
/// the full replace (`read` and `write`: a widening of B's own assignment,
/// which holds `read` only) and the short disable of A's assignment and of
/// B's own; the full replace of a missing assignment, of A's under `rs_b`'s
/// path and of A's under a missing server's path: one 403 `forbidden` for
/// `ten_a`'s and `ten_b`'s `trust_admin`, existing and missing alike, each
/// writing nothing. Controls, the same bytes as `adm_first`: the unassigned
/// audience to `ten_b` and A's audience to `ten_b` (an audience the
/// instance may share) are 201; the full replace of B's assignment and the
/// short disable of A's are 200 at revision 2 (one write per assignment at
/// revision 1, so the replace of A's and the disable of B's are controlled
/// by the same body on the other assignment); the creates under a missing
/// server and the replaces of a missing assignment, of A's under `rs_b` and
/// under a missing server are 404 `not_found`, nothing written.
#[tokio::test]
async fn a43_neg_tenant_trust_admins_cannot_assign_or_change_an_assignment_over_tls() {
    let stage = stage().await;
    let x = audiences(&stage).await;
    let rs_a = x.rs_a().to_owned();
    let create =
        |rs: &str, tenant: &str| send("POST", &assignments_uri(rs), &assignment_body(tenant));
    let replace = |rs: &str, assignment: &str| {
        let body = json!({
            "allowed_profiles": ["wif"], "allowed_scopes": ["read", "write"],
            "constraint_versions": [], "status": "enabled", "expected_revision": 1,
        });
        send("PATCH", &assignment_uri(rs, assignment), &body)
    };
    let disable = |rs: &str, assignment: &str| {
        let body = json!({"status": "disabled", "expected_revision": 1});
        send("PATCH", &assignment_uri(rs, assignment), &body)
    };
    let creates = [
        (rs_a.as_str(), "ten_b", "A's audience to B"),
        (&x.rs_free, "ten_a", "the unassigned audience to A"),
        (&x.rs_free, "ten_b", "the unassigned audience to B"),
        (&x.rs_b, "ten_a", "B's audience to A"),
        (MISSING, "ten_a", "a missing server to A"),
        (MISSING, "ten_b", "a missing server to B"),
    ];
    let mut requests: Vec<(Request, String)> = creates
        .iter()
        .map(|(rs, tenant, label)| (create(rs, tenant), format!("the assignment of {label}")))
        .collect();
    for (rs, assignment, label) in [
        (rs_a.as_str(), &x.assignment_a, "A's"),
        (&x.rs_b, &x.assignment_b, "B's own"),
    ] {
        requests.push((
            replace(rs, assignment),
            format!("the full replace of {label}"),
        ));
        requests.push((
            disable(rs, assignment),
            format!("the short disable of {label}"),
        ));
    }
    let missing = [
        (rs_a.as_str(), MISSING, "a missing assignment"),
        (&x.rs_b, &x.assignment_a, "A's under rs_b"),
        (MISSING, &x.assignment_a, "A's under a missing server"),
    ];
    for (rs, assignment, label) in missing {
        requests.push((
            replace(rs, assignment),
            format!("the full replace of {label}"),
        ));
    }
    assert_one_refusal(&stage, &TRUST_ADMINS, &requests, "forbidden").await;

    for (rs, tenant, label) in [
        (&x.rs_free, "ten_b", "the unassigned audience"),
        (&rs_a, "ten_b", "A's audience"),
    ] {
        let what = format!("adm_first's assignment of {label} to B");
        let applied = (StatusCode::CREATED, ASSIGNMENT);
        let assignment = assert_control(&stage, SEC, create(rs, tenant), applied, &what).await;
        assert_eq!(
            (&assignment["tenant_id"], assignment["revision"].as_i64()),
            (&json!("ten_b"), Some(1)),
            "{what}"
        );
    }
    let controls = [
        (replace(&x.rs_b, &x.assignment_b), "the full replace of B's"),
        (disable(&rs_a, &x.assignment_a), "the short disable of A's"),
    ];
    for (request, label) in controls {
        let what = format!("adm_first's {label}");
        let applied = (StatusCode::OK, ASSIGNMENT);
        let assignment = assert_control(&stage, SEC, request, applied, &what).await;
        assert_eq!(assignment["revision"], 2, "{what}: {assignment}");
    }
    let read = stage
        .read(SEC, &assignment_uri(&rs_a, &x.assignment_a))
        .await;
    assert_eq!(
        (&read["tenant_id"], &read["status"]),
        (&json!("ten_a"), &json!("disabled"))
    );
    for (rs, tenant, label) in &creates[4..] {
        let what = format!("adm_first's assignment of {label}");
        assert_refused_alone(&stage, SEC, create(rs, tenant), "not_found", &what).await;
    }
    for (rs, assignment, label) in missing {
        let what = format!("adm_first's full replace of {label}");
        assert_refused_alone(&stage, SEC, replace(rs, assignment), "not_found", &what).await;
    }
    stage.finish().await;
}

/// The four tenant writes that name an audience, each as `leaf` on
/// `tenant`'s path with the audience `rs`: the service's audience add (at
/// revision 1), a service create, the grant's audience add (at revision 1,
/// acknowledged) and a grant create naming the grant's binding (acknowledged).
pub(super) fn audience_writes(
    tenant: &str,
    (service, grant, binding, principal): Writer<'_>,
    rs: &str,
) -> Vec<(Request, String)> {
    let services = uri(SERVICE_AUDIENCES, tenant, &[("service", service)]);
    let grants = uri(GRANT_AUDIENCES, tenant, &[("grant", grant)]);
    let grant_create = grant_body("a43-other", principal, &[binding], &[rs]);
    vec![
        (
            audience_add(&services, rs, 1, false),
            format!("{tenant}'s service audience add of {rs}"),
        ),
        (
            send(
                "POST",
                &uri(SERVICES, tenant, &[]),
                &service_body("a43-other", &[rs]),
            ),
            format!("{tenant}'s service create naming {rs}"),
        ),
        (
            audience_add(&grants, rs, 1, true),
            format!("{tenant}'s grant audience add of {rs}"),
        ),
        (
            send("POST", &uri(GRANTS, tenant, &[]), &grant_create),
            format!("{tenant}'s grant create naming {rs}"),
        ),
    ]
}

/// What [`audience_writes`]' four writes write when applied, by status.
pub(super) const AUDIENCE_WRITES_APPLIED: [(StatusCode, &[&str]); 4] = [
    (
        StatusCode::OK,
        &["service_identity", "service_identity_resource_server"],
    ),
    (
        StatusCode::CREATED,
        &[
            "principal",
            "service_identity",
            "service_identity_resource_server",
        ],
    ),
    GRANT_AUDIENCE_ADDED,
    (
        StatusCode::CREATED,
        &[
            "service_grant",
            "service_grant_binding",
            "service_grant_resource_server",
        ],
    ),
];

/// Tenant B and A's audience, the gate off. Each of `ten_b`'s service
/// audience add, service create, grant audience add and grant create
/// naming `rs_a` (assigned to `ten_a` only), or A's or B's own audience
/// string or assignment ID where a resource server ID goes, is 409 `conflict`, the
/// same bytes as naming `rs_free` (assigned to no tenant) or [`MISSING`],
/// and writes nothing; so is `ten_a`'s grant audience add naming `rs_b`.
/// `ten_b`'s `trust_admin` adding `rs_a` to A's grant on `ten_a`'s path is
/// 403 `forbidden`, the same bytes as for a grant [`MISSING`] there, nothing
/// written. Controls: the same four requests naming `rs_b` are applied for
/// `ten_b` (200 or 201, the audience in the answer), `ten_a`'s same add of
/// `rs_a` to its grant is 200 (A uses its own audience), and its add to a
/// missing grant 404.
#[tokio::test]
async fn a43_neg_tenant_b_cannot_put_tenant_a_audience_on_its_service_or_grant_over_tls() {
    let stage = stage().await;
    let x = audiences(&stage).await;
    let mut refusals_b = Vec::new();
    for rs in [
        x.rs_a(),
        AUD_A,
        AUD_B,
        &x.assignment_a,
        &x.assignment_b,
        &x.rs_free,
        MISSING,
    ] {
        refusals_b.extend(audience_writes("ten_b", x.of_b(), rs));
    }
    let grants_a = uri(GRANT_AUDIENCES, "ten_a", &[("grant", &x.grant_a.0)]);
    let refusals_a: Vec<_> = [x.rs_b.as_str(), &x.rs_free, MISSING]
        .into_iter()
        .map(|rs| {
            (
                audience_add(&grants_a, rs, 1, true),
                format!("ten_a's grant audience add of {rs}"),
            )
        })
        .collect();
    // One answer across both tenants: B naming A's audience is A naming B's
    // is either naming an unassigned or a missing one.
    let first_b = assert_one_refusal(&stage, &[TRUST_B], &refusals_b, "conflict").await;
    let first_a = assert_one_refusal(&stage, &[TRUST_A], &refusals_a, "conflict").await;
    same_answer_modulo_date(&first_b, &first_a)
        .unwrap_or_else(|difference| panic!("B's and A's refusals: {difference}"));

    let on_a = |grant: &str| {
        audience_add(
            &uri(GRANT_AUDIENCES, "ten_a", &[("grant", grant)]),
            x.rs_a(),
            1,
            true,
        )
    };
    let cross = [
        (
            on_a(&x.grant_a.0),
            "B's add of rs_a to A's grant".to_owned(),
        ),
        (
            on_a(MISSING),
            "B's add of rs_a to a missing grant of A".to_owned(),
        ),
    ];
    assert_one_refusal(&stage, &[TRUST_B], &cross, "forbidden").await;

    for ((request, label), applied) in audience_writes("ten_b", x.of_b(), &x.rs_b)
        .into_iter()
        .zip(AUDIENCE_WRITES_APPLIED)
    {
        let object = assert_control(&stage, TRUST_B, request, applied, &label).await;
        assert_eq!(
            object["resource_server_ids"],
            json!([x.rs_b]),
            "{label}: {object}"
        );
    }
    let grant = assert_control(
        &stage,
        TRUST_A,
        on_a(&x.grant_a.0),
        GRANT_AUDIENCE_ADDED,
        "A's add of rs_a to its grant",
    )
    .await;
    assert_eq!(grant["resource_server_ids"], json!([x.rs_a()]), "{grant}");
    assert_refused_alone(
        &stage,
        TRUST_A,
        on_a(MISSING),
        "not_found",
        "A's add to a missing grant",
    )
    .await;
    stage.finish().await;
}

/// The gate on. After `widening_second_approver` is turned on through the
/// served toggle (approved by `adm_approver`), `ten_b`'s grant audience add
/// and grant create naming `rs_a` are 409 `conflict`, the same bytes as
/// naming `rs_free` or [`MISSING`], and write nothing: no operation is
/// stored, so no approver ever sees one. Both tenant `trust_admin`s'
/// assignment of `rs_a` to `ten_b` and resource server create of A's
/// audience stay one 403 `forbidden`, writing nothing. Control: `ten_b`'s
/// same add naming `rs_b` is 202 with a pending `service_grant_audience_add`
/// of `ten_b` by `adm_trust_b`, writing only the operation and its event,
/// and `adm_approver`'s approve on `ten_b`'s path applies it: the grant then
/// holds `rs_b` at revision 2.
#[tokio::test]
async fn a43_neg_with_the_gate_on_naming_another_tenants_audience_stores_no_operation() {
    let stage = stage().await;
    let x = audiences(&stage).await;
    stage.gate_on().await;
    let grant_uri = uri(GRANT, "ten_b", &[("grant", &x.grant_b.0)]);
    let grant_b = stage.read(TRUST_B, &grant_uri).await;
    let gated = |rs: &str| audience_writes("ten_b", x.of_b(), rs).split_off(2);
    let mut requests = Vec::new();
    for rs in [x.rs_a(), &x.rs_free, MISSING] {
        requests.extend(gated(rs));
    }
    assert_one_refusal(&stage, &[TRUST_B], &requests, "conflict").await;
    let instance = [
        (
            send(
                "POST",
                &assignments_uri(x.rs_a()),
                &assignment_body("ten_b"),
            ),
            "the assignment of A's audience to B".to_owned(),
        ),
        (
            send("POST", RESOURCE_SERVERS, &server_body(AUD_A)),
            "the create of A's audience".to_owned(),
        ),
    ];
    assert_one_refusal(&stage, &TRUST_ADMINS, &instance, "forbidden").await;

    let what = "B's add of rs_b with the gate on";
    let before = ledger(&stage.pool).await;
    let [(request, _), _] = <[(Request, String); 2]>::try_from(gated(&x.rs_b)).unwrap();
    let answer = stage.once(TRUST_B, request).await;
    let operation = assert_pending_of(
        &answer,
        "service_grant_audience_add",
        Some("ten_b"),
        "adm_trust_b",
        what,
    );
    assert_changed(&before, &ledger(&stage.pool).await, &REQUESTED, what);
    assert_eq!(
        stage.read(TRUST_B, &grant_uri).await,
        grant_b,
        "{what}: nothing is applied while it is pending"
    );
    let approve = TENANT_APPROVE
        .replace("{tenant}", "ten_b")
        .replace("{operation}", operation["id"].as_str().unwrap());
    let body = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    let answer = stage.once(APPROVER, send("POST", &approve, &body)).await;
    let json = assert_ok(&answer, "the approve");
    assert_eq!(json["result"], "applied", "{json}");
    assert_eq!(
        (
            &json["object"]["resource_server_ids"],
            &json["object"]["revision"]
        ),
        (&json!([x.rs_b]), &json!(2)),
        "{json}"
    );
    stage.finish().await;
}

/// The positive. `adm_first` assigned `rs_a` to `ten_a` over the served
/// route ([`audiences`]), and its assignment list reads that one assignment
/// of `ten_a`. `ten_a`'s `trust_admin` names `rs_a` on a new service
/// identity (201) and a new grant (201) and adds it to its grant (200),
/// each answering `rs_a` and writing its tables. It may not name `rs_free`
/// on its grant (409 `conflict`, nothing written) until `adm_first` assigns
/// `rs_free` to `ten_a` over the served route (201; the server's list then
/// reads that assignment alone); the same add then applies (200), the grant
/// holding both audiences at revision 3, and the grant reads back so.
#[tokio::test]
async fn a43_pos_instance_security_admin_assigns_and_tenant_a_uses_its_own_audience_over_tls() {
    let stage = stage().await;
    let x = audiences(&stage).await;
    let page = stage.read(SEC, &assignments_uri(x.rs_a())).await;
    let assignments = page["tenant_assignments"].as_array().unwrap();
    assert_eq!(assignments.len(), 1, "{page}");
    assert_eq!(id(&assignments[0]), x.assignment_a);
    assert_eq!(
        (&assignments[0]["tenant_id"], &assignments[0]["status"]),
        (&json!("ten_a"), &json!("enabled"))
    );
    assert_eq!(
        stage
            .read(SEC, &RESOURCE_SERVER.replace("{rs}", x.rs_a()))
            .await["audience"],
        AUD_A
    );

    // The service's audience add is left out: `provision`'s identity holds
    // rs_a already, and its add and removal are `provision`'s own.
    let writes = audience_writes("ten_a", x.of_a(), x.rs_a());
    for (index, (request, label)) in writes.into_iter().enumerate().skip(1) {
        let object = assert_control(
            &stage,
            TRUST_A,
            request,
            AUDIENCE_WRITES_APPLIED[index],
            &label,
        )
        .await;
        assert_eq!(
            object["resource_server_ids"],
            json!([x.rs_a()]),
            "{label}: {object}"
        );
    }

    let grant = uri(GRANT_AUDIENCES, "ten_a", &[("grant", &x.grant_a.0)]);
    let add_free = || audience_add(&grant, &x.rs_free, 2, true);
    assert_refused_alone(
        &stage,
        TRUST_A,
        add_free(),
        "conflict",
        "rs_free before its assignment",
    )
    .await;
    let assignment = assert_control(
        &stage,
        SEC,
        send(
            "POST",
            &assignments_uri(&x.rs_free),
            &assignment_body("ten_a"),
        ),
        (StatusCode::CREATED, ASSIGNMENT),
        "adm_first's assignment of rs_free to A",
    )
    .await;
    let page = stage.read(SEC, &assignments_uri(&x.rs_free)).await;
    assert_eq!(
        page,
        json!({"tenant_assignments": [assignment], "next": null})
    );
    let object = assert_control(
        &stage,
        TRUST_A,
        add_free(),
        GRANT_AUDIENCE_ADDED,
        "rs_free after its assignment",
    )
    .await;
    let mut both = vec![x.rs_a().to_owned(), x.rs_free.clone()];
    both.sort_unstable();
    assert_eq!(
        (&object["resource_server_ids"], &object["revision"]),
        (&json!(both), &json!(3))
    );
    assert_eq!(
        stage
            .read(TRUST_A, &uri(GRANT, "ten_a", &[("grant", &x.grant_a.0)]))
            .await,
        object
    );
    stage.finish().await;
}
