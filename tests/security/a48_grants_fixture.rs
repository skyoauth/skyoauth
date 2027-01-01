//! The stage of the A48 grant chain over the served workload routes
//! ([`super::a48_grants_tls`], whose module docs say what it serves and
//! what it does not): a bootstrapped instance, two tenants, the operators
//! of the chain and the admin listener over real mutual TLS, the
//! provisioning of the chain's objects through the served routes, and the
//! checks of a write's answer, an operation and the audit events. A helper
//! module with no tests of its own, not a scenario. It is also the stage of
//! the A43 tests over the served routes ([`super::a43_wire`]), which
//! provision a second tenant's chain on it, and of the A53 tests over the
//! grant routes (`security::a53_wire`, `security::a53_server_start`); the
//! second of these points its requests at the built `skyoauth-service`'s
//! admin listener on the stage's database ([`Stage::serve_at`],
//! [`Stage::runtime_login_url`]).

use std::{net::SocketAddr, sync::Arc};

use axum::http::{StatusCode, header};
use ed25519_dalek::SigningKey;
use rustls::ClientConfig;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{
        BINDING, BINDINGS, EGRESS_ALLOWLIST, GRANT, GRANTS, PRINCIPALS, RESOURCE_SERVERS, SERVICE,
        SERVICE_AUDIENCE, SERVICE_AUDIENCES, SERVICES, TENANT_APPROVE, TENANT_ASSIGNMENTS,
        TENANT_OPERATION,
    },
    ids::{IdGenerator, test_support::SequentialIds},
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, AuditActor, BootstrapRequest, ChainVerdict, NewAdminRoleBinding,
            NewTenant, Status, bootstrap_instance, verify_audit_chain,
        },
    },
};

use super::a22_tls_writes::{approve, assert_ok, assert_pending, toggle};
use super::a49_wire::source_writes;
use super::ledger::{Ledger, assert_unchanged, changed_tables, ledger};
use super::tls_fixture::{
    CLIENT_CA_2_REF, CLIENT_CA_REF, MIN_SERVED_CONNECTIONS, ServedListener, enroll, exchanges,
};
use super::wire_fixture::{Answer, assert_wire_error, at, wire_error};
use crate::harness::admin_tls::{
    Fixture, Presentation, Request, client_config, credential_identity,
};

// ---------------------------------------------------------------------------
// The operators

/// `adm_first`, the bootstrapped instance `security_admin`: the toggle, the
/// egress entry, the resource server and its assignment.
pub(super) const SEC: &str = "client_ed25519";
/// `adm_approver`: the second instance `security_admin`, under the other
/// CA, who approves the tenant's operations.
pub(super) const APPROVER: &str = "client_ca2_ed25519";
/// `adm_trust_a`: `ten_a`'s `trust_admin`, and nothing else.
pub(super) const TRUST_A: &str = "client_p256";
/// `adm_both`: `ten_a`'s `trust_admin` who also holds instance
/// `security_admin`, so its approve of its own operation fails on
/// self-approval alone.
pub(super) const BOTH: &str = "client_rsa_ca_p256";
/// `adm_auditor`: an instance `auditor`.
pub(super) const AUDITOR: &str = "client_rsa_ca_ed25519";
/// `adm_trust_b`: `ten_b`'s `trust_admin`.
pub(super) const TRUST_B: &str = "client_p384_ca_p256";

/// The instance ID [`stage`] bootstraps.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a48f9";

/// The trust anchors: `client_ca`'s reference also holds the RSA and P-384
/// CAs of the other leaves; [`APPROVER`] is under the second reference.
pub(super) const BUNDLES: &[(&str, &[&str])] = &[
    (
        CLIENT_CA_REF,
        &["client_ca", "client_ca_rsa", "client_ca_p384"],
    ),
    (CLIENT_CA_2_REF, &["client_ca_2"]),
];

/// The connections of the listener's pool, at least the listener's floor.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);

/// The tables a pending request writes: its operation and its audit event.
pub(super) const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// The operator ID of a leaf of this stage.
pub(super) fn admin(leaf: &str) -> &'static str {
    match leaf {
        SEC => "adm_first",
        APPROVER => "adm_approver",
        TRUST_A => "adm_trust_a",
        BOTH => "adm_both",
        AUDITOR => "adm_auditor",
        TRUST_B => "adm_trust_b",
        other => panic!("no operator presents {other}"),
    }
}

// ---------------------------------------------------------------------------
// The stage

/// One test's database and the admin listener serving it.
pub(super) struct Stage {
    db: TestDb,
    /// The owner's pool: the ledger and the read-only audit reads.
    pub(super) pool: PgPool,
    served_pool: PgPool,
    listener: Option<ServedListener>,
    /// Another admin listener on this database that [`Stage::once`] sends
    /// to instead of `listener`'s, when set ([`Stage::serve_at`]).
    remote: Option<SocketAddr>,
    tls: Fixture,
}

/// The instance bootstrapped with [`SEC`]'s key, the tenants `ten_a` and
/// `ten_b`, the other operators enrolled with their bindings, and the
/// listener, whose IDs are sequential so that each run writes the same.
pub(super) async fn stage() -> Stage {
    let tls = Fixture::load();
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: &credential_identity(&tls, SEC),
            trust_anchor_ref: CLIENT_CA_REF,
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x49; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: tenant.replace("ten_", "ns_"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let instance = |role| Some((role, None));
    for (leaf, reference, binding) in [
        (
            APPROVER,
            CLIENT_CA_2_REF,
            instance(AdminRole::SecurityAdmin),
        ),
        (
            TRUST_A,
            CLIENT_CA_REF,
            Some((AdminRole::TrustAdmin, Some("ten_a"))),
        ),
        (
            BOTH,
            CLIENT_CA_REF,
            Some((AdminRole::TrustAdmin, Some("ten_a"))),
        ),
        (AUDITOR, CLIENT_CA_REF, instance(AdminRole::Auditor)),
        (
            TRUST_B,
            CLIENT_CA_REF,
            Some((AdminRole::TrustAdmin, Some("ten_b"))),
        ),
    ] {
        let name = admin(leaf).strip_prefix("adm_").unwrap();
        enroll(
            &pool,
            name,
            &credential_identity(&tls, leaf),
            reference,
            binding,
        )
        .await;
    }
    registry::test_support::create_admin_role_binding(
        &pool,
        &NewAdminRoleBinding {
            id: "rb_both_sec".into(),
            admin_id: "adm_both".into(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    // The listener serves as the server's role does, so that a missing
    // runtime grant fails here; the owner's pool seeds and reads.
    let (_, served_pool) = db.runtime_pool(SERVED_CONNECTIONS).await;
    let ids: Arc<dyn IdGenerator> = Arc::new(SequentialIds::new());
    let listener = ServedListener::start_with_ids(&served_pool, BUNDLES, Some(ids)).await;
    Stage {
        db,
        pool,
        served_pool,
        listener: Some(listener),
        remote: None,
        tls,
    }
}

impl Stage {
    fn config(&self, leaf: &'static str) -> Arc<ClientConfig> {
        client_config(&self.tls, Some(&Presentation::leaf(leaf)))
    }

    /// The one request over its own connection presenting `leaf`, to the
    /// stage's listener or to the one [`Stage::serve_at`] names.
    pub(super) async fn once(&self, leaf: &'static str, request: Request) -> Answer {
        let address = self
            .remote
            .unwrap_or_else(|| self.listener.as_ref().expect("a listener").address());
        let mut results = exchanges(address, self.config(leaf), vec![request]).await;
        assert_eq!(results.len(), 1, "as {leaf}: {results:?}");
        results
            .remove(0)
            .unwrap_or_else(|error| panic!("as {leaf}: {error:?}"))
    }

    /// `GET uri` as `leaf`: 200, its JSON.
    pub(super) async fn read(&self, leaf: &'static str, uri: &str) -> Value {
        let answer = self.once(leaf, Request::get(uri)).await;
        assert_ok(&answer, &format!("as {leaf}: GET {uri}"))
    }

    /// `leaf`'s `request` is refused with `code` and writes nothing: the
    /// ledger after it is the one before.
    pub(super) async fn assert_refused(
        &self,
        leaf: &'static str,
        request: Request,
        code: &'static str,
        what: &str,
    ) {
        let before = ledger(&self.pool).await;
        let answer = self.once(leaf, request).await;
        assert_wire_error(&answer, &wire_error(code), &format!("as {leaf}: {what}"));
        assert_unchanged(what, &before, &ledger(&self.pool).await);
    }

    /// `leaf`'s `request` is applied with `status` (201 or 200): the
    /// answer's `object`, which [`Stage::read`] of `uri` then serves member
    /// for member; the tables it changed are `tables`.
    pub(super) async fn applied(
        &self,
        leaf: &'static str,
        request: Request,
        status: StatusCode,
        uri: &str,
        tables: &[&str],
        what: &str,
    ) -> Value {
        let before = ledger(&self.pool).await;
        let answer = self.once(leaf, request).await;
        let object = assert_applied(&answer, status, what);
        assert_changed(&before, &ledger(&self.pool).await, tables, what);
        assert_eq!(self.read(leaf, uri).await, object, "{what}: read back");
        object
    }

    /// [`Stage::applied`] for a create on `collection` (201), read back on
    /// `collection/{id}`, the new object's ID.
    pub(super) async fn created(
        &self,
        leaf: &'static str,
        request: Request,
        collection: &str,
        tables: &[&str],
        what: &str,
    ) -> Value {
        let before = ledger(&self.pool).await;
        let answer = self.once(leaf, request).await;
        let object = assert_applied(&answer, StatusCode::CREATED, what);
        assert_changed(&before, &ledger(&self.pool).await, tables, what);
        let uri = format!("{collection}/{}", id(&object));
        assert_eq!(self.read(leaf, &uri).await, object, "{what}: read back");
        object
    }

    /// `leaf`'s gated `request` is 202 with a pending operation of `kind` on
    /// `ten_a`, requested by `leaf`, that wrote only the operation and its
    /// event: the operation, which the approver's read on `ten_a`'s path
    /// serves exactly.
    pub(super) async fn pending(
        &self,
        leaf: &'static str,
        request: Request,
        kind: &str,
        what: &str,
    ) -> Value {
        let before = ledger(&self.pool).await;
        let answer = self.once(leaf, request).await;
        let operation = assert_pending_of_tenant(&answer, kind, admin(leaf), what);
        assert_changed(&before, &ledger(&self.pool).await, &REQUESTED, what);
        assert_eq!(
            self.read(APPROVER, &operation_uri(&operation)).await,
            operation,
            "{what}: the approver reads the operation"
        );
        operation
    }

    /// `approver` reads `operation` on `ten_a`'s path as given, and its
    /// approve of it, echoing the digest and expected revision read: 200
    /// `applied`, the object, with the tables it changed `tables` (the
    /// operation, its events and the target's); the operation then reads
    /// `applied` at revision 2 for `approver`.
    pub(super) async fn approved(
        &self,
        approver: &'static str,
        operation: &Value,
        tables: &[&str],
        what: &str,
    ) -> Value {
        let seen = self.read(approver, &operation_uri(operation)).await;
        assert_eq!(&seen, operation, "{what}: the approver reads the operation");
        let before = ledger(&self.pool).await;
        let answer = self.once(approver, tenant_approve(&seen)).await;
        let json = assert_ok(&answer, what);
        let members: Vec<&String> = json.as_object().unwrap().keys().collect();
        assert_eq!(members, ["object", "operation_id", "result"], "{what}");
        assert_eq!(json["result"], "applied", "{what}");
        assert_eq!(json["operation_id"], operation["id"], "{what}");
        assert_changed(&before, &ledger(&self.pool).await, tables, what);
        let read = self.read(approver, &operation_uri(operation)).await;
        assert_eq!(read["outcome"], "applied", "{what}: {read}");
        assert_eq!(read["revision"], 2, "{what}: {read}");
        json["object"].clone()
    }

    /// The gate turned on through the served toggle: [`SEC`]'s request,
    /// pending, approved by [`APPROVER`].
    pub(super) async fn gate_on(&self) {
        let operation = assert_pending(&self.once(SEC, toggle()).await, "adm_first", "toggle");
        let answer = self.once(APPROVER, approve(&operation)).await;
        let json = assert_ok(&answer, "the toggle's approve");
        assert_eq!(json["object"]["widening_second_approver"], true, "{json}");
    }

    /// The last sequence of the audit chain: the events after it are
    /// [`Stage::events_after`]'s.
    pub(super) async fn mark(&self) -> i64 {
        sqlx::query_scalar("SELECT max(sequence) FROM audit_event")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// The events after `mark`, in chain order. Read-only SQL: the registry
    /// reads no audit event back.
    pub(super) async fn events_after(&self, mark: i64) -> Vec<Event> {
        sqlx::query_as(
            "SELECT tenant_id, actor, action, object_id, previous_revision, new_revision, \
             outcome FROM audit_event WHERE sequence > $1 ORDER BY sequence",
        )
        .bind(mark)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    /// The audit chain verifies intact.
    pub(super) async fn assert_chain_intact(&self) {
        let mut connection = self.pool.acquire().await.unwrap();
        let verdict = verify_audit_chain(&mut connection).await.unwrap();
        assert!(
            matches!(verdict, ChainVerdict::Intact { .. }),
            "{verdict:?}"
        );
    }

    /// Sends every later request to the admin listener at `address` (one
    /// serving this stage's database with [`BUNDLES`], such as the built
    /// server's), or back to the stage's own with `None`.
    pub(super) fn serve_at(&mut self, address: Option<SocketAddr>) {
        self.remote = address;
    }

    /// The URL of this stage's database for a new login of its runtime role,
    /// a server process's `SKYOAUTH_DATABASE_URL`.
    pub(super) async fn runtime_login_url(&mut self) -> String {
        self.db.runtime_login_url().await
    }

    /// Stops the stage's own listener, so that only a request sent to the
    /// one [`Stage::serve_at`] names is answered.
    pub(super) async fn stop_listener(&mut self) {
        self.listener.take().expect("a listener").stop().await;
    }

    pub(super) async fn finish(mut self) {
        if let Some(listener) = self.listener.take() {
            listener.stop().await;
        }
        self.db.drop([self.pool, self.served_pool]).await;
    }
}

// ---------------------------------------------------------------------------
// Audit events

/// An audit event as stored: tenant, actor, action, object, revisions and
/// outcome.
pub(super) type Event = (
    Option<String>,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    String,
);

/// The event of `ten_a` by the operator `admin` (`adm_...`).
pub(super) fn event(
    admin: &str,
    action: &str,
    object_id: &str,
    revisions: (Option<i64>, Option<i64>),
    outcome: &str,
) -> Event {
    (
        Some("ten_a".into()),
        AuditActor::Operator(admin.into()).canonical_json(),
        action.into(),
        object_id.into(),
        revisions.0,
        revisions.1,
        outcome.into(),
    )
}

/// The ID a pending create's plan gives under `member`: the object the
/// approve must write. The operation expects no stored revision (0).
#[track_caller]
pub(super) fn planned_id(operation: &Value, member: &str) -> String {
    assert_eq!(operation["expected_revision"], 0, "{operation}");
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    plan[member].as_str().unwrap().to_owned()
}

/// The events of a pending request by `requester` approved by `approver`:
/// the request's `administrative_operation.create`, the approver's
/// `administrative_operation.approve` and the requester's domain event
/// `action` on `object_id` with `revisions`, outcome `success` (D23), all of
/// `ten_a`.
pub(super) fn approved_events(
    requester: &str,
    approver: &str,
    operation: &Value,
    action: &str,
    object_id: &str,
    revisions: (Option<i64>, Option<i64>),
) -> [Event; 3] {
    let op = operation["id"].as_str().unwrap();
    [
        event(
            requester,
            "administrative_operation.create",
            op,
            (None, Some(1)),
            "success",
        ),
        event(
            approver,
            "administrative_operation.approve",
            op,
            (Some(1), Some(2)),
            "success",
        ),
        event(requester, action, object_id, revisions, "success"),
    ]
}

// ---------------------------------------------------------------------------
// Answers

/// `answer` is `{"result":"applied","object":{...}}` with `status`: the
/// object.
#[track_caller]
pub(super) fn assert_applied(answer: &Answer, status: StatusCode, what: &str) -> Value {
    assert_eq!(answer.status, status, "{what}: {:?}", answer.body);
    assert_eq!(
        answer.header(header::CONTENT_TYPE).as_deref(),
        Some("application/json"),
        "{what}"
    );
    let json = answer.json();
    let members: Vec<&String> = json.as_object().unwrap().keys().collect();
    assert_eq!(members, ["object", "result"], "{what}: {json}");
    assert_eq!(json["result"], "applied", "{what}");
    json["object"].clone()
}

/// `answer` is the 202 of a pending operation of `kind` on `ten_a` by
/// `actor`.
#[track_caller]
fn assert_pending_of_tenant(answer: &Answer, kind: &str, actor: &str, what: &str) -> Value {
    super::a22_tls_writes::assert_pending_of(answer, kind, Some("ten_a"), actor, what)
}

/// The tables that differ between `before` and `after` are exactly
/// `tables`, by name.
#[track_caller]
pub(super) fn assert_changed(before: &Ledger, after: &Ledger, tables: &[&str], what: &str) {
    let mut expected: Vec<&str> = tables.to_vec();
    expected.sort_unstable();
    assert_eq!(
        changed_tables(before, after),
        expected,
        "{what}: the tables written"
    );
}

// ---------------------------------------------------------------------------
// Requests

/// A request of `method` to `uri` with the JSON `body` and the one
/// `application/json` `Content-Type`.
pub(super) fn send(method: &str, uri: &str, body: &Value) -> Request {
    let bytes = body.to_string().into_bytes();
    let request = match method {
        "POST" => Request::post(uri, bytes),
        "PATCH" => Request::patch(uri, bytes),
        "DELETE" => Request::delete(uri, bytes),
        other => panic!("no write of method {other}"),
    };
    request.header("Content-Type", "application/json")
}

/// The tenant approve of `operation`, echoing its digest and expected
/// revision.
pub(super) fn tenant_approve(operation: &Value) -> Request {
    send(
        "POST",
        &TENANT_APPROVE
            .replace("{tenant}", "ten_a")
            .replace("{operation}", operation["id"].as_str().unwrap()),
        &json!({
            "request_digest": operation["request_digest"],
            "expected_revision": operation["expected_revision"],
        }),
    )
}

/// `operation`'s read on `ten_a`'s path.
pub(super) fn operation_uri(operation: &Value) -> String {
    TENANT_OPERATION
        .replace("{tenant}", "ten_a")
        .replace("{operation}", operation["id"].as_str().unwrap())
}

/// `route` on `tenant`'s path with each `{name}` of `params` filled in.
pub(super) fn uri(route: &str, tenant: &str, params: &[(&str, &str)]) -> String {
    let mut uri = route.replace("{tenant}", tenant);
    for (name, value) in params {
        uri = uri.replace(&format!("{{{name}}}"), value);
    }
    assert!(!uri.contains('{'), "{uri}: a parameter left");
    uri
}

/// The ID of `object`.
pub(super) fn id(object: &Value) -> String {
    object["id"].as_str().unwrap().to_owned()
}

/// A binding create body of `ten_a`: `name`, of `source` and `principal`,
/// `generic_production` with the one predicate `sub`, enabled,
/// acknowledged.
pub(super) fn binding_body(name: &str, source: &str, principal: &str) -> Value {
    json!({
        "name": name,
        "trust_source_id": source,
        "profile": "generic_production",
        "claim_match_policy": {"sub": format!("repo:{name}")},
        "workload_principal_id": principal,
        "status": "enabled",
        "acknowledge_widening": true,
    })
}

/// A grant create body of `ten_a`: a direct, enabled grant `name` of
/// `principal` with `bindings` and `audiences`, acknowledged.
pub(super) fn grant_body(
    name: &str,
    principal: &str,
    bindings: &[&str],
    audiences: &[&str],
) -> Value {
    json!({
        "name": name,
        "actor_principal_id": principal,
        "target_service_id": null,
        "mode": "direct",
        "scopes": ["read", "write"],
        "default_scopes": ["read"],
        "resource_constraints": {"repo": ["a48"]},
        "max_ttl": 300,
        "valid_until": null,
        "status": "enabled",
        "activation_state": "not_required",
        "allowed_binding_ids": bindings,
        "resource_server_ids": audiences,
        "acknowledge_widening": true,
    })
}

/// The grant a [`grant_body`] creates, as the routes answer it: `id`,
/// `ten_a`, at `revision`, the two lists sorted byte-wise.
pub(super) fn grant_object(
    id: &str,
    body: &Value,
    bindings: &[&str],
    audiences: &[&str],
    revision: i64,
) -> Value {
    let mut bindings = bindings.to_vec();
    bindings.sort_unstable();
    let mut audiences = audiences.to_vec();
    audiences.sort_unstable();
    json!({
        "id": id,
        "tenant_id": "ten_a",
        "name": body["name"],
        "actor_principal_id": body["actor_principal_id"],
        "target_service_id": null,
        "mode": "direct",
        "scopes": body["scopes"],
        "default_scopes": body["default_scopes"],
        "resource_constraints": body["resource_constraints"],
        "max_ttl": body["max_ttl"],
        "valid_until": null,
        "status": "enabled",
        "activation_state": "not_required",
        "allowed_binding_ids": bindings,
        "resource_server_ids": audiences,
        "revision": revision,
    })
}

// ---------------------------------------------------------------------------
// The provisioning

/// The tables an applied write of `tables` changes: those and its audit
/// event's.
fn written(tables: &[&'static str]) -> Vec<&'static str> {
    [&["audit_chain_head", "audit_event"], tables].concat()
}

/// The IDs of the objects [`provision`] writes.
pub(super) struct Provisioned {
    pub(super) source: String,
    pub(super) server: String,
    pub(super) principal: String,
    pub(super) service: String,
}

/// The chain's objects up to the bindings, every one through a served
/// route with `widening_second_approver` off (as bootstrap leaves it), each
/// answer read back member for member on its single `GET`: [`SEC`]'s
/// egress entry for the source's discovery URL (gated, acknowledged:
/// applied at once), resource server and assignment of it to `ten_a`;
/// [`TRUST_A`]'s trust source (gated, acknowledged), workload principal,
/// service identity with that audience, the audience removed and added
/// again (each answering the identity at its next revision, with one
/// `service_identity.update` event by `adm_trust_a` on `ten_a`, outcome
/// `success`, as the proposal's list-set writes have it).
pub(super) async fn provision(stage: &Stage) -> Provisioned {
    let entry_body = json!({
        "purpose": "oidc_discovery",
        "exact_destination": "https://issuer.example/.well-known/openid-configuration",
        "status": "enabled",
        "acknowledge_widening": true,
    });
    let entry = stage
        .created(
            SEC,
            send("POST", EGRESS_ALLOWLIST, &entry_body),
            EGRESS_ALLOWLIST,
            &written(&["egress_allowlist_entry"]),
            "the egress entry",
        )
        .await;
    assert_eq!(entry["exact_destination"], entry_body["exact_destination"]);

    let server_body = json!({
        "audience": "https://api.a48.example",
        "name": "a48",
        "allowed_profiles": ["wif"],
        "scopes": ["read", "write"],
        "constraint_versions": [{"version": 1, "dimensions": {}}],
        "status": "enabled",
    });
    let server = stage
        .created(
            SEC,
            send("POST", RESOURCE_SERVERS, &server_body),
            RESOURCE_SERVERS,
            &written(&["resource_server"]),
            "the resource server",
        )
        .await;
    let server_id = id(&server);
    let assignment_body = json!({
        "tenant_id": "ten_a",
        "allowed_profiles": ["wif"],
        "allowed_scopes": ["read", "write"],
        "constraint_versions": [1],
        "status": "enabled",
    });
    let assignments = TENANT_ASSIGNMENTS.replace("{rs}", &server_id);
    let assignment = stage
        .created(
            SEC,
            send("POST", &assignments, &assignment_body),
            &assignments,
            &written(&["audience_tenant_assignment"]),
            "the assignment",
        )
        .await;
    assert_eq!(assignment["tenant_id"], "ten_a");
    assert_eq!(assignment["status"], "enabled");

    let [(_, sources, source_body), _] = source_writes("ten_a", "");
    let source_body: Value = serde_json::from_str(&source_body).unwrap();
    let source = stage
        .created(
            TRUST_A,
            send("POST", &sources, &source_body),
            &sources,
            &written(&["trust_source"]),
            "the trust source",
        )
        .await;
    let source_id = id(&source);

    let principal_body = json!({"name": "a48-deployer", "status": "enabled"});
    let principals = uri(PRINCIPALS, "ten_a", &[]);
    let principal = stage
        .created(
            TRUST_A,
            send("POST", &principals, &principal_body),
            &principals,
            &written(&["principal"]),
            "the workload principal",
        )
        .await;
    let principal_id = id(&principal);
    assert_eq!(
        principal,
        json!({
            "id": principal_id, "tenant_id": "ten_a", "kind": "workload",
            "name": "a48-deployer", "status": "enabled",
            "created_at": principal["created_at"], "revision": 1,
        }),
        "the workload principal"
    );
    assert!(principal["created_at"].is_i64(), "{principal}");

    let service_body = json!({
        "name": "a48-api",
        "max_scopes": ["read", "write"],
        "max_resource_constraints": {},
        "resource_server_ids": [server_id],
        "status": "enabled",
    });
    let services = uri(SERVICES, "ten_a", &[]);
    let service = stage
        .created(
            TRUST_A,
            send("POST", &services, &service_body),
            &services,
            &written(&[
                "principal",
                "service_identity",
                "service_identity_resource_server",
            ]),
            "the service identity",
        )
        .await;
    let service_id = id(&service);
    let service_object = |audiences: &[&str], revision: i64| {
        json!({
            "id": service_id, "tenant_id": "ten_a", "name": "a48-api",
            "max_scopes": ["read", "write"], "max_resource_constraints": {},
            "resource_server_ids": audiences, "status": "enabled", "revision": revision,
        })
    };
    assert_eq!(
        service,
        service_object(&[&server_id], 1),
        "the service identity"
    );
    let service_uri = uri(SERVICE, "ten_a", &[("service", &service_id)]);

    let mark = stage.mark().await;
    let audience = uri(
        SERVICE_AUDIENCE,
        "ten_a",
        &[("service", &service_id), ("rs", &server_id)],
    );
    let removed = stage
        .applied(
            TRUST_A,
            send("DELETE", &audience, &json!({"expected_revision": 1})),
            StatusCode::OK,
            &service_uri,
            &[
                "audit_chain_head",
                "audit_event",
                "service_identity",
                "service_identity_resource_server",
            ],
            "the audience removal",
        )
        .await;
    assert_eq!(removed, service_object(&[], 2), "the audience removal");
    let audiences = uri(SERVICE_AUDIENCES, "ten_a", &[("service", &service_id)]);
    let added = stage
        .applied(
            TRUST_A,
            send(
                "POST",
                &audiences,
                &json!({"resource_server_id": server_id, "expected_revision": 2}),
            ),
            StatusCode::OK,
            &service_uri,
            &[
                "audit_chain_head",
                "audit_event",
                "service_identity",
                "service_identity_resource_server",
            ],
            "the audience addition",
        )
        .await;
    assert_eq!(
        added,
        service_object(&[&server_id], 3),
        "the audience addition"
    );
    let update = |from, to| {
        event(
            "adm_trust_a",
            "service_identity.update",
            &service_id,
            (Some(from), Some(to)),
            "success",
        )
    };
    assert_eq!(stage.events_after(mark).await, [update(1, 2), update(2, 3)]);

    Provisioned {
        source: source_id,
        server: server_id,
        principal: principal_id,
        service: service_id,
    }
}

/// The routes of the chain's gated objects on `ten_a`'s path.
pub(super) fn bindings_uri() -> String {
    uri(BINDINGS, "ten_a", &[])
}

pub(super) fn binding_uri(binding: &str) -> String {
    uri(BINDING, "ten_a", &[("binding", binding)])
}

pub(super) fn grants_uri() -> String {
    uri(GRANTS, "ten_a", &[])
}

pub(super) fn grant_uri(grant: &str) -> String {
    uri(GRANT, "ten_a", &[("grant", grant)])
}
