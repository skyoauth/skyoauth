//! The routes of the S9b reads (`docs/proposals/operator-cli-remote.md`,
//! "Commands" and "HTTP"; public-api §7.1): each a [`Request`] built from
//! the client's constants and checked [`PathValue`]s, with its 2xx cap.
//!
//! - the operations: `GET /admin/v1/operations` and
//!   `/admin/v1/operations/{operation}` without a tenant, their twins
//!   under `/admin/v1/tenants/{tenant}` with one;
//! - the trust sources, which exist only under a tenant:
//!   `GET /admin/v1/tenants/{tenant}/trust-sources` and
//!   `.../trust-sources/{source}`;
//! - the versions of a keyset (S9b PR 2a), under a tenant too:
//!   `GET /admin/v1/tenants/{tenant}/keysets/{keyset}/versions` and
//!   `.../versions/{version}`;
//! - the instance's egress allowlist (S9b PR 4a), with no tenant:
//!   `GET /admin/v1/egress-allowlist` and `.../egress-allowlist/{entry}`,
//!   and the tenant view of its entries (T11.2), on a tenant's path:
//!   `GET /admin/v1/tenants/{tenant}/egress-allowlist`;
//!   and its writes (S9b PR 4b), crate-internal, each body the client's
//!   own: `POST /admin/v1/egress-allowlist` (a create) and `PATCH
//!   .../egress-allowlist/{entry}` (an enable or a disable);
//! - the instance's operators, their credentials and the role bindings
//!   (S9b PR 5a), with no tenant: `GET /admin/v1/operators` and
//!   `.../operators/{admin}`, `.../operators/{admin}/credentials` and
//!   `.../credentials/{credential}`, `GET /admin/v1/operator-roles` and
//!   `.../operator-roles/{binding}`; and the role binding writes (S9b PR
//!   5b), crate-internal, each body the client's own: `POST
//!   /admin/v1/operator-roles` (a create) and `PATCH
//!   .../operator-roles/{binding}` (an enable or a disable); and the two
//!   narrowings (S9b PR 5c), crate-internal, each body exactly
//!   `{"status":"disabled"}`: `PATCH /admin/v1/operators/{admin}` (an
//!   operator disable) and `PATCH .../operators/{admin}/credentials/
//!   {credential}` (a credential revocation).
//! - the resource servers (S10b-1), with no tenant:
//!   `GET /admin/v1/resource-servers` and `.../resource-servers/{rs}`; and
//!   their writes, crate-internal so that a body is sent only once checked:
//!   `POST /admin/v1/resource-servers` (a create) and `PATCH
//!   .../resource-servers/{rs}` (an update, and the short disable).
//! - the tenant assignments of a resource server (S10b-2):
//!   `GET /admin/v1/resource-servers/{rs}/tenant-assignments` and
//!   `.../tenant-assignments/{assignment}`; and their writes,
//!   crate-internal as well: `POST .../tenant-assignments` (a create) and
//!   `PATCH .../tenant-assignments/{assignment}` (an update, and the short
//!   disable).
//! - the actions of a resource server (S10b-3):
//!   `GET /admin/v1/resource-servers/{rs}/actions` and
//!   `.../actions/{action}`; and their writes, crate-internal as well:
//!   `POST .../actions` (a create) and `PATCH .../actions/{action}` (an
//!   update, a full replace: the service has no short disable of an
//!   action).
//! - the checker identities of a resource server (S10b-4):
//!   `GET /admin/v1/resource-servers/{rs}/checker-identities` and
//!   `.../checker-identities/{checker}`; and their writes, crate-internal,
//!   each body the client's own: `POST .../checker-identities` (a create),
//!   `PATCH .../checker-identities/{checker}` (an update, a full body: the
//!   service has no short disable of a checker), `POST .../{checker}/
//!   tenants` (a tenant add) and `DELETE .../{checker}/tenants/{tenant}`
//!   (a tenant removal, its revision in its body).
//! - the instance's tenants (S10b-5): `GET /admin/v1/tenants` and
//!   `.../tenants/{tenant}`; and their writes, crate-internal, each body
//!   the client's own: `POST /admin/v1/tenants` (a create) and `PATCH
//!   .../tenants/{tenant}` (an update, a full replace, and the short
//!   disable).
//! - the workload and service principals of a tenant (S10b-6):
//!   `GET /admin/v1/tenants/{tenant}/principals` and
//!   `.../principals/{principal}`; and their writes, crate-internal, each
//!   body the client's own: `POST .../principals` (the create of a workload
//!   principal) and `PATCH .../principals/{principal}` (an update, a full
//!   replace, and the short disable).
//! - the service identities of a tenant (S10b-7):
//!   `GET /admin/v1/tenants/{tenant}/services` and `.../services/{service}`;
//!   and their writes, crate-internal: `POST .../services` (a create, with
//!   its service principal), `PATCH .../services/{service}` (an update, a
//!   full replace, and the short disable), `POST .../{service}/audiences`
//!   (an audience add, its body the client's own) and `DELETE
//!   .../{service}/audiences/{rs}` (an audience removal, its revision in its
//!   body).
//! - the principal bindings of a tenant (S10b-8):
//!   `GET /admin/v1/tenants/{tenant}/bindings` and `.../bindings/{binding}`;
//!   and their writes, crate-internal: `POST .../bindings` (a create),
//!   `PATCH .../bindings/{binding}` (an update, a full replace, and the
//!   short disable) and `DELETE .../bindings/{binding}` (a delete, its
//!   revision and acknowledgement in its body, the client's own).
//! - the service grants of a tenant (S10b-9): `GET
//!   /admin/v1/tenants/{tenant}/grants` and `.../grants/{grant}`; and their
//!   writes (S10b-10), crate-internal: `POST .../grants` (a create),
//!   `PATCH .../grants/{grant}` (an update, a full replace, and the short
//!   disable), `DELETE .../grants/{grant}` (a delete), `POST
//!   .../{grant}/bindings` and `.../{grant}/audiences` (a list addition,
//!   its body the client's own) and `DELETE .../{grant}/bindings/{binding}`
//!   and `.../{grant}/audiences/{rs}` (a list removal, its revision in its
//!   body).
//! - the trust keysets of a tenant, the parents of their versions:
//!   `GET /admin/v1/tenants/{tenant}/keysets` and `.../keysets/{keyset}`;
//!   and their writes, crate-internal, each body the client's own: `POST
//!   .../keysets` (a create) and `PATCH .../keysets/{keyset}` (an update, a
//!   full replace: the service has no short disable of a keyset).
//! - the instance's issuer keys, with no tenant: `GET
//!   /admin/v1/issuer-keys` and `.../issuer-keys/{kid}`; and their writes,
//!   crate-internal, each body the client's own: `POST
//!   /admin/v1/issuer-keys` (an enrollment) and `PATCH
//!   .../issuer-keys/{kid}` (a promotion, a retirement or a disable).
//!
//! - the decisions on a pending operation (S9b PR 1b-a), crate-internal so
//!   that one is sent only after its review: `POST .../operations/
//!   {operation}/approve`, `.../cancel` and `.../reject`, instance and
//!   tenant.
//! - the trust source writes (S9b PR 1b-b), crate-internal so that a body
//!   is sent only once checked: `POST .../trust-sources` (a create),
//!   `PATCH .../trust-sources/{source}` (an update, and the short
//!   disable).
//! - the keyset version writes (S9b PR 2b), crate-internal as well:
//!   `POST .../keysets/{keyset}/versions` (a create) and
//!   `PATCH .../versions/{version}` (an enable or a disable, its body the
//!   client's own).
//! - the instance security policy (S9b PR 3), a single row with no ID:
//!   `GET /admin/v1/instance-security-policy`, and the toggle of its second
//!   approver, crate-internal: a `PATCH` to the same path, its body the
//!   client's own.
//!
//! A list sends no `limit` (the lead's ruling of 2026-12-17: the server's
//! default page): its query is `after=<cursor>` when a cursor is given,
//! else none. Its page is at most [`MAX_PAGE_BODY_BYTES`], a single object
//! at most [`MAX_OBJECT_BODY_BYTES`], a write's answer at most
//! [`MAX_WRITE_BODY_BYTES`].

use super::{
    config::{ExpectedRevision, PathValue, RequestDigest},
    http::{MAX_OBJECT_BODY_BYTES, MAX_PAGE_BODY_BYTES, MAX_WRITE_BODY_BYTES, Request, Segment},
};

const TENANTS: &str = "tenants";
const OPERATIONS: &str = "operations";
const TRUST_SOURCES: &str = "trust-sources";
const KEYSETS: &str = "keysets";
const VERSIONS: &str = "versions";
const APPROVE: &str = "approve";
const CANCEL: &str = "cancel";
const REJECT: &str = "reject";
const INSTANCE_SECURITY_POLICY: &str = "instance-security-policy";
const EGRESS_ALLOWLIST: &str = "egress-allowlist";
const OPERATORS: &str = "operators";
const CREDENTIALS: &str = "credentials";
const OPERATOR_ROLES: &str = "operator-roles";
const RESOURCE_SERVERS: &str = "resource-servers";
const TENANT_ASSIGNMENTS: &str = "tenant-assignments";
const ACTIONS: &str = "actions";
const CHECKER_IDENTITIES: &str = "checker-identities";
const PRINCIPALS: &str = "principals";
const SERVICES: &str = "services";
const AUDIENCES: &str = "audiences";
const BINDINGS: &str = "bindings";
const GRANTS: &str = "grants";
const ISSUER_KEYS: &str = "issuer-keys";
/// The cursor's query parameter, the one a list sends.
const AFTER: &str = "after";

impl Request {
    /// One page of the open operations: the instance's without `tenant`,
    /// the tenant's with it; after the cursor `after`, if given.
    #[must_use]
    pub fn operations_list(tenant: Option<&PathValue>, after: Option<&PathValue>) -> Self {
        let mut segments = scope(tenant);
        segments.push(Segment::Fixed(OPERATIONS));
        Self::get(&segments, &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// One operation: the instance's without `tenant`, the tenant's with
    /// it.
    #[must_use]
    pub fn operation(tenant: Option<&PathValue>, operation: &PathValue) -> Self {
        let mut segments = scope(tenant);
        segments.extend([Segment::Fixed(OPERATIONS), Segment::Value(operation)]);
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the trust sources of `tenant`, after the cursor
    /// `after`, if given.
    #[must_use]
    pub fn trust_sources_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        let mut segments = scope(Some(tenant));
        segments.push(Segment::Fixed(TRUST_SOURCES));
        Self::get(&segments, &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// One trust source of `tenant`.
    #[must_use]
    pub fn trust_source(tenant: &PathValue, source: &PathValue) -> Self {
        let mut segments = scope(Some(tenant));
        segments.extend([Segment::Fixed(TRUST_SOURCES), Segment::Value(source)]);
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the versions of the keyset `keyset` of `tenant`, after
    /// the cursor `after`, if given.
    #[must_use]
    pub fn keyset_versions_list(
        tenant: &PathValue,
        keyset: &PathValue,
        after: Option<&PathValue>,
    ) -> Self {
        Self::get(
            &versions(tenant, keyset),
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// The version `version` of the keyset `keyset` of `tenant`.
    #[must_use]
    pub fn keyset_version(tenant: &PathValue, keyset: &PathValue, version: &PathValue) -> Self {
        let mut segments = versions(tenant, keyset);
        segments.push(Segment::Value(version));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the instance's egress allowlist entries, after the
    /// cursor `after`, if given.
    #[must_use]
    pub fn egress_allowlist_list(after: Option<&PathValue>) -> Self {
        Self::get(
            &[Segment::Fixed(EGRESS_ALLOWLIST)],
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// One page of the tenant view of the instance's egress allowlist on
    /// the path of `tenant`, after the cursor `after`, if given.
    #[must_use]
    pub fn tenant_egress_allowlist_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        let mut segments = scope(Some(tenant));
        segments.push(Segment::Fixed(EGRESS_ALLOWLIST));
        Self::get(&segments, &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The egress allowlist entry `entry`.
    #[must_use]
    pub fn egress_allowlist_entry(entry: &PathValue) -> Self {
        Self::get(
            &[Segment::Fixed(EGRESS_ALLOWLIST), Segment::Value(entry)],
            &[],
            MAX_OBJECT_BODY_BYTES,
        )
    }

    /// One page of the instance's operators, after the cursor `after`, if
    /// given.
    #[must_use]
    pub fn operators_list(after: Option<&PathValue>) -> Self {
        Self::get(
            &[Segment::Fixed(OPERATORS)],
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// The operator `operator`.
    #[must_use]
    pub fn operator(operator: &PathValue) -> Self {
        Self::get(
            &[Segment::Fixed(OPERATORS), Segment::Value(operator)],
            &[],
            MAX_OBJECT_BODY_BYTES,
        )
    }

    /// One page of the credentials of the operator `operator`, after the
    /// cursor `after`, if given.
    #[must_use]
    pub fn credentials_list(operator: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&credentials(operator), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The credential `credential` of the operator `operator`.
    #[must_use]
    pub fn credential(operator: &PathValue, credential: &PathValue) -> Self {
        let mut segments = credentials(operator);
        segments.push(Segment::Value(credential));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the role bindings, after the cursor `after`, if given.
    #[must_use]
    pub fn operator_roles_list(after: Option<&PathValue>) -> Self {
        Self::get(
            &[Segment::Fixed(OPERATOR_ROLES)],
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// The role binding `binding`.
    #[must_use]
    pub fn operator_role(binding: &PathValue) -> Self {
        Self::get(
            &[Segment::Fixed(OPERATOR_ROLES), Segment::Value(binding)],
            &[],
            MAX_OBJECT_BODY_BYTES,
        )
    }

    /// One page of the resource servers, after the cursor `after`, if
    /// given.
    #[must_use]
    pub fn resource_servers_list(after: Option<&PathValue>) -> Self {
        Self::get(
            &[Segment::Fixed(RESOURCE_SERVERS)],
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// The resource server `server`.
    #[must_use]
    pub fn resource_server(server: &PathValue) -> Self {
        Self::get(
            &[Segment::Fixed(RESOURCE_SERVERS), Segment::Value(server)],
            &[],
            MAX_OBJECT_BODY_BYTES,
        )
    }

    /// One page of the tenant assignments of the resource server `server`,
    /// after the cursor `after`, if given.
    #[must_use]
    pub fn tenant_assignments_list(server: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(
            &tenant_assignments(server),
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// The tenant assignment `assignment` of the resource server `server`.
    #[must_use]
    pub fn tenant_assignment(server: &PathValue, assignment: &PathValue) -> Self {
        let mut segments = tenant_assignments(server);
        segments.push(Segment::Value(assignment));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the actions of the resource server `server`, after the
    /// cursor `after`, if given.
    #[must_use]
    pub fn actions_list(server: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&actions(server), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The action `action` of the resource server `server`.
    #[must_use]
    pub fn action(server: &PathValue, action: &PathValue) -> Self {
        let mut segments = actions(server);
        segments.push(Segment::Value(action));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the checker identities of the resource server `server`,
    /// after the cursor `after`, if given.
    #[must_use]
    pub fn checkers_list(server: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&checkers(server), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The checker identity `checker` of the resource server `server`.
    #[must_use]
    pub fn checker(server: &PathValue, checker: &PathValue) -> Self {
        let mut segments = checkers(server);
        segments.push(Segment::Value(checker));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the instance's tenants, after the cursor `after`, if
    /// given.
    #[must_use]
    pub fn tenants_list(after: Option<&PathValue>) -> Self {
        Self::get(
            &[Segment::Fixed(TENANTS)],
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// The tenant `tenant`.
    #[must_use]
    pub fn tenant(tenant: &PathValue) -> Self {
        Self::get(&scope(Some(tenant)), &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the workload and service principals of `tenant`, after
    /// the cursor `after`, if given.
    #[must_use]
    pub fn principals_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&principals(tenant), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The principal `principal` of `tenant`.
    #[must_use]
    pub fn principal(tenant: &PathValue, principal: &PathValue) -> Self {
        let mut segments = principals(tenant);
        segments.push(Segment::Value(principal));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the service identities of `tenant`, after the cursor
    /// `after`, if given.
    #[must_use]
    pub fn services_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&services(tenant), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The service identity `service` of `tenant`.
    #[must_use]
    pub fn service(tenant: &PathValue, service: &PathValue) -> Self {
        let mut segments = services(tenant);
        segments.push(Segment::Value(service));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the principal bindings of `tenant`, after the cursor
    /// `after`, if given.
    #[must_use]
    pub fn bindings_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&bindings(tenant), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The principal binding `binding` of `tenant`.
    #[must_use]
    pub fn binding(tenant: &PathValue, binding: &PathValue) -> Self {
        let mut segments = bindings(tenant);
        segments.push(Segment::Value(binding));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the service grants of `tenant`, after the cursor
    /// `after`, if given.
    #[must_use]
    pub fn grants_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&grants(tenant), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The service grant `grant` of `tenant`.
    #[must_use]
    pub fn grant(tenant: &PathValue, grant: &PathValue) -> Self {
        let mut segments = grants(tenant);
        segments.push(Segment::Value(grant));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the trust keysets of `tenant`, after the cursor `after`,
    /// if given.
    #[must_use]
    pub fn keysets_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        Self::get(&keysets(tenant), &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// The trust keyset `keyset` of `tenant`.
    #[must_use]
    pub fn keyset(tenant: &PathValue, keyset: &PathValue) -> Self {
        let mut segments = keysets(tenant);
        segments.push(Segment::Value(keyset));
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the instance's issuer keys, after the cursor `after`, if
    /// given.
    #[must_use]
    pub fn issuer_keys_list(after: Option<&PathValue>) -> Self {
        Self::get(
            &[Segment::Fixed(ISSUER_KEYS)],
            &cursor(after),
            MAX_PAGE_BODY_BYTES,
        )
    }

    /// The issuer key `kid`.
    #[must_use]
    pub fn issuer_key(kid: &PathValue) -> Self {
        Self::get(
            &[Segment::Fixed(ISSUER_KEYS), Segment::Value(kid)],
            &[],
            MAX_OBJECT_BODY_BYTES,
        )
    }

    /// The enrollment of an issuer key: `POST /admin/v1/issuer-keys` with
    /// `body`, the client's own
    /// ([`IssuerKeyWrite::enroll`](super::IssuerKeyWrite::enroll)).
    pub(crate) fn issuer_key_enroll(body: Vec<u8>) -> Self {
        Self::post(&[Segment::Fixed(ISSUER_KEYS)], body, MAX_WRITE_BODY_BYTES)
    }

    /// A change of the issuer key `kid`'s state (a promotion, a retirement
    /// or a disable): `PATCH /admin/v1/issuer-keys/{kid}` with `body`, the
    /// client's own ([`IssuerKeyWrite::promote`](super::IssuerKeyWrite::promote)
    /// and its siblings).
    pub(crate) fn issuer_key_patch(kid: &PathValue, body: Vec<u8>) -> Self {
        Self::patch(
            &[Segment::Fixed(ISSUER_KEYS), Segment::Value(kid)],
            body,
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The approve of the pending operation `operation` (the instance's
    /// without `tenant`, the tenant's with it): its body exactly
    /// `{"request_digest":"<digest>","expected_revision":<N>}`, the digest
    /// and the integer written as given (neither needs an escape), and no
    /// other member: never `acknowledge_widening` (public-api §7.1, the
    /// approve rows).
    pub(crate) fn approve(
        tenant: Option<&PathValue>,
        operation: &PathValue,
        request_digest: &RequestDigest,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = format!(
            "{{\"request_digest\":\"{}\",\"expected_revision\":{}}}",
            request_digest.as_str(),
            expected_revision.get()
        );
        Self::decision(tenant, operation, APPROVE, body.into_bytes())
    }

    /// The cancel of the pending operation `operation`: its body exactly
    /// `{}`.
    pub(crate) fn cancel(tenant: Option<&PathValue>, operation: &PathValue) -> Self {
        Self::decision(tenant, operation, CANCEL, b"{}".to_vec())
    }

    /// The reject of the pending operation `operation`: its body exactly
    /// `{}`.
    pub(crate) fn reject(tenant: Option<&PathValue>, operation: &PathValue) -> Self {
        Self::decision(tenant, operation, REJECT, b"{}".to_vec())
    }

    /// The create of a trust source of `tenant`:
    /// `POST /admin/v1/tenants/{tenant}/trust-sources` with `body`, the
    /// `--body` file as [`create_body`](super::body::create_body) made it.
    pub(crate) fn trust_source_create(tenant: &PathValue, body: Vec<u8>) -> Self {
        let mut segments = scope(Some(tenant));
        segments.push(Segment::Fixed(TRUST_SOURCES));
        Self::post(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the trust source `source` of `tenant`:
    /// `PATCH /admin/v1/tenants/{tenant}/trust-sources/{source}` with
    /// `body`, as for a create.
    pub(crate) fn trust_source_update(
        tenant: &PathValue,
        source: &PathValue,
        body: Vec<u8>,
    ) -> Self {
        let mut segments = scope(Some(tenant));
        segments.extend([Segment::Fixed(TRUST_SOURCES), Segment::Value(source)]);
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The short disable of the trust source `source` of `tenant` (public-api
    /// API-157's exception): the update's `PATCH` with exactly
    /// `{"status":"disabled","expected_revision":<N>}`, no other member
    /// (one more would make it a full replace).
    pub(crate) fn trust_source_disable(
        tenant: &PathValue,
        source: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = format!(
            "{{\"status\":\"disabled\",\"expected_revision\":{}}}",
            expected_revision.get()
        );
        Self::trust_source_update(tenant, source, body.into_bytes())
    }

    /// The create of a version of the keyset `keyset` of `tenant`:
    /// `POST /admin/v1/tenants/{tenant}/keysets/{keyset}/versions` with
    /// `body`, the `--body` file as
    /// [`keyset_body`](super::body::keyset_body) made it.
    pub(crate) fn keyset_version_create(
        tenant: &PathValue,
        keyset: &PathValue,
        body: Vec<u8>,
    ) -> Self {
        Self::post(&versions(tenant, keyset), body, MAX_WRITE_BODY_BYTES)
    }

    /// The enable (`enabled`) or the disable of the version `version` of
    /// the keyset `keyset` of `tenant`:
    /// `PATCH /admin/v1/tenants/{tenant}/keysets/{keyset}/versions/{version}`
    /// with exactly `{"status":"enabled"|"disabled","expected_revision":N}`,
    /// `,"acknowledge_widening":true` before its `}` for
    /// `acknowledge_widening` (the caller never gives it to a disable). At
    /// most 89 bytes, far under the route's 64 KiB.
    pub(crate) fn keyset_version_patch(
        tenant: &PathValue,
        keyset: &PathValue,
        version: &PathValue,
        enabled: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        let body = status_body(enabled, expected_revision, acknowledge_widening);
        let mut segments = versions(tenant, keyset);
        segments.push(Segment::Value(version));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The create of an egress allowlist entry:
    /// `POST /admin/v1/egress-allowlist` with `body`, the client's own
    /// ([`EgressWrite::create`](super::EgressWrite::create)).
    pub(crate) fn egress_allowlist_create(body: Vec<u8>) -> Self {
        Self::post(
            &[Segment::Fixed(EGRESS_ALLOWLIST)],
            body,
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The enable (`enabled`) or the disable of the egress allowlist entry
    /// `entry`: `PATCH /admin/v1/egress-allowlist/{entry}` with exactly
    /// the keyset version enable's or disable's body
    /// ([`Self::keyset_version_patch`]), `acknowledge_widening` never given
    /// to a disable by the caller.
    pub(crate) fn egress_allowlist_patch(
        entry: &PathValue,
        enabled: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self::patch(
            &[Segment::Fixed(EGRESS_ALLOWLIST), Segment::Value(entry)],
            status_body(enabled, expected_revision, acknowledge_widening),
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The create of a role binding: `POST /admin/v1/operator-roles` with
    /// `body`, the client's own
    /// ([`RoleWrite::create`](super::RoleWrite::create)).
    pub(crate) fn operator_role_create(body: Vec<u8>) -> Self {
        Self::post(
            &[Segment::Fixed(OPERATOR_ROLES)],
            body,
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The enable (`enabled`) or the disable of the role binding `binding`:
    /// `PATCH /admin/v1/operator-roles/{binding}` with exactly the keyset
    /// version enable's or disable's body ([`Self::keyset_version_patch`]),
    /// `acknowledge_widening` never given to a disable by the caller.
    pub(crate) fn operator_role_patch(
        binding: &PathValue,
        enabled: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self::patch(
            &[Segment::Fixed(OPERATOR_ROLES), Segment::Value(binding)],
            status_body(enabled, expected_revision, acknowledge_widening),
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The disable of the operator `operator`: `PATCH
    /// /admin/v1/operators/{admin}` with exactly [`DISABLED_BODY`].
    pub(crate) fn operator_disable(operator: &PathValue) -> Self {
        Self::patch(
            &[Segment::Fixed(OPERATORS), Segment::Value(operator)],
            DISABLED_BODY.to_vec(),
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The revocation of the credential `credential` of the operator
    /// `operator`: `PATCH /admin/v1/operators/{admin}/credentials/
    /// {credential}` with exactly [`DISABLED_BODY`].
    pub(crate) fn credential_revoke(operator: &PathValue, credential: &PathValue) -> Self {
        let mut segments = credentials(operator);
        segments.push(Segment::Value(credential));
        Self::patch(&segments, DISABLED_BODY.to_vec(), MAX_WRITE_BODY_BYTES)
    }

    /// An enrollment: `POST /admin/v1/operators` with `body`, the client's
    /// own ([`EnrollWrite::enroll`](super::EnrollWrite::enroll)).
    pub(crate) fn operator_enroll(body: Vec<u8>) -> Self {
        Self::post(&[Segment::Fixed(OPERATORS)], body, MAX_WRITE_BODY_BYTES)
    }

    /// A credential add of the operator `operator`: `POST
    /// /admin/v1/operators/{admin}/credentials` with `body`, the client's
    /// own ([`EnrollWrite::add`](super::EnrollWrite::add)).
    pub(crate) fn credential_add(operator: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&credentials(operator), body, MAX_WRITE_BODY_BYTES)
    }

    /// The create of a resource server: `POST /admin/v1/resource-servers`
    /// with `body`, the `--body` file as
    /// [`server_create_body`](super::body::server_create_body) made it.
    pub(crate) fn resource_server_create(body: Vec<u8>) -> Self {
        Self::post(
            &[Segment::Fixed(RESOURCE_SERVERS)],
            body,
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The update of the resource server `server`:
    /// `PATCH /admin/v1/resource-servers/{rs}` with `body`, as for a create
    /// ([`server_update_body`](super::body::server_update_body)).
    pub(crate) fn resource_server_update(server: &PathValue, body: Vec<u8>) -> Self {
        Self::patch(
            &[Segment::Fixed(RESOURCE_SERVERS), Segment::Value(server)],
            body,
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The short disable of the resource server `server` (public-api
    /// API-157's exception, served since S10a-1): the update's `PATCH` with
    /// exactly `{"status":"disabled","expected_revision":<N>}`, never
    /// acknowledged (the keyset version disable's body,
    /// [`Self::keyset_version_patch`]).
    pub(crate) fn resource_server_disable(
        server: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self::resource_server_update(server, status_body(false, expected_revision, false))
    }

    /// The create of a tenant assignment of the resource server `server`:
    /// `POST /admin/v1/resource-servers/{rs}/tenant-assignments` with
    /// `body`, the `--body` file as
    /// [`assignment_create_body`](super::body::assignment_create_body) made
    /// it.
    pub(crate) fn tenant_assignment_create(server: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&tenant_assignments(server), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the tenant assignment `assignment` of the resource
    /// server `server`: `PATCH .../tenant-assignments/{assignment}` with
    /// `body`, as for a create
    /// ([`assignment_update_body`](super::body::assignment_update_body)).
    pub(crate) fn tenant_assignment_update(
        server: &PathValue,
        assignment: &PathValue,
        body: Vec<u8>,
    ) -> Self {
        let mut segments = tenant_assignments(server);
        segments.push(Segment::Value(assignment));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The short disable of the tenant assignment `assignment` of the
    /// resource server `server` (served since S10a-2): the update's `PATCH`
    /// with exactly `{"status":"disabled","expected_revision":<N>}`, as a
    /// resource server's ([`Self::resource_server_disable`]).
    pub(crate) fn tenant_assignment_disable(
        server: &PathValue,
        assignment: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self::tenant_assignment_update(
            server,
            assignment,
            status_body(false, expected_revision, false),
        )
    }

    /// The create of an action of the resource server `server`:
    /// `POST /admin/v1/resource-servers/{rs}/actions` with `body`, the
    /// `--body` file as
    /// [`action_create_body`](super::body::action_create_body) made it.
    pub(crate) fn action_create(server: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&actions(server), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the action `action` of the resource server `server`:
    /// `PATCH .../actions/{action}` with `body`, as for a create
    /// ([`action_update_body`](super::body::action_update_body)). The
    /// service takes no short disable of an action (S10a-3): a disable is
    /// this full replace with `status` `disabled`.
    pub(crate) fn action_update(server: &PathValue, action: &PathValue, body: Vec<u8>) -> Self {
        let mut segments = actions(server);
        segments.push(Segment::Value(action));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The create of a checker identity of the resource server `server`:
    /// `POST /admin/v1/resource-servers/{rs}/checker-identities` with
    /// `body`, the client's own
    /// ([`CheckerWrite::create`](super::CheckerWrite::create)).
    pub(crate) fn checker_create(server: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&checkers(server), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the checker identity `checker` of the resource server
    /// `server`: `PATCH .../checker-identities/{checker}` with `body`, the
    /// client's own ([`CheckerWrite::update`](super::CheckerWrite::update)).
    /// The service takes no short disable of a checker (S10a-4): a disable
    /// is this full body with `status` `disabled`.
    pub(crate) fn checker_update(server: &PathValue, checker: &PathValue, body: Vec<u8>) -> Self {
        let mut segments = checkers(server);
        segments.push(Segment::Value(checker));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The add of the tenant `tenant` to the checker identity `checker` of
    /// the resource server `server`: `POST .../checker-identities/
    /// {checker}/tenants` with exactly
    /// `{"tenant_id":"<tenant>","expected_revision":N}` (the tenant ID, a
    /// path value, needs no escape).
    pub(crate) fn checker_tenant_add(
        server: &PathValue,
        checker: &PathValue,
        tenant: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = format!(
            "{{\"tenant_id\":\"{}\",\"expected_revision\":{}}}",
            tenant.as_str(),
            expected_revision.get()
        );
        Self::post(
            &checker_tenants(server, checker),
            body.into_bytes(),
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The removal of the tenant `tenant` from the checker identity
    /// `checker` of the resource server `server`: `DELETE
    /// .../checker-identities/{checker}/tenants/{tenant}` with exactly
    /// `{"expected_revision":N}` (OQ-WR-8: the revision travels in the
    /// body, as every other write's does).
    pub(crate) fn checker_tenant_remove(
        server: &PathValue,
        checker: &PathValue,
        tenant: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = format!("{{\"expected_revision\":{}}}", expected_revision.get());
        let mut segments = checker_tenants(server, checker);
        segments.push(Segment::Value(tenant));
        Self::delete(&segments, body.into_bytes(), MAX_WRITE_BODY_BYTES)
    }

    /// The create of a tenant: `POST /admin/v1/tenants` with `body`, the
    /// client's own ([`TenantWrite::create`](super::TenantWrite::create)).
    pub(crate) fn tenant_create(body: Vec<u8>) -> Self {
        Self::post(&[Segment::Fixed(TENANTS)], body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the tenant `tenant`: `PATCH /admin/v1/tenants/
    /// {tenant}` with `body`, the client's own
    /// ([`TenantWrite::update`](super::TenantWrite::update)).
    pub(crate) fn tenant_update(tenant: &PathValue, body: Vec<u8>) -> Self {
        Self::patch(&scope(Some(tenant)), body, MAX_WRITE_BODY_BYTES)
    }

    /// The short disable of the tenant `tenant` (served since S10a-6): the
    /// update's `PATCH` with exactly
    /// `{"status":"disabled","expected_revision":<N>}`, as a resource
    /// server's ([`Self::resource_server_disable`]).
    pub(crate) fn tenant_disable(tenant: &PathValue, expected_revision: ExpectedRevision) -> Self {
        Self::tenant_update(tenant, status_body(false, expected_revision, false))
    }

    /// The create of a workload principal of `tenant`:
    /// `POST /admin/v1/tenants/{tenant}/principals` with `body`, the
    /// client's own ([`PrincipalWrite::create`](super::PrincipalWrite::create)).
    pub(crate) fn principal_create(tenant: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&principals(tenant), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the principal `principal` of `tenant`:
    /// `PATCH /admin/v1/tenants/{tenant}/principals/{principal}` with
    /// `body`, the client's own
    /// ([`PrincipalWrite::update`](super::PrincipalWrite::update)).
    pub(crate) fn principal_update(
        tenant: &PathValue,
        principal: &PathValue,
        body: Vec<u8>,
    ) -> Self {
        let mut segments = principals(tenant);
        segments.push(Segment::Value(principal));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The short disable of the principal `principal` of `tenant`: the
    /// update's `PATCH` with exactly
    /// `{"status":"disabled","expected_revision":<N>}`, as a tenant's
    /// ([`Self::tenant_disable`]).
    pub(crate) fn principal_disable(
        tenant: &PathValue,
        principal: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = status_body(false, expected_revision, false);
        Self::principal_update(tenant, principal, body)
    }

    /// The create of a trust keyset of `tenant`:
    /// `POST /admin/v1/tenants/{tenant}/keysets` with `body`, the client's
    /// own ([`KeysetParentWrite::create`](super::KeysetParentWrite::create)).
    pub(crate) fn keyset_create(tenant: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&keysets(tenant), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the trust keyset `keyset` of `tenant`:
    /// `PATCH /admin/v1/tenants/{tenant}/keysets/{keyset}` with `body`, the
    /// client's own
    /// ([`KeysetParentWrite::update`](super::KeysetParentWrite::update)).
    pub(crate) fn keyset_update(tenant: &PathValue, keyset: &PathValue, body: Vec<u8>) -> Self {
        let mut segments = keysets(tenant);
        segments.push(Segment::Value(keyset));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The create of a service principal and its service identity of
    /// `tenant`: `POST /admin/v1/tenants/{tenant}/services` with `body`, the
    /// `--body` file as checked ([`ServiceWrite::create`](super::ServiceWrite::create)).
    pub(crate) fn service_create(tenant: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&services(tenant), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the service identity `service` of `tenant`:
    /// `PATCH /admin/v1/tenants/{tenant}/services/{service}` with `body`
    /// ([`ServiceWrite::update`](super::ServiceWrite::update)).
    pub(crate) fn service_update(tenant: &PathValue, service: &PathValue, body: Vec<u8>) -> Self {
        let mut segments = services(tenant);
        segments.push(Segment::Value(service));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The short disable of the service identity `service` of `tenant`: the
    /// update's `PATCH` with exactly
    /// `{"status":"disabled","expected_revision":<N>}`, as a principal's
    /// ([`Self::principal_disable`]).
    pub(crate) fn service_disable(
        tenant: &PathValue,
        service: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = status_body(false, expected_revision, false);
        Self::service_update(tenant, service, body)
    }

    /// The add of the audience `server` to the service identity `service`
    /// of `tenant`: `POST .../services/{service}/audiences` with exactly
    /// `{"resource_server_id":"<rs>","expected_revision":N}` (the resource
    /// server's ID, a path value, needs no escape).
    pub(crate) fn service_audience_add(
        tenant: &PathValue,
        service: &PathValue,
        server: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = format!(
            "{{\"resource_server_id\":\"{}\",\"expected_revision\":{}}}",
            server.as_str(),
            expected_revision.get()
        );
        Self::post(
            &service_audiences(tenant, service),
            body.into_bytes(),
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The removal of the audience `server` from the service identity
    /// `service` of `tenant`: `DELETE .../services/{service}/audiences/{rs}`
    /// with exactly `{"expected_revision":N}`, as a checker's tenant removal
    /// ([`Self::checker_tenant_remove`]).
    pub(crate) fn service_audience_remove(
        tenant: &PathValue,
        service: &PathValue,
        server: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = format!("{{\"expected_revision\":{}}}", expected_revision.get());
        let mut segments = service_audiences(tenant, service);
        segments.push(Segment::Value(server));
        Self::delete(&segments, body.into_bytes(), MAX_WRITE_BODY_BYTES)
    }

    /// The create of a principal binding of `tenant`:
    /// `POST /admin/v1/tenants/{tenant}/bindings` with `body`, the `--body`
    /// file as checked ([`BindingWrite::create`](super::BindingWrite::create)).
    pub(crate) fn binding_create(tenant: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&bindings(tenant), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the principal binding `binding` of `tenant`:
    /// `PATCH /admin/v1/tenants/{tenant}/bindings/{binding}` with `body`
    /// ([`BindingWrite::update`](super::BindingWrite::update)).
    pub(crate) fn binding_update(tenant: &PathValue, binding: &PathValue, body: Vec<u8>) -> Self {
        let mut segments = bindings(tenant);
        segments.push(Segment::Value(binding));
        Self::patch(&segments, body, MAX_WRITE_BODY_BYTES)
    }

    /// The short disable of the principal binding `binding` of `tenant`:
    /// the update's `PATCH` with exactly
    /// `{"status":"disabled","expected_revision":<N>}`, as a principal's
    /// ([`Self::principal_disable`]).
    pub(crate) fn binding_disable(
        tenant: &PathValue,
        binding: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = status_body(false, expected_revision, false);
        Self::binding_update(tenant, binding, body)
    }

    /// The delete of the principal binding `binding` of `tenant`:
    /// `DELETE .../bindings/{binding}` with exactly
    /// `{"expected_revision":N}`, `,"acknowledge_widening":true` before its
    /// `}` for `acknowledge_widening`.
    pub(crate) fn binding_delete(
        tenant: &PathValue,
        binding: &PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        let acknowledgement = if acknowledge_widening {
            ",\"acknowledge_widening\":true"
        } else {
            ""
        };
        let body = format!(
            "{{\"expected_revision\":{}{acknowledgement}}}",
            expected_revision.get()
        );
        let mut segments = bindings(tenant);
        segments.push(Segment::Value(binding));
        Self::delete(&segments, body.into_bytes(), MAX_WRITE_BODY_BYTES)
    }

    /// The create of a service grant of `tenant`:
    /// `POST /admin/v1/tenants/{tenant}/grants` with `body`, the `--body`
    /// file as checked ([`GrantWrite::create`](super::GrantWrite::create)).
    pub(crate) fn grant_create(tenant: &PathValue, body: Vec<u8>) -> Self {
        Self::post(&grants(tenant), body, MAX_WRITE_BODY_BYTES)
    }

    /// The update of the service grant `grant` of `tenant`:
    /// `PATCH /admin/v1/tenants/{tenant}/grants/{grant}` with `body`
    /// ([`GrantWrite::update`](super::GrantWrite::update)).
    pub(crate) fn grant_update(tenant: &PathValue, grant: &PathValue, body: Vec<u8>) -> Self {
        Self::patch(&grant_path(tenant, grant), body, MAX_WRITE_BODY_BYTES)
    }

    /// The short disable of the service grant `grant` of `tenant`: the
    /// update's `PATCH` with exactly
    /// `{"status":"disabled","expected_revision":<N>}`, as a binding's
    /// ([`Self::binding_disable`]).
    pub(crate) fn grant_disable(
        tenant: &PathValue,
        grant: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = status_body(false, expected_revision, false);
        Self::grant_update(tenant, grant, body)
    }

    /// The delete of the service grant `grant` of `tenant`:
    /// `DELETE .../grants/{grant}` with exactly `{"expected_revision":N}`,
    /// `,"acknowledge_widening":true` before its `}` for
    /// `acknowledge_widening`, as a binding's ([`Self::binding_delete`]).
    pub(crate) fn grant_delete(
        tenant: &PathValue,
        grant: &PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        let body = format!(
            "{{\"expected_revision\":{}{}}}",
            expected_revision.get(),
            acknowledgement(acknowledge_widening)
        );
        Self::delete(
            &grant_path(tenant, grant),
            body.into_bytes(),
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// The add of the binding `binding` (with `"binding_id"`) or of the
    /// resource server `binding` (with `"resource_server_id"`) to the list
    /// `list` (`bindings` or `audiences`) of the service grant `grant` of
    /// `tenant`: `POST .../grants/{grant}/{list}` with exactly
    /// `{"<member>":"<id>","expected_revision":N}`,
    /// `,"acknowledge_widening":true` before its `}` for
    /// `acknowledge_widening` (the ID, a path value, needs no escape).
    fn grant_list_add(
        (tenant, grant): (&PathValue, &PathValue),
        (list, member): (&'static str, &str),
        id: &PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        let body = format!(
            "{{\"{member}\":\"{}\",\"expected_revision\":{}{}}}",
            id.as_str(),
            expected_revision.get(),
            acknowledgement(acknowledge_widening)
        );
        let mut segments = grant_path(tenant, grant);
        segments.push(Segment::Fixed(list));
        Self::post(&segments, body.into_bytes(), MAX_WRITE_BODY_BYTES)
    }

    /// The removal of `id` from the list `list` of the service grant
    /// `grant` of `tenant`: `DELETE .../grants/{grant}/{list}/{id}` with
    /// exactly `{"expected_revision":N}`, as a service's audience removal
    /// ([`Self::service_audience_remove`]).
    fn grant_list_remove(
        (tenant, grant): (&PathValue, &PathValue),
        list: &'static str,
        id: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        let body = format!("{{\"expected_revision\":{}}}", expected_revision.get());
        let mut segments = grant_path(tenant, grant);
        segments.extend([Segment::Fixed(list), Segment::Value(id)]);
        Self::delete(&segments, body.into_bytes(), MAX_WRITE_BODY_BYTES)
    }

    /// The add of the principal binding `binding` to the service grant
    /// `grant` of `tenant`: `POST .../grants/{grant}/bindings` with exactly
    /// `{"binding_id":"<binding>","expected_revision":N}`,
    /// `,"acknowledge_widening":true` before its `}` for
    /// `acknowledge_widening`.
    pub(crate) fn grant_binding_add(
        tenant: &PathValue,
        grant: &PathValue,
        binding: &PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self::grant_list_add(
            (tenant, grant),
            (BINDINGS, "binding_id"),
            binding,
            expected_revision,
            acknowledge_widening,
        )
    }

    /// The removal of the principal binding `binding` from the service
    /// grant `grant` of `tenant`: `DELETE .../grants/{grant}/bindings/
    /// {binding}` with exactly `{"expected_revision":N}`.
    pub(crate) fn grant_binding_remove(
        tenant: &PathValue,
        grant: &PathValue,
        binding: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self::grant_list_remove((tenant, grant), BINDINGS, binding, expected_revision)
    }

    /// The add of the resource server `server` to the audiences of the
    /// service grant `grant` of `tenant`: `POST .../grants/{grant}/
    /// audiences` with exactly
    /// `{"resource_server_id":"<rs>","expected_revision":N}`,
    /// `,"acknowledge_widening":true` before its `}` for
    /// `acknowledge_widening`.
    pub(crate) fn grant_audience_add(
        tenant: &PathValue,
        grant: &PathValue,
        server: &PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self::grant_list_add(
            (tenant, grant),
            (AUDIENCES, "resource_server_id"),
            server,
            expected_revision,
            acknowledge_widening,
        )
    }

    /// The removal of the resource server `server` from the audiences of
    /// the service grant `grant` of `tenant`: `DELETE .../grants/{grant}/
    /// audiences/{rs}` with exactly `{"expected_revision":N}`.
    pub(crate) fn grant_audience_remove(
        tenant: &PathValue,
        grant: &PathValue,
        server: &PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self::grant_list_remove((tenant, grant), AUDIENCES, server, expected_revision)
    }

    /// The instance security policy, a single row with no ID:
    /// `GET /admin/v1/instance-security-policy`.
    #[must_use]
    pub fn instance_security_policy() -> Self {
        Self::get(
            &[Segment::Fixed(INSTANCE_SECURITY_POLICY)],
            &[],
            MAX_OBJECT_BODY_BYTES,
        )
    }

    /// The toggle of the instance security policy's second approver:
    /// `PATCH /admin/v1/instance-security-policy` with exactly
    /// `{"widening_second_approver":true|false,"expected_revision":N}`,
    /// `,"acknowledge_widening":true` before its `}` for
    /// `acknowledge_widening`.
    pub(crate) fn instance_security_policy_update(
        widening_second_approver: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        let acknowledgement = if acknowledge_widening {
            ",\"acknowledge_widening\":true"
        } else {
            ""
        };
        let body = format!(
            "{{\"widening_second_approver\":{widening_second_approver},\"expected_revision\":{}\
             {acknowledgement}}}",
            expected_revision.get()
        );
        Self::patch(
            &[Segment::Fixed(INSTANCE_SECURITY_POLICY)],
            body.into_bytes(),
            MAX_WRITE_BODY_BYTES,
        )
    }

    /// `POST .../operations/{operation}/{action}` with `body`.
    fn decision(
        tenant: Option<&PathValue>,
        operation: &PathValue,
        action: &'static str,
        body: Vec<u8>,
    ) -> Self {
        let mut segments = scope(tenant);
        segments.extend([
            Segment::Fixed(OPERATIONS),
            Segment::Value(operation),
            Segment::Fixed(action),
        ]);
        Self::post(&segments, body, MAX_WRITE_BODY_BYTES)
    }
}

/// The segments of the route's scope: none for the instance's,
/// `tenants/{tenant}` for a tenant's.
fn scope(tenant: Option<&PathValue>) -> Vec<Segment<'_>> {
    tenant.map_or_else(Vec::new, |tenant| {
        vec![Segment::Fixed(TENANTS), Segment::Value(tenant)]
    })
}

/// The segments of a keyset's versions: `tenants/{tenant}/keysets/
/// {keyset}/versions`.
fn versions<'a>(tenant: &'a PathValue, keyset: &'a PathValue) -> Vec<Segment<'a>> {
    let mut segments = keysets(tenant);
    segments.extend([Segment::Value(keyset), Segment::Fixed(VERSIONS)]);
    segments
}

/// The path of the tenant `tenant`'s trust keysets: `tenants/{tenant}/
/// keysets`.
fn keysets(tenant: &PathValue) -> Vec<Segment<'_>> {
    let mut segments = scope(Some(tenant));
    segments.push(Segment::Fixed(KEYSETS));
    segments
}

/// The segments of an operator's credentials: `operators/{operator}/
/// credentials`.
fn credentials(operator: &PathValue) -> Vec<Segment<'_>> {
    vec![
        Segment::Fixed(OPERATORS),
        Segment::Value(operator),
        Segment::Fixed(CREDENTIALS),
    ]
}

/// The path of the tenant `tenant`'s principals: `tenants/{tenant}/
/// principals`.
fn principals(tenant: &PathValue) -> Vec<Segment<'_>> {
    let mut segments = scope(Some(tenant));
    segments.push(Segment::Fixed(PRINCIPALS));
    segments
}

/// The path of the tenant `tenant`'s service identities: `tenants/{tenant}/
/// services`.
fn services(tenant: &PathValue) -> Vec<Segment<'_>> {
    let mut segments = scope(Some(tenant));
    segments.push(Segment::Fixed(SERVICES));
    segments
}

/// The path of the audiences of the service identity `service` of
/// `tenant`: `tenants/{tenant}/services/{service}/audiences`.
fn service_audiences<'a>(tenant: &'a PathValue, service: &'a PathValue) -> Vec<Segment<'a>> {
    let mut segments = services(tenant);
    segments.extend([Segment::Value(service), Segment::Fixed(AUDIENCES)]);
    segments
}

/// The path of the tenant `tenant`'s principal bindings: `tenants/{tenant}/
/// bindings`.
fn bindings(tenant: &PathValue) -> Vec<Segment<'_>> {
    let mut segments = scope(Some(tenant));
    segments.push(Segment::Fixed(BINDINGS));
    segments
}

/// The path of the tenant `tenant`'s service grants: `tenants/{tenant}/
/// grants`.
fn grants(tenant: &PathValue) -> Vec<Segment<'_>> {
    let mut segments = scope(Some(tenant));
    segments.push(Segment::Fixed(GRANTS));
    segments
}

/// The path of the service grant `grant` of `tenant`: `tenants/{tenant}/
/// grants/{grant}`.
fn grant_path<'a>(tenant: &'a PathValue, grant: &'a PathValue) -> Vec<Segment<'a>> {
    let mut segments = grants(tenant);
    segments.push(Segment::Value(grant));
    segments
}

/// The acknowledgement a gated write's body ends with before its `}`:
/// `,"acknowledge_widening":true` for `acknowledge_widening`, else none.
const fn acknowledgement(acknowledge_widening: bool) -> &'static str {
    if acknowledge_widening {
        ",\"acknowledge_widening\":true"
    } else {
        ""
    }
}

/// The path of the resource server `server`'s tenant assignments.
fn tenant_assignments(server: &PathValue) -> Vec<Segment<'_>> {
    vec![
        Segment::Fixed(RESOURCE_SERVERS),
        Segment::Value(server),
        Segment::Fixed(TENANT_ASSIGNMENTS),
    ]
}

/// The path of the resource server `server`'s actions.
fn actions(server: &PathValue) -> Vec<Segment<'_>> {
    vec![
        Segment::Fixed(RESOURCE_SERVERS),
        Segment::Value(server),
        Segment::Fixed(ACTIONS),
    ]
}

/// The path of the resource server `server`'s checker identities.
fn checkers(server: &PathValue) -> Vec<Segment<'_>> {
    vec![
        Segment::Fixed(RESOURCE_SERVERS),
        Segment::Value(server),
        Segment::Fixed(CHECKER_IDENTITIES),
    ]
}

/// The path of the tenant set of the checker identity `checker` of the
/// resource server `server`.
fn checker_tenants<'a>(server: &'a PathValue, checker: &'a PathValue) -> Vec<Segment<'a>> {
    let mut segments = checkers(server);
    segments.extend([Segment::Value(checker), Segment::Fixed(TENANTS)]);
    segments
}

/// The body of an operator disable and of a credential revocation: exactly
/// `{"status":"disabled"}`, the service's `DisableBody`
/// (`service/src/admin_http/operators.rs`): no revision, no
/// acknowledgement, and `"enabled"` is refused (400).
const DISABLED_BODY: &[u8] = br#"{"status":"disabled"}"#;

/// The body of an enable (`enabled`) or a disable: exactly
/// `{"status":"enabled"|"disabled","expected_revision":N}`,
/// `,"acknowledge_widening":true` before its `}` for
/// `acknowledge_widening`.
fn status_body(
    enabled: bool,
    expected_revision: ExpectedRevision,
    acknowledge_widening: bool,
) -> Vec<u8> {
    let status = if enabled { "enabled" } else { "disabled" };
    let acknowledgement = if acknowledge_widening {
        ",\"acknowledge_widening\":true"
    } else {
        ""
    };
    format!(
        "{{\"status\":\"{status}\",\"expected_revision\":{}{acknowledgement}}}",
        expected_revision.get()
    )
    .into_bytes()
}

/// A list's query: the cursor alone, or nothing.
fn cursor(after: Option<&PathValue>) -> Vec<(&'static str, &PathValue)> {
    after.map(|after| (AFTER, after)).into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::http::Method;

    fn value(text: &str) -> PathValue {
        PathValue::parse(text).unwrap()
    }

    /// The request line of `request`, as the last request of a
    /// connection to `h:1`.
    fn line(request: &Request) -> String {
        let bytes = request.bytes("h:1", true);
        let text = String::from_utf8(bytes).unwrap();
        text.split("\r\n").next().unwrap().to_owned()
    }

    // Mutants: the tenant's scope dropped or always added; a segment out
    // of order or misspelled (the egress allowlist's under a tenant, or its
    // entry dropped; an operator's, a credential's or a binding's dropped,
    // or the credentials not under their operator); the cursor not sent,
    // sent under another name, or with a `limit`; the query's `?` or `&`
    // wrong; the caps swapped.
    #[test]
    fn each_route_is_its_path_and_cursor_alone() {
        let tenant = value("ten_a");
        let op = value("op_1");
        let source = value("tsrc_1");
        let keyset = value("kset_1");
        let version = value("kver_1");
        let after = value("op_0-x");
        let entry = value("egr_0-x");
        let admin = value("adm_0-x");
        let credential = value("crd_9");
        let binding = value("arb_-1");
        for (request, expected, cap) in [
            (
                Request::operations_list(None, None),
                "GET /admin/v1/operations HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operations_list(None, Some(&after)),
                "GET /admin/v1/operations?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operations_list(Some(&tenant), None),
                "GET /admin/v1/tenants/ten_a/operations HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operations_list(Some(&tenant), Some(&after)),
                "GET /admin/v1/tenants/ten_a/operations?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operation(None, &op),
                "GET /admin/v1/operations/op_1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::operation(Some(&tenant), &op),
                "GET /admin/v1/tenants/ten_a/operations/op_1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::trust_sources_list(&tenant, None),
                "GET /admin/v1/tenants/ten_a/trust-sources HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::trust_sources_list(&tenant, Some(&after)),
                "GET /admin/v1/tenants/ten_a/trust-sources?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::trust_source(&tenant, &source),
                "GET /admin/v1/tenants/ten_a/trust-sources/tsrc_1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::keyset_versions_list(&tenant, &keyset, None),
                "GET /admin/v1/tenants/ten_a/keysets/kset_1/versions HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::keyset_versions_list(&tenant, &keyset, Some(&after)),
                "GET /admin/v1/tenants/ten_a/keysets/kset_1/versions?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::keyset_version(&tenant, &keyset, &version),
                "GET /admin/v1/tenants/ten_a/keysets/kset_1/versions/kver_1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::egress_allowlist_list(None),
                "GET /admin/v1/egress-allowlist HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::egress_allowlist_list(Some(&after)),
                "GET /admin/v1/egress-allowlist?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::egress_allowlist_entry(&entry),
                "GET /admin/v1/egress-allowlist/egr_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::tenant_egress_allowlist_list(&tenant, None),
                "GET /admin/v1/tenants/ten_a/egress-allowlist HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::tenant_egress_allowlist_list(&tenant, Some(&after)),
                "GET /admin/v1/tenants/ten_a/egress-allowlist?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operators_list(None),
                "GET /admin/v1/operators HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operators_list(Some(&after)),
                "GET /admin/v1/operators?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operator(&admin),
                "GET /admin/v1/operators/adm_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::credentials_list(&admin, None),
                "GET /admin/v1/operators/adm_0-x/credentials HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::credentials_list(&admin, Some(&after)),
                "GET /admin/v1/operators/adm_0-x/credentials?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::credential(&admin, &credential),
                "GET /admin/v1/operators/adm_0-x/credentials/crd_9 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::operator_roles_list(None),
                "GET /admin/v1/operator-roles HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operator_roles_list(Some(&after)),
                "GET /admin/v1/operator-roles?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operator_role(&binding),
                "GET /admin/v1/operator-roles/arb_-1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::resource_servers_list(None),
                "GET /admin/v1/resource-servers HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::resource_servers_list(Some(&after)),
                "GET /admin/v1/resource-servers?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::resource_server(&value("rsrv_0-x")),
                "GET /admin/v1/resource-servers/rsrv_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::tenant_assignments_list(&value("rsrv_0-x"), None),
                "GET /admin/v1/resource-servers/rsrv_0-x/tenant-assignments HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::tenant_assignments_list(&value("rsrv_1"), Some(&after)),
                "GET /admin/v1/resource-servers/rsrv_1/tenant-assignments?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::tenant_assignment(&value("rsrv_1"), &value("ata_0-x")),
                "GET /admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::actions_list(&value("rsrv_0-x"), None),
                "GET /admin/v1/resource-servers/rsrv_0-x/actions HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::actions_list(&value("rsrv_1"), Some(&after)),
                "GET /admin/v1/resource-servers/rsrv_1/actions?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::action(&value("rsrv_1"), &value("act_0-x")),
                "GET /admin/v1/resource-servers/rsrv_1/actions/act_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::checkers_list(&value("rsrv_0-x"), None),
                "GET /admin/v1/resource-servers/rsrv_0-x/checker-identities HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::checkers_list(&value("rsrv_1"), Some(&after)),
                "GET /admin/v1/resource-servers/rsrv_1/checker-identities?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::checker(&value("rsrv_1"), &value("rsck_0-x")),
                "GET /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::tenants_list(None),
                "GET /admin/v1/tenants HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::tenants_list(Some(&after)),
                "GET /admin/v1/tenants?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::tenant(&value("ten_0-x")),
                "GET /admin/v1/tenants/ten_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::principals_list(&value("ten_0-x"), None),
                "GET /admin/v1/tenants/ten_0-x/principals HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::principals_list(&value("ten_a"), Some(&after)),
                "GET /admin/v1/tenants/ten_a/principals?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::principal(&value("ten_a"), &value("wld_0-x")),
                "GET /admin/v1/tenants/ten_a/principals/wld_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::services_list(&value("ten_0-x"), None),
                "GET /admin/v1/tenants/ten_0-x/services HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::services_list(&value("ten_a"), Some(&after)),
                "GET /admin/v1/tenants/ten_a/services?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::service(&value("ten_a"), &value("svc_0-x")),
                "GET /admin/v1/tenants/ten_a/services/svc_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::bindings_list(&value("ten_0-x"), None),
                "GET /admin/v1/tenants/ten_0-x/bindings HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::bindings_list(&value("ten_a"), Some(&after)),
                "GET /admin/v1/tenants/ten_a/bindings?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::binding(&value("ten_a"), &value("bnd_0-x")),
                "GET /admin/v1/tenants/ten_a/bindings/bnd_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::grants_list(&value("ten_0-x"), None),
                "GET /admin/v1/tenants/ten_0-x/grants HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::grants_list(&value("ten_a"), Some(&after)),
                "GET /admin/v1/tenants/ten_a/grants?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::grant(&value("ten_a"), &value("grnt_0-x")),
                "GET /admin/v1/tenants/ten_a/grants/grnt_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::keysets_list(&value("ten_0-x"), None),
                "GET /admin/v1/tenants/ten_0-x/keysets HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::keysets_list(&value("ten_a"), Some(&after)),
                "GET /admin/v1/tenants/ten_a/keysets?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::keyset(&value("ten_a"), &value("tks_0-x")),
                "GET /admin/v1/tenants/ten_a/keysets/tks_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::issuer_keys_list(None),
                "GET /admin/v1/issuer-keys HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::issuer_keys_list(Some(&after)),
                "GET /admin/v1/issuer-keys?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::issuer_key(&value("ikey_0-x")),
                "GET /admin/v1/issuer-keys/ikey_0-x HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
        ] {
            assert_eq!(line(&request), expected);
            assert_eq!(request.success_cap(), cap, "{expected}");
            assert!(!expected.contains("limit"));
            assert_eq!(format!("{request:?}"), "Request(Get ..)");
        }
        assert_eq!(MAX_PAGE_BODY_BYTES, 1_048_576);
        assert_eq!(MAX_OBJECT_BODY_BYTES, 1_048_576);
    }

    // Mutants: a decision's path or action wrong; the approve body's
    // members renamed, reordered, quoted wrong, or with one more
    // (`acknowledge_widening`); cancel or reject sending anything but
    // `{}`; `Content-Length` not the body's; `Connection: close` dropped
    // from the connection's last request or sent on another; the cap not
    // the write's.
    #[test]
    fn each_decision_is_its_path_and_exact_body() {
        let tenant = value("ten_a");
        let op = value("op_1");
        let digest = RequestDigest::parse("KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI").unwrap();
        let revision = ExpectedRevision::parse("9223372036854775807").unwrap();
        let approve = concat!(
            r#"{"request_digest":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","#,
            r#""expected_revision":9223372036854775807}"#
        );
        for (request, target, body) in [
            (
                Request::approve(None, &op, &digest, revision),
                "/admin/v1/operations/op_1/approve",
                approve,
            ),
            (
                Request::approve(Some(&tenant), &op, &digest, revision),
                "/admin/v1/tenants/ten_a/operations/op_1/approve",
                approve,
            ),
            (
                Request::cancel(None, &op),
                "/admin/v1/operations/op_1/cancel",
                "{}",
            ),
            (
                Request::cancel(Some(&tenant), &op),
                "/admin/v1/tenants/ten_a/operations/op_1/cancel",
                "{}",
            ),
            (
                Request::reject(None, &op),
                "/admin/v1/operations/op_1/reject",
                "{}",
            ),
            (
                Request::reject(Some(&tenant), &op),
                "/admin/v1/tenants/ten_a/operations/op_1/reject",
                "{}",
            ),
        ] {
            let head = format!(
                "POST {target} HTTP/1.1\r\nHost: h:1\r\nAccept: application/json\r\nContent-Type: \
                 application/json\r\nContent-Length: {}\r\n",
                body.len()
            );
            assert_eq!(
                String::from_utf8(request.bytes("h:1", true)).unwrap(),
                format!("{head}Connection: close\r\n\r\n{body}")
            );
            assert_eq!(
                String::from_utf8(request.bytes("h:1", false)).unwrap(),
                format!("{head}\r\n{body}")
            );
            assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
            assert_eq!(format!("{request:?}"), "Request(Post ..)");
        }
        let zero = ExpectedRevision::parse("0").unwrap();
        let bytes = Request::approve(None, &op, &digest, zero).bytes("h:1", true);
        assert!(bytes.ends_with(b",\"expected_revision\":0}"));
        assert_eq!(MAX_WRITE_BODY_BYTES, 1_048_576);
    }

    // Mutants: a trust source write's method swapped (`POST` for the
    // update or the disable, `PATCH` for the create); its tenant or source
    // dropped from the path, or swapped; the create's body or the update's
    // changed; the short disable's body with another member, another
    // order, another status or without its revision; the cap not the
    // write's.
    #[test]
    fn each_trust_source_write_is_its_method_path_and_body() {
        let tenant = value("ten_a");
        let source = value("tsrc_1");
        let revision = ExpectedRevision::parse("9223372036854775807").unwrap();
        let file = br#"{"name":"x"}"#.to_vec();
        for (request, method, target, body) in [
            (
                Request::trust_source_create(&tenant, file.clone()),
                Method::Post,
                "/admin/v1/tenants/ten_a/trust-sources",
                r#"{"name":"x"}"#,
            ),
            (
                Request::trust_source_update(&tenant, &source, file),
                Method::Patch,
                "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
                r#"{"name":"x"}"#,
            ),
            (
                Request::trust_source_disable(&tenant, &source, revision),
                Method::Patch,
                "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
        ] {
            assert_eq!(request.method(), method);
            let method = if method == Method::Post {
                "POST"
            } else {
                "PATCH"
            };
            assert_eq!(
                String::from_utf8(request.bytes("h:1", true)).unwrap(),
                format!(
                    "{method} {target} HTTP/1.1\r\nHost: h:1\r\nAccept: application/json\r\n\
                     Content-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                     close\r\n\r\n{body}",
                    body.len()
                )
            );
            assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
            assert!(!format!("{request:?}").contains("ten_a"));
        }
        // The shortest body: a stored source's least revision, 1.
        let first = ExpectedRevision::parse("1").unwrap();
        let bytes = Request::trust_source_disable(&tenant, &source, first).bytes("h:1", false);
        assert!(bytes.ends_with(b"\r\n\r\n{\"status\":\"disabled\",\"expected_revision\":1}"));
    }

    // Mutants: a keyset version write's method swapped (`PATCH` for the
    // create, `POST` for the enable or the disable); its tenant, keyset or
    // version dropped from the path or swapped; its status member changed;
    // the acknowledgement added without its flag or dropped with it, or
    // placed elsewhere; the cap not the write's; the body over the route's
    // 64 KiB (it cannot be).
    #[test]
    fn each_keyset_version_write_is_its_method_path_and_body() {
        let (tenant, keyset, version) = (value("ten_a"), value("ks_1"), value("kv_1"));
        let max = ExpectedRevision::parse("9223372036854775807").unwrap();
        let patch = |enabled, flag| {
            Request::keyset_version_patch(&tenant, &keyset, &version, enabled, max, flag)
        };
        let path = "/admin/v1/tenants/ten_a/keysets/ks_1/versions";
        let at_version = "/admin/v1/tenants/ten_a/keysets/ks_1/versions/kv_1";
        let longest = r#"{"status":"disabled","expected_revision":9223372036854775807,"acknowledge_widening":true}"#;
        for (request, method, target, body) in [
            (
                Request::keyset_version_create(&tenant, &keyset, br#"{"a":1}"#.to_vec()),
                Method::Post,
                path,
                r#"{"a":1}"#,
            ),
            (
                patch(true, true),
                Method::Patch,
                at_version,
                r#"{"status":"enabled","expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
            (
                patch(true, false),
                Method::Patch,
                at_version,
                r#"{"status":"enabled","expected_revision":9223372036854775807}"#,
            ),
            (
                patch(false, false),
                Method::Patch,
                at_version,
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (patch(false, true), Method::Patch, at_version, longest),
        ] {
            assert_eq!(request.method(), method);
            let method = if method == Method::Post {
                "POST"
            } else {
                "PATCH"
            };
            assert_eq!(
                String::from_utf8(request.bytes("h:1", true)).unwrap(),
                format!(
                    "{method} {target} HTTP/1.1\r\nHost: h:1\r\nAccept: application/json\r\n\
                     Content-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                     close\r\n\r\n{body}",
                    body.len()
                )
            );
            assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
            assert!(!format!("{request:?}").contains("ks_1"));
        }
        // The longest body the client builds, far under the route's cap.
        assert_eq!(longest.len(), 89);
        assert!(longest.len() < 65_536);
    }

    // Mutants: the policy's path misspelled or under a tenant; the read
    // not a `GET` or not of an object's cap; the toggle not a `PATCH`, its
    // value quoted or fixed, its members in another order, the
    // acknowledgement added without its flag, dropped with it, or placed
    // elsewhere; the toggle's cap not the write's.
    #[test]
    fn each_policy_route_is_its_method_path_and_body() {
        let read = Request::instance_security_policy();
        assert_eq!(read.method(), Method::Get);
        assert_eq!(
            line(&read),
            "GET /admin/v1/instance-security-policy HTTP/1.1"
        );
        assert_eq!(read.success_cap(), MAX_OBJECT_BODY_BYTES);
        let max = ExpectedRevision::parse("9223372036854775807").unwrap();
        let first = ExpectedRevision::parse("1").unwrap();
        for (request, body) in [
            (
                Request::instance_security_policy_update(true, first, false),
                r#"{"widening_second_approver":true,"expected_revision":1}"#,
            ),
            (
                Request::instance_security_policy_update(false, max, false),
                r#"{"widening_second_approver":false,"expected_revision":9223372036854775807}"#,
            ),
            (
                Request::instance_security_policy_update(false, first, true),
                r#"{"widening_second_approver":false,"expected_revision":1,"acknowledge_widening":true}"#,
            ),
            (
                Request::instance_security_policy_update(true, max, true),
                r#"{"widening_second_approver":true,"expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
        ] {
            assert_eq!(request.method(), Method::Patch);
            assert_eq!(
                String::from_utf8(request.bytes("h:1", true)).unwrap(),
                format!(
                    "PATCH /admin/v1/instance-security-policy HTTP/1.1\r\nHost: h:1\r\nAccept: \
                     application/json\r\nContent-Type: application/json\r\nContent-Length: \
                     {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            );
            assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        }
    }

    // Mutants: an egress or a role binding write under a tenant, or the
    // entry or the binding dropped from the `PATCH`'s path, or one family's
    // path given to the other; the create not a `POST` of its body as given;
    // the status, the revision or the acknowledgement of the `PATCH`
    // wrong; the cap not the write's. An operator disable not a `PATCH` of
    // the operator, a revocation's credential dropped or not under its
    // operator, either body not exactly `{"status":"disabled"}`. A resource
    // server write under a tenant or with its server dropped; its body
    // changed; the short disable's with another member, another status or
    // the acknowledgement. A checker write's server, checker or tenant
    // dropped or swapped; a tenant add's or removal's body with another
    // member or order; the removal not a `DELETE`, or sent without its
    // body. A principal write not under its tenant, or its principal
    // dropped from the `PATCH`'s path. A service write's tenant, service or
    // audience dropped or swapped; an audience add's or removal's body with
    // another member or order; the removal not a `DELETE`. A grant write's
    // tenant, grant, binding or resource server dropped or swapped, or one
    // list's path given to the other; a delete's, an addition's or a
    // removal's body with another member, order or acknowledgement; a
    // delete or a removal not a `DELETE`.
    #[test]
    fn each_egress_write_is_its_method_path_and_body() {
        let entry = value("egr_1");
        let binding = value("arb_1");
        let max = ExpectedRevision::parse("9223372036854775807").unwrap();
        for (request, target, body) in [
            (
                Request::egress_allowlist_create(br#"{"a":"\u00e9"}"#.to_vec()),
                "POST /admin/v1/egress-allowlist",
                r#"{"a":"\u00e9"}"#,
            ),
            (
                Request::egress_allowlist_patch(&entry, true, max, true),
                "PATCH /admin/v1/egress-allowlist/egr_1",
                r#"{"status":"enabled","expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
            (
                Request::egress_allowlist_patch(&entry, true, max, false),
                "PATCH /admin/v1/egress-allowlist/egr_1",
                r#"{"status":"enabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::egress_allowlist_patch(&entry, false, max, false),
                "PATCH /admin/v1/egress-allowlist/egr_1",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::operator_role_create(br#"{"b":null}"#.to_vec()),
                "POST /admin/v1/operator-roles",
                r#"{"b":null}"#,
            ),
            (
                Request::operator_role_patch(&binding, true, max, true),
                "PATCH /admin/v1/operator-roles/arb_1",
                r#"{"status":"enabled","expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
            (
                Request::operator_role_patch(&binding, false, max, false),
                "PATCH /admin/v1/operator-roles/arb_1",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::operator_disable(&value("adm_0-x")),
                "PATCH /admin/v1/operators/adm_0-x",
                r#"{"status":"disabled"}"#,
            ),
            (
                Request::credential_revoke(&value("adm_0-x"), &value("crd_9")),
                "PATCH /admin/v1/operators/adm_0-x/credentials/crd_9",
                r#"{"status":"disabled"}"#,
            ),
            (
                Request::operator_enroll(br#"{"c":1}"#.to_vec()),
                "POST /admin/v1/operators",
                r#"{"c":1}"#,
            ),
            (
                Request::credential_add(&value("adm_0-x"), br#"{"d":2}"#.to_vec()),
                "POST /admin/v1/operators/adm_0-x/credentials",
                r#"{"d":2}"#,
            ),
            (
                Request::resource_server_create(br#"{"e":3}"#.to_vec()),
                "POST /admin/v1/resource-servers",
                r#"{"e":3}"#,
            ),
            (
                Request::resource_server_update(&value("rsrv_1"), br#"{"f":4}"#.to_vec()),
                "PATCH /admin/v1/resource-servers/rsrv_1",
                r#"{"f":4}"#,
            ),
            (
                Request::resource_server_disable(&value("rsrv_1"), max),
                "PATCH /admin/v1/resource-servers/rsrv_1",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::tenant_assignment_create(&value("rsrv_1"), br#"{"g":5}"#.to_vec()),
                "POST /admin/v1/resource-servers/rsrv_1/tenant-assignments",
                r#"{"g":5}"#,
            ),
            (
                Request::tenant_assignment_update(
                    &value("rsrv_1"),
                    &value("ata_0-x"),
                    br#"{"h":6}"#.to_vec(),
                ),
                "PATCH /admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_0-x",
                r#"{"h":6}"#,
            ),
            (
                Request::tenant_assignment_disable(&value("rsrv_1"), &value("ata_0-x"), max),
                "PATCH /admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_0-x",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::action_create(&value("rsrv_1"), br#"{"i":7}"#.to_vec()),
                "POST /admin/v1/resource-servers/rsrv_1/actions",
                r#"{"i":7}"#,
            ),
            (
                Request::action_update(&value("rsrv_1"), &value("act_0-x"), br#"{"j":8}"#.to_vec()),
                "PATCH /admin/v1/resource-servers/rsrv_1/actions/act_0-x",
                r#"{"j":8}"#,
            ),
            (
                Request::checker_create(&value("rsrv_1"), br#"{"k":9}"#.to_vec()),
                "POST /admin/v1/resource-servers/rsrv_1/checker-identities",
                r#"{"k":9}"#,
            ),
            (
                Request::checker_update(
                    &value("rsrv_1"),
                    &value("rsck_0-x"),
                    br#"{"l":0}"#.to_vec(),
                ),
                "PATCH /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_0-x",
                r#"{"l":0}"#,
            ),
            (
                Request::checker_tenant_add(
                    &value("rsrv_1"),
                    &value("rsck_0-x"),
                    &value("ten_a-1"),
                    max,
                ),
                "POST /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_0-x/tenants",
                r#"{"tenant_id":"ten_a-1","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::checker_tenant_remove(
                    &value("rsrv_1"),
                    &value("rsck_0-x"),
                    &value("ten_a-1"),
                    max,
                ),
                "DELETE /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_0-x/tenants/ten_a-1",
                r#"{"expected_revision":9223372036854775807}"#,
            ),
            (
                Request::tenant_create(br#"{"m":1}"#.to_vec()),
                "POST /admin/v1/tenants",
                r#"{"m":1}"#,
            ),
            (
                Request::tenant_update(&value("ten_0-x"), br#"{"n":2}"#.to_vec()),
                "PATCH /admin/v1/tenants/ten_0-x",
                r#"{"n":2}"#,
            ),
            (
                Request::tenant_disable(&value("ten_0-x"), max),
                "PATCH /admin/v1/tenants/ten_0-x",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::principal_create(&value("ten_0-x"), br#"{"p":3}"#.to_vec()),
                "POST /admin/v1/tenants/ten_0-x/principals",
                r#"{"p":3}"#,
            ),
            (
                Request::principal_update(
                    &value("ten_0-x"),
                    &value("wld_1-y"),
                    br#"{"q":4}"#.to_vec(),
                ),
                "PATCH /admin/v1/tenants/ten_0-x/principals/wld_1-y",
                r#"{"q":4}"#,
            ),
            (
                Request::principal_disable(&value("ten_0-x"), &value("wld_1-y"), max),
                "PATCH /admin/v1/tenants/ten_0-x/principals/wld_1-y",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::keyset_create(&value("ten_0-x"), br#"{"t":7}"#.to_vec()),
                "POST /admin/v1/tenants/ten_0-x/keysets",
                r#"{"t":7}"#,
            ),
            (
                Request::keyset_update(
                    &value("ten_0-x"),
                    &value("tks_1-y"),
                    br#"{"u":8}"#.to_vec(),
                ),
                "PATCH /admin/v1/tenants/ten_0-x/keysets/tks_1-y",
                r#"{"u":8}"#,
            ),
            (
                Request::issuer_key_enroll(br#"{"v":9}"#.to_vec()),
                "POST /admin/v1/issuer-keys",
                r#"{"v":9}"#,
            ),
            (
                Request::issuer_key_patch(&value("ikey_1-y"), br#"{"w":1}"#.to_vec()),
                "PATCH /admin/v1/issuer-keys/ikey_1-y",
                r#"{"w":1}"#,
            ),
            (
                Request::service_create(&value("ten_0-x"), br#"{"r":5}"#.to_vec()),
                "POST /admin/v1/tenants/ten_0-x/services",
                r#"{"r":5}"#,
            ),
            (
                Request::service_update(
                    &value("ten_0-x"),
                    &value("svc_1-y"),
                    br#"{"s":6}"#.to_vec(),
                ),
                "PATCH /admin/v1/tenants/ten_0-x/services/svc_1-y",
                r#"{"s":6}"#,
            ),
            (
                Request::service_disable(&value("ten_0-x"), &value("svc_1-y"), max),
                "PATCH /admin/v1/tenants/ten_0-x/services/svc_1-y",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::service_audience_add(
                    &value("ten_0-x"),
                    &value("svc_1-y"),
                    &value("rsrv_1"),
                    max,
                ),
                "POST /admin/v1/tenants/ten_0-x/services/svc_1-y/audiences",
                r#"{"resource_server_id":"rsrv_1","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::service_audience_remove(
                    &value("ten_0-x"),
                    &value("svc_1-y"),
                    &value("rsrv_1"),
                    max,
                ),
                "DELETE /admin/v1/tenants/ten_0-x/services/svc_1-y/audiences/rsrv_1",
                r#"{"expected_revision":9223372036854775807}"#,
            ),
            (
                Request::binding_create(&value("ten_0-x"), br#"{"t":7}"#.to_vec()),
                "POST /admin/v1/tenants/ten_0-x/bindings",
                r#"{"t":7}"#,
            ),
            (
                Request::binding_update(
                    &value("ten_0-x"),
                    &value("bnd_1-y"),
                    br#"{"u":8}"#.to_vec(),
                ),
                "PATCH /admin/v1/tenants/ten_0-x/bindings/bnd_1-y",
                r#"{"u":8}"#,
            ),
            (
                Request::binding_disable(&value("ten_0-x"), &value("bnd_1-y"), max),
                "PATCH /admin/v1/tenants/ten_0-x/bindings/bnd_1-y",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::binding_delete(&value("ten_0-x"), &value("bnd_1-y"), max, false),
                "DELETE /admin/v1/tenants/ten_0-x/bindings/bnd_1-y",
                r#"{"expected_revision":9223372036854775807}"#,
            ),
            (
                Request::binding_delete(&value("ten_0-x"), &value("bnd_1-y"), max, true),
                "DELETE /admin/v1/tenants/ten_0-x/bindings/bnd_1-y",
                r#"{"expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
            (
                Request::grant_create(&value("ten_0-x"), br#"{"g":9}"#.to_vec()),
                "POST /admin/v1/tenants/ten_0-x/grants",
                r#"{"g":9}"#,
            ),
            (
                Request::grant_update(&value("ten_0-x"), &value("grt_1-y"), br#"{"h":0}"#.to_vec()),
                "PATCH /admin/v1/tenants/ten_0-x/grants/grt_1-y",
                r#"{"h":0}"#,
            ),
            (
                Request::grant_disable(&value("ten_0-x"), &value("grt_1-y"), max),
                "PATCH /admin/v1/tenants/ten_0-x/grants/grt_1-y",
                r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::grant_delete(&value("ten_0-x"), &value("grt_1-y"), max, false),
                "DELETE /admin/v1/tenants/ten_0-x/grants/grt_1-y",
                r#"{"expected_revision":9223372036854775807}"#,
            ),
            (
                Request::grant_delete(&value("ten_0-x"), &value("grt_1-y"), max, true),
                "DELETE /admin/v1/tenants/ten_0-x/grants/grt_1-y",
                r#"{"expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
            (
                Request::grant_binding_add(
                    &value("ten_0-x"),
                    &value("grt_1-y"),
                    &value("bnd_2"),
                    max,
                    false,
                ),
                "POST /admin/v1/tenants/ten_0-x/grants/grt_1-y/bindings",
                r#"{"binding_id":"bnd_2","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::grant_binding_add(
                    &value("ten_0-x"),
                    &value("grt_1-y"),
                    &value("bnd_2"),
                    max,
                    true,
                ),
                "POST /admin/v1/tenants/ten_0-x/grants/grt_1-y/bindings",
                r#"{"binding_id":"bnd_2","expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
            (
                Request::grant_binding_remove(
                    &value("ten_0-x"),
                    &value("grt_1-y"),
                    &value("bnd_2"),
                    max,
                ),
                "DELETE /admin/v1/tenants/ten_0-x/grants/grt_1-y/bindings/bnd_2",
                r#"{"expected_revision":9223372036854775807}"#,
            ),
            (
                Request::grant_audience_add(
                    &value("ten_0-x"),
                    &value("grt_1-y"),
                    &value("rsrv_3"),
                    max,
                    false,
                ),
                "POST /admin/v1/tenants/ten_0-x/grants/grt_1-y/audiences",
                r#"{"resource_server_id":"rsrv_3","expected_revision":9223372036854775807}"#,
            ),
            (
                Request::grant_audience_add(
                    &value("ten_0-x"),
                    &value("grt_1-y"),
                    &value("rsrv_3"),
                    max,
                    true,
                ),
                "POST /admin/v1/tenants/ten_0-x/grants/grt_1-y/audiences",
                r#"{"resource_server_id":"rsrv_3","expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            ),
            (
                Request::grant_audience_remove(
                    &value("ten_0-x"),
                    &value("grt_1-y"),
                    &value("rsrv_3"),
                    max,
                ),
                "DELETE /admin/v1/tenants/ten_0-x/grants/grt_1-y/audiences/rsrv_3",
                r#"{"expected_revision":9223372036854775807}"#,
            ),
        ] {
            assert_eq!(
                String::from_utf8(request.bytes("h:1", true)).unwrap(),
                format!(
                    "{target} HTTP/1.1\r\nHost: h:1\r\nAccept: application/json\r\n\
                     Content-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                     close\r\n\r\n{body}",
                    body.len()
                )
            );
            assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        }
        // A tenant removal is a `DELETE` with its body, also on a request
        // that is not the connection's last; its `Debug` names the method
        // alone.
        let remove = Request::checker_tenant_remove(
            &value("rsrv_1"),
            &value("rsck_1"),
            &value("ten_a"),
            ExpectedRevision::parse("1").unwrap(),
        );
        assert_eq!(remove.method(), Method::Delete);
        assert_eq!(format!("{remove:?}"), "Request(Delete ..)");
        assert_eq!(
            String::from_utf8(remove.bytes("h:1", false)).unwrap(),
            "DELETE /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_1/tenants/ten_a \
             HTTP/1.1\r\nHost: h:1\r\nAccept: application/json\r\nContent-Type: \
             application/json\r\nContent-Length: 23\r\n\r\n{\"expected_revision\":1}"
        );
    }
}
