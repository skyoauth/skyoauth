//! The admin HTTP layer (slice S4 of M1a, dependency-free part): the admin
//! router with the operation reads of D4, the typed peer identity of D5,
//! the request layer of the writes (S4-0), the approve, cancel and reject
//! of a pending operation and the widening toggle (S4-1), the instance
//! security policy's read (S4 write router open tasks (a) and (b)), the
//! keyset version create, enable and disable (S4-3), the keyset's versions
//! read (S4 write router open task (c)), the trust source create and update
//! (S4-2) and their reads (S4 write router open task (f), precondition
//! (1)), the operator and role binding writes and lists (S5d), the
//! single-object reads of an operator, a credential, a role binding and a
//! keyset version (S4 write router open task (l)), the instance-identity
//! read (public-api OQ-API-16; tasks section 13, "Instance identity
//! read"), the instance egress allowlist's create, status change, page and
//! single read (public-api OQ-API-13; tasks section 13, "Egress allowlist
//! writes under the gate"), the resource servers' create, update, page and
//! single read (S10a-1 of `docs/proposals/workload-admin-routes.md`;
//! public-api API-163), the audience tenant assignments' create, update,
//! page by resource server and single read (S10a-2), the resource actions'
//! create, update, page by resource server and single read (S10a-3), the
//! resource-server checkers' create, update, tenant set add and remove,
//! page by resource server and single read (S10a-4), the tenants' update,
//! page and single read (S10a-5) and create (S10a-6), the workload and
//! service principals' and service identities' create, update, page and
//! single read and the service identity's audience add and remove
//! (S10a-7), the principal bindings' create, update, delete, page and
//! single read (S10a-8), the service grants' create, update, delete, page,
//! single read and allowed binding and audience add and remove (S10a-9),
//! the trust keysets' create, update, page and single read (the keyset
//! parent, T11.9), the public access-token signer's keys' enrollment, state
//! change, page and single read (tasks T20.2; public-api API-153), and the
//! mapping
//! of every admin error family to a status and a stable body (tasks
//! section 13, "M1a lead decisions"; design section 14).
//!
//! It is a module of its own, beside [`crate::admin`], not inside it:
//! [`crate::admin`] is the transport-free service layer (authorized,
//! audited writes that take a presented identity and know nothing of HTTP),
//! and this module is the transport above it and above
//! [`crate::operation`]. Keeping the two apart keeps `axum` out of the
//! service layer and lets a source check say where the router may be named
//! (only here).
//!
//! # Served only by the admin listener (D5)
//!
//! [`admin_router`] is never merged into the plaintext app
//! ([`crate::app`], `127.0.0.1:8080`, API-001), which answers 404 for every
//! `/admin` path. Only the admin listener serves it, behind the rustls
//! acceptor and its chain check (S7b): [`AdminListener`], which `main`
//! builds from `SKYOAUTH_ADMIN_*` and starts when `SKYOAUTH_ADMIN_ADDR` is
//! set; `main` does not name the router. Even served by
//! mistake on a plaintext listener it authorizes no one: every handler
//! first extracts the [`AdminPeer`] extension, which only the acceptor sets
//! (and, under `test-support`, the tests' fake acceptor), so every request
//! would be 401. Its routes are the operation reads ([`ADMIN_ROUTES`]), the
//! keyset and keyset version reads ([`KEYSET_READ_ROUTES`]), the trust source reads
//! ([`SOURCE_READ_ROUTES`]), the instance security policy's read
//! ([`POLICY_READ_ROUTES`]), the instance-identity read
//! ([`IDENTITY_READ_ROUTES`]), the operator reads
//! ([`OPERATOR_READ_ROUTES`]), the egress allowlist reads
//! ([`EGRESS_READ_ROUTES`]), the tenant view of the egress allowlist
//! ([`TENANT_EGRESS_READ_ROUTES`]), the resource server reads
//! ([`RESOURCE_SERVER_READ_ROUTES`]), the tenant assignment reads
//! ([`ASSIGNMENT_READ_ROUTES`]), the resource action reads
//! ([`ACTION_READ_ROUTES`]), the checker reads ([`CHECKER_READ_ROUTES`]),
//! the tenant reads ([`TENANT_READ_ROUTES`]), the principal reads
//! ([`PRINCIPAL_READ_ROUTES`]), the service identity reads
//! ([`SERVICE_READ_ROUTES`]), the principal binding reads
//! ([`BINDING_READ_ROUTES`]), the service grant reads
//! ([`GRANT_READ_ROUTES`]), the issuer key reads
//! ([`ISSUER_KEY_READ_ROUTES`]) and the writes of S4-1, S4-2, S4-3, S5d, the
//! egress allowlist, S10a-1, S10a-2, S10a-3, S10a-4, S10a-5, S10a-6,
//! S10a-7, S10a-8, S10a-9, the keyset parent and the issuer keys
//! ([`ADMIN_WRITE_ROUTES`]),
//! and the dry runs of the writes ([`ADMIN_DRY_RUN_ROUTES`], see "Dry
//! runs"):
//!
//! | Method | Path | Callers | Success |
//! | ------ | ---- | ------- | ------- |
//! | `GET` | `/admin/v1/operations/{operation}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/operations` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/operations/{operation}` | instance `security_admin`, the tenant's `auditor`, the requesting `trust_admin` | 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/operations` | the same; a `trust_admin` lists its own only | 200 |
//! | `POST` | `/admin/v1/operations/{operation}/approve` | instance `security_admin`, not the requester | 200 |
//! | `POST` | `/admin/v1/operations/{operation}/cancel` | the requester (an instance `security_admin`) | 200 |
//! | `POST` | `/admin/v1/operations/{operation}/reject` | instance `security_admin`, not the requester | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/operations/{operation}/approve` | instance `security_admin`, not the requester | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/operations/{operation}/cancel` | the requester (the tenant's `trust_admin`) | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/operations/{operation}/reject` | instance `security_admin`, not the requester | 200 |
//! | `GET` | `/admin/v1/instance-security-policy` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/instance-security-policy` | instance `security_admin` | 200 applied, 202 pending |
//! | `GET` | `/admin/v1/instance-identity` | every authenticated operator: any enabled role binding, instance or on an enabled tenant | 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/keysets` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/keysets` | the tenant's `trust_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/tenants/{tenant}/keysets/{keyset}` | the tenant's `trust_admin` | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}/keysets/{keyset}` | the tenant's `trust_admin` | re-enable: 200 applied, 202 pending; any other: 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/keysets/{keyset}/versions` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/keysets/{keyset}/versions` | the tenant's `trust_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/tenants/{tenant}/keysets/{keyset}/versions/{version}` | the tenant's `trust_admin` | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}/keysets/{keyset}/versions/{version}` | the tenant's `trust_admin` | enable: 200 applied, 202 pending; disable: 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/trust-sources` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/trust-sources` | the tenant's `trust_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/tenants/{tenant}/trust-sources/{source}` | the tenant's `trust_admin` | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}/trust-sources/{source}` | the tenant's `trust_admin` | widening: 200 applied, 202 pending; disable-only: 200 |
//! | `GET` | `/admin/v1/operators` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/operators` | instance `security_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/operators/{admin}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/operators/{admin}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/operators/{admin}/credentials` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/operators/{admin}/credentials` | instance `security_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/operators/{admin}/credentials/{credential}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/operators/{admin}/credentials/{credential}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/operator-roles` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/operator-roles` | instance `security_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/operator-roles/{binding}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/operator-roles/{binding}` | instance `security_admin` | enable: 200 applied, 202 pending; disable: 200 |
//! | `GET` | `/admin/v1/egress-allowlist` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/egress-allowlist` | instance `security_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/egress-allowlist/{entry}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/egress-allowlist/{entry}` | instance `security_admin` | enable: 200 applied, 202 pending; disable: 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/egress-allowlist` | the tenant's `trust_admin` or `auditor` | 200 |
//! | `GET` | `/admin/v1/resource-servers` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/resource-servers` | instance `security_admin` | 201 |
//! | `GET` | `/admin/v1/resource-servers/{rs}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/resource-servers/{rs}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/resource-servers/{rs}/tenant-assignments` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/resource-servers/{rs}/tenant-assignments` | instance `security_admin` | 201 |
//! | `GET` | `/admin/v1/resource-servers/{rs}/tenant-assignments/{assignment}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/resource-servers/{rs}/tenant-assignments/{assignment}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/resource-servers/{rs}/actions` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/resource-servers/{rs}/actions` | instance `security_admin` | 201 |
//! | `GET` | `/admin/v1/resource-servers/{rs}/actions/{action}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/resource-servers/{rs}/actions/{action}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/resource-servers/{rs}/checker-identities` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/resource-servers/{rs}/checker-identities` | instance `security_admin` | 201 |
//! | `GET` | `/admin/v1/resource-servers/{rs}/checker-identities/{checker}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/resource-servers/{rs}/checker-identities/{checker}` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/resource-servers/{rs}/checker-identities/{checker}/tenants` | instance `security_admin` | 200 |
//! | `DELETE` | `/admin/v1/resource-servers/{rs}/checker-identities/{checker}/tenants/{tenant}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/tenants` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/tenants` | instance `security_admin` | 201 |
//! | `GET` | `/admin/v1/tenants/{tenant}` | instance `security_admin`, every tenant role of `{tenant}` (`trust_admin`, `client_admin`, `provider_admin`, `auditor`) | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}` | instance `security_admin` | 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/principals` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/principals` | the tenant's `trust_admin` | 201 |
//! | `GET` | `/admin/v1/tenants/{tenant}/principals/{principal}` | the tenant's `trust_admin` | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}/principals/{principal}` | the tenant's `trust_admin` | 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/services` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/services` | the tenant's `trust_admin` | 201 |
//! | `GET` | `/admin/v1/tenants/{tenant}/services/{service}` | the tenant's `trust_admin` | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}/services/{service}` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/services/{service}/audiences` | the tenant's `trust_admin` | 200 |
//! | `DELETE` | `/admin/v1/tenants/{tenant}/services/{service}/audiences/{rs}` | the tenant's `trust_admin` | 200 |
//! | `GET` | `/admin/v1/tenants/{tenant}/bindings` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/bindings` | the tenant's `trust_admin` | 201 applied, 202 pending |
//! | `GET` | `/admin/v1/tenants/{tenant}/bindings/{binding}` | the tenant's `trust_admin` | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}/bindings/{binding}` | the tenant's `trust_admin` | widening: 200 applied, 202 pending; disable-only: 200 |
//! | `DELETE` | `/admin/v1/tenants/{tenant}/bindings/{binding}` | the tenant's `trust_admin` | 200 applied, 202 pending |
//! | `GET` | `/admin/v1/tenants/{tenant}/grants` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/grants` | the tenant's `trust_admin` | 201 applied, 202 pending; a dormant impersonation create: 201 |
//! | `GET` | `/admin/v1/tenants/{tenant}/grants/{grant}` | the tenant's `trust_admin` | 200 |
//! | `PATCH` | `/admin/v1/tenants/{tenant}/grants/{grant}` | the tenant's `trust_admin` | widening: 200 applied, 202 pending; disable-only: 200 |
//! | `DELETE` | `/admin/v1/tenants/{tenant}/grants/{grant}` | the tenant's `trust_admin` | 200 applied, 202 pending |
//! | `POST` | `/admin/v1/tenants/{tenant}/grants/{grant}/bindings` | the tenant's `trust_admin` | 200 applied, 202 pending |
//! | `DELETE` | `/admin/v1/tenants/{tenant}/grants/{grant}/bindings/{binding}` | the tenant's `trust_admin` | 200 |
//! | `POST` | `/admin/v1/tenants/{tenant}/grants/{grant}/audiences` | the tenant's `trust_admin` | 200 applied, 202 pending |
//! | `DELETE` | `/admin/v1/tenants/{tenant}/grants/{grant}/audiences/{rs}` | the tenant's `trust_admin` | 200 |
//! | `GET` | `/admin/v1/issuer-keys` | instance `security_admin` | 200 |
//! | `POST` | `/admin/v1/issuer-keys` | instance `security_admin` | 201 |
//! | `GET` | `/admin/v1/issuer-keys/{kid}` | instance `security_admin` | 200 |
//! | `PATCH` | `/admin/v1/issuer-keys/{kid}` | instance `security_admin` | 200 |
//! | the write's | `/admin/v1/dry-run/` and the rest of a write's path, every write above but an operation's approve, cancel and reject | the write's | 200 |
//!
//! No other write is exposed: none of the audited workload writes of
//! [`crate::admin`] (S3a) but the resource server's create, update and
//! disable (S10a-1), the audience tenant assignment's (S10a-2), the
//! resource action's create and update (S10a-3; its disable has no route,
//! the action `PATCH` having no short form), the checker's create,
//! update and tenant set add and remove (S10a-4; its disable has no route
//! either, the checker `PATCH` having no short form) and the tenant's
//! update and disable (S10a-5) and create (S10a-6, with the IR-034
//! generator), the workload principal's create, update and disable, the
//! service identity's (with its service principal) and the service
//! identity's audience add and remove (S10a-7), the principal binding's
//! create, update, disable and delete (S10a-8), and the service grant's
//! create, update, disable, delete and allowed binding and audience add and
//! remove (S10a-9; the other workload routes are the later slices of
//! `docs/proposals/workload-admin-routes.md`); and no operator identity
//! re-enable (no such write exists). The keyset parent's create and update
//! ([`crate::trust::keyset_parent`]) are exposed by the keyset routes (see
//! "Keysets"). The
//! single-object
//! `GET`s served are an operation's, a trust source's, a keyset's, a keyset
//! version's,
//! an operator's, a credential's, a role binding's, an egress allowlist
//! entry's, a resource server's, a tenant assignment's, a resource action's,
//! a checker's, a tenant's, a workload or service principal's, a service
//! identity's, a principal binding's, a service grant's and the instance
//! security policy's, the one row of its table; each answers the bare
//! object the family's writes answer. The instance-identity read answers
//! the one member `instance_id` of that row, which no write answers alone. Later slices add their routes in [`admin_router`]
//! (it says where) and in [`ADMIN_WRITE_ROUTES`] (a unit test pins the one
//! to the other), each registered with its route class (the phases its
//! handler waits through, which pick the serve loop's request deadline; the
//! serve loop classifies a request from the same registration), each on
//! the request layer of "Writes" below and with its error family's mapping
//! below.
//!
//! # Routes
//!
//! The reads are the operation library's read path (the crate-private
//! `read_operation_in` and `list_operations_in` of [`crate::operation`]),
//! run in the router's bounded read transaction (see "The transaction"
//! under "Writes"), which is ended before the records are built; see that
//! read path's module docs for who may read what. The single read returns an operation in any state; the list
//! returns the open ones (unconsumed, unrevoked, unexpired at the server's
//! clock) by ID byte-wise. A response body is one operation:
//!
//! ```json
//! {"id": "...", "tenant_id": "..." | null, "actor_id": "...",
//!  "kind": "trust_source_create", "request_digest": "<base64url>",
//!  "expected_revision": 3, "expires_at": 1790086400123456,
//!  "plan": "{\"requester_credential_id\":\"...\"}",
//!  "outcome": "pending", "revision": 1}
//! ```
//!
//! or a page, `{"operations": [...], "next": "<last ID>" | null}`, whose
//! `next` is the page's last ID exactly when an open operation the caller
//! may read follows it, else `null`: a full page with nothing behind it has
//! `next` `null`, and a short page is not the last unless `next` is `null`.
//! The page budget is 1 MiB (1048576 bytes) of the page body as written,
//! its envelope, each operation, the commas and `next` included, as for the
//! keyset versions read and the trust sources list: the list fetches the
//! leading operations whose PostgreSQL estimate (`row_to_json` of the
//! object's members with the plan as text, and the ID, which only bounds
//! what it loads) sums to at most 1 MiB, then leaves out the trailing ones
//! the body as written does not fit. So a page may end early on either
//! cutoff, the estimate or the written size, and `next` is the signal to
//! continue. A page always holds its first operation, so a page body is at
//! most 1 MiB except a page of one operation, listed alone whatever its
//! size (its `next` by the same rule). A stored operation without its whole
//! digest envelope, among those a page reads, fails the whole page with
//! 500 `server_error`.
//! `plan` is the canonical text the digest preimage embeds, as a string
//! (D29: a plan integer may exceed
//! 2^53), `expires_at` the preimage's integer microseconds, and
//! `request_digest` the stored 32 bytes in canonical unpadded base64url (43
//! characters; inferred, as
//! the second-approver proposal, section 2), so a client recomputes the
//! digest from the response alone. A list takes `limit` (default
//! [`operations::DEFAULT_PAGE_SIZE`], clamped to `1..=500` as every
//! registry [`Page`](crate::persistence::registry::Page)) and `after`, the
//! cursor; another query parameter, a repeated one, a `limit` that is not
//! an unsigned 32-bit integer and a cursor with a NUL character are 400
//! `invalid_request` (inferred: the parameter names and the default).
//!
//! Every response of the router carries `Cache-Control: no-store`
//! (inferred: an operation's digest and plan are not for caches, as ERR-051
//! to ERR-053 ask of the other credential-bearing responses). An unknown
//! path or method under the router is 401 without a peer and 404
//! `not_found` with one (inferred). No response of the router carries an
//! `Allow` header (the layer of `no-store` removes the one `axum` adds to
//! the answer of a method a path does not serve), so a wrong method is the
//! same neutral answer as an unknown path (lead, 2026-12-12). `GET` is the
//! only method of a read
//! route (a path that is also a write's, such as `/admin/v1/operators`,
//! an operator's, a tenant's keysets, a keyset's, the keyset versions path,
//! a version's, a trust source's,
//! the egress allowlist, an entry's, the resource servers, a resource
//! server's, a server's tenant assignments, an assignment's, a server's
//! actions, an action's, a server's checkers, a checker's, a tenant's, a
//! tenant's principals, a principal's, a tenant's services, a service's, a
//! tenant's bindings, a binding's, a tenant's grants, a grant's or the
//! instance security policy's, has that write's one method too; a
//! binding's and a grant's have two, `PATCH` and `DELETE`):
//! `HEAD`,
//! which `axum` would otherwise answer with the `GET` handler, goes to that
//! same fallback (inferred: a `HEAD` would run the whole read for no body).
//!
//! # Writes
//!
//! The request layer every write route is built on (S4-0; the contract's
//! write conventions, public-api section 7.1). The routes of S4-1, S4-2,
//! S4-3, S5d, the egress allowlist, S10a-1, S10a-2, S10a-3, S10a-4,
//! S10a-5, S10a-6, S10a-7, S10a-8, S10a-9 and the keyset parent use it;
//! the unit tests also run it on test-only routes that the production
//! router does not have. A write route has one method, `POST`, `PATCH`,
//! `PUT` or `DELETE`; its other methods, `HEAD` included, are the
//! fallback's, but for a `GET` of a read on the same path (an operator
//! list or single-object read, a keyset read, a keyset version read, a trust sources
//! read, an egress allowlist read, a resource server read, a tenant
//! assignment read, a resource action read, a checker read, a tenant read,
//! a principal read, a service identity read, a principal binding read, a
//! service grant read, the instance security policy's read).
//!
//! **The request.** A write handler's body extractor (`AdminWrite` in
//! `write`) takes the [`AdminPeer`] first (401 without one), checks the
//! query, `Content-Type` and path segments, then the credential in a bounded read
//! transaction of its own (401 for one that authenticates no one, so none
//! of its body is read), then the body's raw bytes up to a bound,
//! [`WRITE_BODY_LIMIT`] (64 KiB) or a route's own ([`KEYSET_UPLOAD_BODY_LIMIT`],
//! 128 KiB, for a keyset version upload), counted before any parse. The
//! request names exactly one `Content-Type`, whose media type is exactly
//! `application/json` (ASCII case-insensitive, parameters such as
//! `charset` allowed; not `application/merge-patch+json` or another
//! `application/*+json`, which `axum`'s `Json` would take), and no query
//! (a write takes no query parameter: any query component, an empty one
//! included, is refused). The body is one JSON object (not an array, which
//! `serde` would read into a struct by position) whose type refuses
//! unknown members at every level (`#[serde(deny_unknown_fields)]`), a
//! read-only one included; a NUL character in any string or member name, a
//! member named twice in one object, a missing member and a value of the
//! wrong type are refused too. Every nullable member of a write body is
//! required unless the contract names it optional: its `Option` takes
//! `#[serde(deserialize_with = "required")]` (`required` in `write`), so a
//! missing member is refused where `serde` alone would read it as `null`
//! (a `PATCH` leaving out `ca_bundle_ref` must not clear it). Each of these
//! is 400 `invalid_request`, an oversize body included (not 413: each code
//! has one status), and comes from the request's bytes alone: the query
//! and `Content-Type` refusals before the store is read, the others after
//! the extractor's credential check and before the write's transaction. A
//! write handler takes its path as `Result<Path<_>,
//! PathRejection>` (a query, were one allowed, as `Result<Query<_>,
//! QueryRejection>`), never a plain `Path<_>`: `axum` runs the path
//! extractor before the body extractor, so a plain one would refuse a
//! malformed segment with its own 400 `text/plain` before the peer is
//! checked. The handler maps it with `parameter` (in `write`), after the
//! peer: 401 without one, then 400 `invalid_request`; a decoded segment
//! with a NUL character (`%00`), which no stored ID holds and PostgreSQL
//! cannot take as text, is 400 too (`no_nul` in `write`). An update names the
//! revision it expects as the body member `expected_revision` (an
//! integer), never as an `If-Match` header: the one request header a file
//! of this module reads is `Content-Type` (in `write`). A `PATCH` replaces
//! every mutable member of the object (the body names them all), not a
//! merge. A widening write's acknowledgement is the optional boolean
//! `acknowledge_widening`, false when absent and never implied by another
//! member.
//!
//! **The transaction** (`run_write` in `write`): `BEGIN ISOLATION LEVEL
//! READ COMMITTED`, stated rather than taken from the database's default
//! (the library writes refuse any other level); then its `lock_timeout`
//! and `statement_timeout`, for that transaction only (`set_config` with
//! `is_local` true, as the registry mirror sets its own), before any other
//! statement: each the minimum of the session's own setting (the login
//! role's or the database's, 0 meaning none; a setting on the `NOLOGIN` group
//! role is not applied to its members, and a startup option of the
//! connection overrides a stricter role value) and [`AdminState`]'s bound,
//! [`DEFAULT_LOCK_TIMEOUT`] (5 s) and [`DEFAULT_STATEMENT_TIMEOUT`] (30 s)
//! by default ([`effective_bound`]; lead decision, 2026-12-12; tasks, "S7
//! router hardening", admin write timeouts), so a stricter role setting is
//! never overridden. One wait is the exception: a write of an issuer key
//! waits for the instance's authority key under timeouts of at least
//! [`KEY_WAIT_FLOOR`](crate::admin::issuer_key::KEY_WAIT_FLOOR), and its
//! transaction's bounds are restored once it holds the key (public-api
//! API-162). The bounds' variables are parsed by
//! [`AdminTimeouts::from_lookup`] and taken by
//! [`AdminState::with_timeouts`]; no listener reads them until the S7
//! listener's configuration does, and the request deadline it will apply
//! is [`request_deadline`]. So a session that holds a row the
//! write locks (an operator, the policy, a tenant, the object, an
//! operation or the audit head) and never finishes cannot block a write,
//! the incident path's disable of a trust source included, longer than the
//! bound: the wait fails with `55P03` (or `57014`), 503 `auth_unavailable`
//! with `Retry-After: 1`, and the transaction rolls back, whichever
//! statement it stopped, so nothing is written. Every `GET` reads in one
//! transaction bounded the same way
//! (S7 note, 2(c)): `BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY`
//! (stated in `BEGIN`: PostgreSQL refuses a `SET TRANSACTION` after the
//! first query), then the same timeouts' statement with the same bounds,
//! then the anchored check (see "401 versus 403"), before the caller's
//! binding is read; the operation reads run in that transaction too, the
//! anchored check before the library's authorization. A read takes no row lock, so only a table lock that
//! conflicts with it (an `ACCESS EXCLUSIVE` one, a migration's or a `LOCK
//! TABLE`) holds it, and then no longer than the bound: the same 503
//! `auth_unavailable` with `Retry-After: 1` (a read writes nothing, so a
//! retry is safe). So do the reads a write runs before its transaction,
//! each in such a read transaction of its own, ended before the handler
//! goes on: the body extractor's credential check of every write with a
//! body, and the approve's approval reads (`prepare_approval`'s, whose
//! plan is parsed only once that transaction has ended, so a keyset
//! create's parse waits for a Stage A worker holding no connection); a
//! wait past a bound there is the same 503 with `Retry-After: 1`, before
//! anything is written. Every 503 from the credential check or the approve's
//! read carries `Retry-After: 1`, a pool or connection failure included.
//! The approve's read authenticates the credential again in its own
//! transaction, so one revoked since the check is 401, not the approver's
//! 403. Then, in the write's transaction (after those
//! bounded pre-reads have ended, and after its own timeouts' statement),
//! the anchored check (D5; see "401 versus 403") and
//! [`authenticate_operator`](crate::persistence::registry::authenticate_operator)
//! again, a credential outside the peer's trust anchor references or not
//! usable being 401, the bytes of no peer; then the write's new IDs from [`AdminState`]'s
//! generator ([`RandomIds`] in production; a failure is 500, D1); then the
//! one library call, with the state's allowed algorithm set (interim:
//! [`DEFAULT_ALLOWED_ALGORITHMS`], OQ-TP-3). `COMMIT` on `Ok`, `ROLLBACK` on
//! any error, which maps through its family's function below and, when it
//! is a 5xx, is logged with its `Debug` only. A `COMMIT` that fails with a
//! SQLSTATE maps through
//! [`from_registry`] as the same error in any other step would (a deferred
//! constraint as its family). A `40001` or `40P01` (serialization failure,
//! deadlock), in any step or at `COMMIT`, is therefore 503 with
//! `Retry-After: 1`; the server does not retry it. Only a `COMMIT` that
//! fails with no SQLSTATE (an I/O failure, a closed connection), answered
//! by the write layer itself, or with a SQLSTATE of class `08` or `57P0x`,
//! which [`from_registry`] maps so, is 503 without `Retry-After`, an
//! unknown outcome; any other SQLSTATE at `COMMIT` is the server's answer
//! that it rolled back. A client cannot tell an unknown outcome from
//! another 503 without `Retry-After`, so after any of them to a write it
//! reads before it writes again (an update reads the object; a create,
//! whose ID it does not know, searches for it by its natural key; an
//! approve, cancel or reject reads the operation). A natural key is a hint,
//! not proof (API-162): only a unique key that no update changes and whose
//! object no write deletes (a resource server's audience, an assignment's
//! server and tenant, an action's server and name, an egress entry's
//! purpose and destination, an operator credential's public identity, a
//! role binding's operator, role and tenant) keeps a replayed create from
//! making a second object (409 `conflict` when the replay applies at once),
//! and even then the object found may be another writer's, the same members
//! included: a match ends the retries but does not show that this request
//! made it. A gated create
//! of an egress entry, an operator, a credential or a role binding reads no
//! unique key at the request: its replay is 202, another pending operation,
//! even when the key is taken (the approval is 409 `not_approvable` and it
//! stays pending), so the client reads its open instance operations before
//! it looks for the object. A key an update changes (a workload principal's
//! name, a service identity's and its service principal's names, a
//! checker's `public_mtls_identity`, a trust source's name) proves nothing:
//! the create may have applied and been renamed before the search, and a
//! replay can then make a second object or, gated, queue another
//! operation. For those, as for a tenant create, which
//! has no natural key (names may repeat), the result stays unknown: no
//! automatic retry, and an operator reconciles before any new create.
//!
//! **The response** (`Written` in `write`): an applied create is 201 and an
//! applied update 200, `{"result":"applied","object":{...}}`, the object
//! with its new `revision`; an applied delete is 200 with the removed
//! object as it was, at the expected revision, and no new one (as
//! [`delete_service_grant`](crate::admin::delete_service_grant) returns
//! it); a write that a second approver must approve is 202,
//! `{"result":"pending","operation":{...}}`, and changes no target object.
//! Never 204 or 304.
//!
//! # Approve, cancel and reject
//!
//! [`crate::operation`]'s [`approve_operation`](crate::operation::approve_operation),
//! [`cancel_operation`](crate::operation::cancel_operation) and
//! [`reject_operation`](crate::operation::reject_operation), each on the
//! instance path (an instance operation) and on a tenant's (that tenant's
//! operations), in `approvals`. Who may do what, and every refusal, is the
//! library's: see its module docs.
//!
//! **The approve** takes `{"request_digest":"<base64url>",
//! "expected_revision":<integer>}`, both required and nothing else: the
//! digest and the revision the operation reads return, echoed (a digest
//! that is not canonical unpadded base64url of exactly 32 bytes is 400). It
//! authenticates the peer's credential (401; the anchored check first, see
//! "401 versus 403") in a bounded read transaction of its own, runs the
//! reads of [`prepare_approval`](crate::operation::prepare_approval) in
//! another (the anchored check again at their entry),
//! ended before the plan is parsed (a keyset create's projection is parsed
//! in full, on the Stage A pool, with no transaction open and no lock
//! held; see "The transaction"),
//! and then runs the write: `BEGIN ISOLATION LEVEL READ COMMITTED`, the
//! transaction's `lock_timeout` and `statement_timeout` (see "The
//! transaction"), the anchor and the credential again, four IDs (the
//! approve's operation, its event, the applied write's event and the signature algorithm
//! policy's flagged-use event, written only when the approved write uses a
//! flagged key), `approve_operation_with_flagged_event` with the state's
//! clock, and `COMMIT`. Nothing prepared is kept between requests. The answer is 200,
//! `{"result":"applied","operation_id":"<the approved operation>",
//! "object":{...}}`, the object the approval applied (see "Objects"). The
//! approve of a pending keyset version create or enable, of a pending
//! keyset create or re-enable (`trust_keyset_create`,
//! `trust_keyset_enable`; its object the keyset), of a pending trust
//! source create, or of a pending trust source update whose plan is not
//! disable-only, whose tenant was disabled since the request is 409
//! `tenant_disabled`, checked by the library after the approval's
//! authorization (an approver without the role, or the requester, is 403
//! first) and the operation's own checks; nothing is applied and the
//! operation stays pending, so the approve succeeds once the tenant is
//! enabled again (lead rulings, 2026-12-11). An approve of one of those
//! kinds whose plan the stored state refuses in a way the approver cannot
//! fix (a keyset, version or source that moved since the request, a name, cluster
//! or ID already taken, a version that would now overlap an enabled one or
//! pass the cap of enabled versions) is 409 `not_approvable`, as for the
//! operator kinds, not the direct write's `stale_revision` or `conflict`;
//! nothing is applied, and the operation stays pending, its cancel and
//! reject allowed (lead ruling, 2026-12-12).
//!
//! **The cancel and the reject** take exactly `{}`, two IDs (the revoking
//! operation and its event), and answer 200 `{"id":"<the operation>",
//! "outcome":"cancelled"}` or `"rejected"`. Only its requester cancels an
//! operation; another operator's cancel is 404 on a tenant path (one
//! `trust_admin` learns nothing of another's operations) and 403 on the
//! instance path, where the caller may read it anyway. An instance
//! `security_admin` other than the requester rejects. Both stay allowed in a
//! disabled tenant: they narrow.
//!
//! # The instance security policy
//!
//! In `policy`, for an instance `security_admin` only (the toggle's role
//! and scope, an enabled binding with no tenant: a tenant role's binding,
//! an instance `auditor`'s and a disabled one do not count).
//!
//! **The widening toggle**, `PATCH /admin/v1/instance-security-policy`,
//! takes
//! `{"widening_second_approver":<bool>,"expected_revision":<integer>}` and
//! the optional `acknowledge_widening`, which setting it to false needs
//! (422 without it); any other member, the policy's other columns
//! included, is 400. It runs
//! [`submit_widening_toggle`](crate::operation::submit_widening_toggle)
//! with two IDs: under `single_actor_mode` the toggle applies at once, 200
//! `{"result":"applied","object":<the policy>}`; otherwise it is a pending
//! `instance_security_policy_update` operation, 202
//! `{"result":"pending","operation":{...}}`, the operation as the reads
//! return it (read back in the write's transaction), which another
//! instance `security_admin` approves (200, the policy as the `object`).
//!
//! **The read**, `GET /admin/v1/instance-security-policy`
//! ([`POLICY_READ_ROUTES`]), answers 200 with the bare policy object (as
//! an operation read answers its operation), the object the toggle and the
//! approve of a toggle answer (see "Objects"), in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the binding (401 for a credential that
//! authenticates no one, a disabled one included, 403 for a usable one
//! without the binding), then the row. Its `revision` is what a toggle
//! echoes as `expected_revision`. It takes no query: one is ignored, as an
//! operation's single read ignores it. It has no 404 (one row per
//! instance): a missing row, before bootstrap has inserted it, is the
//! toggle's `PolicyUnavailable`, mapped as the toggle maps it (503
//! `auth_unavailable` with `Retry-After: 1`; see "Errors"), and
//! effectively unreachable for the same reason.
//!
//! # The instance identity
//!
//! In `identity` (public-api OQ-API-16, decided by the lead, 2026-12-03;
//! tasks section 13, "Instance identity read"): `GET
//! /admin/v1/instance-identity` ([`IDENTITY_READ_ROUTES`]) answers 200 with
//! exactly `{"instance_id":"<UUIDv7>"}`, the `instance_id` of the instance
//! security policy row (identity-registry IR-057), and no other member. The
//! workstation client reads it first on every connection and compares it
//! with the operator's bootstrap records before it sends a write (T13.10).
//!
//! Its caller is every authenticated operator: a usable credential whose
//! operator holds an enabled binding of any role, an instance one (a
//! `security_admin`'s or an instance `auditor`'s) or a tenant one on a
//! tenant whose status is `enabled`; a binding on a disabled tenant does
//! not count (the registry's crate-private `authorize_any_binding`), so
//! API-002's role check still runs. It is the one instance path a
//! tenant role calls. The read runs as every other `GET`, in one
//! `REPEATABLE READ`, `READ ONLY` transaction bounded as "The transaction"
//! says (503 `auth_unavailable` with `Retry-After: 1` past a bound): the
//! anchored check (401), then the binding (401 for a credential that
//! authenticates no one, a disabled or revoked one included, 403 for a
//! usable one without a binding that counts), then the row. It writes
//! nothing, and takes no query: one is ignored, as on the policy's read.
//!
//! It has no 404 (one row per instance, and the path names no object): a
//! stored `instance_id` that is not a lowercase hyphenated UUIDv7 (the
//! database checks only its length) is 500 `server_error`, a
//! data-integrity state that no retry clears (inferred, then ratified by
//! the lead: public-api OQ-API-16). A missing row is 503
//! `auth_unavailable` for a peer whose anchor matches, since the anchored
//! check reads the row first (see "Errors"); only past the test-only
//! unchecked peer does the read itself answer it, 500. Neither is
//! reachable through the service:
//! the start writes the row with a generated UUIDv7, and bootstrap, which
//! enrolls the first operator, refuses any other `instance_id`.
//!
//! # Keysets
//!
//! In `keyset_parents`, for the tenant's `trust_admin` only: the keyset
//! itself, the tenant-owned parent of its versions (T11.9), written by
//! [`submit_create_keyset`](crate::trust::submit_create_keyset) and
//! [`submit_update_keyset`](crate::trust::submit_update_keyset), which
//! decide the authorization, the gate, the disabled tenant's rule, the
//! `0004` checks and the event; the routes add only the request layer and
//! the answer. The tenant is the path's, never the body's.
//!
//! **The create** (`POST /admin/v1/tenants/{tenant}/keysets`) takes
//! `{"name":"<name>","status":"enabled"|"disabled"}`, both required, and the
//! optional `acknowledge_widening`; the ID is generated
//! ([`IdKind::TrustKeyset`](crate::ids::IdKind::TrustKeyset)), so an `id`,
//! a `tenant_id` or any other member is 400. Every create widens, a
//! disabled one included: 422 without the acknowledgement, then 201
//! `{"result":"applied","object":<the keyset>}` or 202
//! `{"result":"pending","operation":{...}}`, a pending
//! `trust_keyset_create`. Three IDs: the keyset, the operation and the
//! event.
//!
//! **The update** (`PATCH .../keysets/{keyset}`) takes
//! `{"name":"<name>","status":"enabled"|"disabled","expected_revision":<integer>}`,
//! all required (a full replace of the two mutable members; there is no
//! short status-only form of public-api API-157 here), and the optional `acknowledge_widening`. The library classifies
//! it on the stored row, under its lock and after the revision check: a
//! re-enable (a disabled keyset made enabled, renamed or not) is gated as a
//! create, 200 applied or 202 a pending `trust_keyset_enable`; any other
//! update (a rename, a disable, both, an unchanged write) is 200 at once,
//! the acknowledgement not read. In a disabled tenant a create, a re-enable
//! and an update that is not disable-only are 409 `tenant_disabled`; a
//! disable-only update (the status `disabled`, the name the stored one) is
//! allowed. A keyset the path's tenant does not hold is 404, after the
//! authorization; another revision is 409 `stale_revision`; a name the
//! tenant already holds is 409 `conflict`. Two IDs: the operation and the
//! event.
//!
//! **The reads** (`GET .../keysets`, a page by ID byte-wise with the query
//! of the operation lists and a 1 MiB page budget as the keyset versions
//! read, `{"keysets":[...],"next":"<last ID>"|null}`; `GET
//! .../keysets/{keyset}`, the bare keyset, 404 when the path's tenant does
//! not hold it) run as the keyset versions reads: the `trust_admin` binding
//! in one `REPEATABLE READ`, `READ ONLY` transaction, then the rows. Neither
//! reads the tenant's status, so a disabled tenant's keysets stay readable.
//! A keyset is the object its writes and the approve of its operations
//! answer (see "Objects").
//!
//! # Keyset versions
//!
//! In `keysets`, for the tenant's `trust_admin` only; the tenant and the
//! keyset are the path's, never the body's (the body names neither), and
//! the version's ID is generated. Every create and every enable is widening
//! (the second-approver proposal, section 1): it needs
//! `acknowledge_widening` (422 without it), and the library's gate decides
//! whether it applies at once (`widening_second_approver` off, or
//! `single_actor_mode` with a requester who is also an instance
//! `security_admin`) or waits for an instance `security_admin` to approve
//! it on the tenant's approve path.
//!
//! **The create** (`POST .../keysets/{keyset}/versions`) takes
//! `{"public_jwks":{...},"effective_at":<integer>,"expires_at":<integer>|null,
//! "status":"enabled"|"disabled","provenance":{...}}`, all required, and the
//! optional `acknowledge_widening`, under the upload's bound,
//! [`KEYSET_UPLOAD_BODY_LIMIT`]. A `status`, here and in the enable's and
//! disable's body, is one of those two JSON strings, parsed as the registry
//! parses a stored status; anything else (another string, `null`, a number,
//! an object such as `{"enabled":null}`) is 400. The times are whole microseconds since the
//! Unix epoch (as an operation's `expires_at`), within the range the
//! registry stores; an `expires_at` not after `effective_at` is 400 from
//! the request's bytes, whatever the gate. The body extractor has
//! authenticated the peer's credential (401) in a bounded read transaction
//! of its own, ended before the body is read (see "The request"); the
//! handler runs
//! [`validate_upload`](crate::trust::validate_upload) of the raw set against
//! the state's allowed algorithms on the Stage A pool, outside any
//! transaction (a set the upload checks refuse is 400), and then the write
//! (its timeouts set first, see "The transaction"): four IDs (the version,
//! the operation, the event and the signature algorithm policy's
//! flagged-use event, written only when an applied create uses a flagged
//! key) and
//! [`submit_create_version`](crate::trust::submit_create_version) with the
//! same allowed set. Applied, 201 `{"result":"applied","object":<the
//! version>}`; pending, 202 `{"result":"pending","operation":{...}}`, the
//! operation as the reads return it.
//!
//! **The enable and the disable** (`PATCH .../versions/{version}`) take
//! `{"status":"enabled"|"disabled","expected_revision":<integer>}` and the
//! optional `acknowledge_widening`; a version's other members are
//! immutable, so any other member is 400. `"enabled"` runs
//! [`submit_enable_version`](crate::trust::submit_enable_version) with two
//! IDs (200 applied or 202 pending); `"disabled"` runs
//! [`disable_version`](crate::trust::disable_version) with one, never gated
//! and needing no acknowledgement (200). A version that is not on the
//! path's keyset is 404, the bytes of a missing one: the check runs after
//! the library call, which authorized the caller for the tenant first, and
//! a refusal rolls the write back. It runs when the call succeeded, and
//! when it failed with an error that only a read of the version can give
//! (`StaleRevision`, `Overlap`, `TooManyEnabledVersions`, `StoredVersion`,
//! `StoredFingerprintMismatch`), so that such an error never says that a
//! version of another keyset exists; never on another error, which can
//! come before the authorization (a retryable store error there must not
//! become a 404 that tells an unauthorized caller what the tenant holds).
//!
//! A create or an enable in a disabled tenant is 409 `tenant_disabled`,
//! checked by the library after the authorization and the gate's flag and
//! policy steps, before any target is read; a disable is allowed. The
//! approve of a pending create or enable is checked again (see "Approve,
//! cancel and reject").
//!
//! **The versions read** (`GET .../keysets/{keyset}/versions`) is one page
//! of the keyset's versions by ID byte-wise, enabled and disabled alike,
//! `{"versions": [...], "next": "<last ID>" | null}`, with the query of the
//! operation lists (`limit`, default [`DEFAULT_PAGE_SIZE`], clamped to
//! `1..=500`, and the cursor `after`; the same 400s). The page budget is
//! 1 MiB of the page body as written: the read fetches the leading
//! versions whose `provenance`, as PostgreSQL prints the `jsonb` text (an
//! estimate that only bounds the fetch: a number beyond the 64-bit integers
//! reads back longer than PostgreSQL writes it), sums to at most 1 MiB,
//! then measures each version's object as it writes it and leaves out the
//! trailing versions while the body, its envelope, commas and `next`
//! included, passes the budget. A page always lists its first version, so
//! a page body is at most 1 MiB except a page of one version, listed alone
//! whatever its size.
//! Its `next` is the page's last ID exactly when a version follows it, and
//! `null` otherwise: as for the trust sources list and the operation
//! lists, a full page with nothing behind it has `next` `null`, and a
//! short page is the last only when its `next` is `null`; a client follows
//! `next` until it is `null`. The page
//! is read without the key sets (the registry's version summaries: no
//! statement selects `public_jwks`), and no version's `provenance` past
//! the fetch bound is fetched (its size is measured in SQL). Each element
//! is the object a create, an enable, a disable and the approve of a version
//! answer, built by the same type (see "Objects"), so the shapes cannot
//! drift: `fingerprint`, `effective_at`, `expires_at`, `status`,
//! `revision` and the rest, never the key set. Only the tenant's
//! `trust_admin` reads it (inferred: the keysets row of public-api names
//! that role for the keysets' `GET` and the version row names no other),
//! in one `REPEATABLE READ`, `READ ONLY` transaction: the binding (401 for a
//! credential that authenticates no one, 403 for a usable one without it),
//! then the keyset in the path's tenant (404), then the page. It reads no
//! tenant status: a disabled tenant's versions stay readable (inferred: a
//! read narrows nothing, as a disable stays allowed there). A client that
//! lost a create's answer finds the version here by its `fingerprint`,
//! `effective_at` and `expires_at` (public-api API-162).
//!
//! **The version read** (`GET .../versions/{version}`) answers 200 with the
//! bare version object (as an operation read answers its operation), the
//! object the page lists and a create, an enable, a disable and the approve
//! answer, built by the same type, never the key set (its statement does
//! not select `public_jwks`). Its checks are the versions read's, in its
//! order, in one such transaction: the binding (401, 403, on another
//! tenant's path and on a tenant that does not exist), then the keyset in
//! the path's tenant (404), then the version on that keyset (404: a version
//! of another keyset or tenant is the bytes of a missing one). It reads no
//! tenant status, and a query is ignored, as on a trust source's read. Its
//! `revision` is what an enable or a disable echoes.
//!
//! A tenant that does not exist is 403, as any tenant on which the caller
//! holds no `trust_admin` binding: the library (and the versions read)
//! authorizes before it reads any target, so a status never says whether a
//! tenant exists. A keyset or a version missing from the path's tenant is
//! 404.
//!
//! # Trust sources
//!
//! In `sources` (S4-2), for the tenant's `trust_admin` only, on
//! [`submit_create_source`](crate::trust::submit_create_source) and
//! [`submit_update_source`](crate::trust::submit_update_source), which
//! authorize, classify, gate, check and audit (see the module docs of
//! [`crate::trust::source`]); a route adds the request layer and nothing
//! else. The tenant is the path's, never the body's (a `tenant_id` member
//! is unknown, 400), and the source's ID is generated. So is a
//! `kubernetes_token_review` source's `cluster_id` (an
//! [`IdKind::TrustSourceCluster`](crate::ids::IdKind::TrustSourceCluster)
//! ID; OQ-ADR011-1, lead review of S4-2): it names the source's own
//! enrolment of a cluster, so two tenants, or one tenant's two sources,
//! enrol one physical cluster each under its own `cluster_id`, and no
//! tenant can take or probe another's. Every other kind has none.
//!
//! **The create** (`POST .../trust-sources`) takes every member of the
//! source but its ID, its tenant and its `cluster_id` (each unknown here,
//! 400, `null` included), all required, the nullable ones as `null` where
//! the kind leaves them unset:
//! `{"name","kind","exact_issuer","discovery_url","jwks_keyset_id",
//! "token_review_endpoint","ca_bundle_ref","ca_fingerprint",
//! "reviewer_credential_ref","review_timeout_ms","audiences","algorithms",
//! "proof_bounds","assertion_profile","stale_revocation_acknowledged",
//! "replay_mode","status"}`, and the optional `acknowledge_widening`. Every
//! create is widening, a disabled one included (422 without the
//! acknowledgement): applied at once, 201 `{"result":"applied","object":<the
//! source>}`, or pending, 202 with a `trust_source_create` operation whose
//! plan holds every member of the new source, its ID included.
//!
//! **The update** (`PATCH .../trust-sources/{source}`) takes the fifteen
//! mutable members (the create's but `kind`, `jwks_keyset_id` and
//! `cluster_id`, which are immutable and so unknown members here, 400),
//! `expected_revision` and the optional `acknowledge_widening`; it
//! replaces every mutable member. Its class is the server's, from the
//! stored row, never the caller's (Q2): `"status":"disabled"` with the
//! other fourteen members equal to the stored row's is disable-only,
//! applied at once (200, its event's outcome `success`) without the
//! acknowledgement, whatever the gate, and needing no usable signature
//! algorithm policy of its own (over the listener the anchored check comes
//! first and is 503 for an unreadable one); any other update is widening, as a
//! create (422, then 200 applied or 202 with a `trust_source_update`
//! operation at the stored revision). A moved revision is 409
//! `stale_revision` (at the approve of a pending update, 409
//! `not_approvable`); a source missing from the path's tenant, another
//! tenant's included, is 404 (the source is read by the path's tenant and
//! its ID, after the authorization).
//!
//! **The short disable** (public-api API-157's one exception, lead ruling
//! 2026-12-11) is a `PATCH` body of exactly
//! `{"status":"disabled","expected_revision":n}`: a status-only update
//! ([`submit_disable_source`](crate::trust::submit_disable_source)), under
//! the update's locks in its order, that sets `status` `disabled` and the
//! revision one more and reads, classifies and writes no other member. It
//! is disable-only by construction: no acknowledgement, never gated, never
//! refused for the tenant's status (200, applied at once), with the same
//! authorization, 404, 409 `stale_revision`, audit event and answer as an
//! echoed disable. A body with any member more, the acknowledgement
//! included, is the full replace (400 for the members it lacks), and
//! `"enabled"` with the revision alone is 400. Whatever the stored
//! `proof_bounds` holds, the short disable applies (lead ruling,
//! 2026-12-11) and the stored value keeps its bytes. On a row whose
//! bounds hold a number beyond `f64` precision or range (raw SQL only),
//! its answer keeps an integer from `i64::MIN` to `u64::MAX` exact,
//! renders any other number beyond precision rounded (the nearest `f64`)
//! and one beyond range clamped to the largest finite `f64` of its sign;
//! bounds it cannot render (nested to `serde_json`'s recursion limit of
//! 128 or deeper, or otherwise undecodable) answer `"proof_bounds": null`.
//! The reads answer such a row the same way (see "The reads"); the full
//! replace reads such a row too, and is widening: no request's bounds
//! equal it (see `trust::source`, "The short disable").
//!
//! The object a create, an update and the approve of either answer is the
//! source (see "Objects"), built by one type. Before the authorization,
//! whoever asks: a value a plainly typed `CHECK` refuses (a non-positive
//! `review_timeout_ms`, an empty list or name; D27) is 400
//! `invalid_request` for both writes, and for a create only, before D27,
//! so is a destination that is not in canonical form and an algorithm name
//! the service does not know. After the authorization: an update checks
//! the syntax of each destination it changes and the name of each
//! algorithm it adds only once it has read the stored row (unchanged ones
//! are never refused), so those 400s come after the authorization, the 404
//! of a missing source and the 409 of a moved revision; for both writes an
//! algorithm name the signature algorithm policy refuses is 400, and a
//! destination with no enabled egress allowlist entry of its purpose is
//! 409 `conflict`. Then the database's other checks of the caller's own
//! values are 400, applied or pending alike, where the write's statement
//! runs them, so nothing is queued that no approve can apply (lead ruling,
//! 2026-12-24): a space or control character or more than 2048 bytes in a
//! free-text member, an ID over 255 bytes, a kind-specific member of
//! another kind, a profile, replay mode or stale revocation acknowledgement
//! the kind refuses. The checks that read stored rows refuse only when the
//! write applies: a name already used in the tenant is 409 `conflict` (at
//! the approve, 409 `not_approvable`), and a `jwks_keyset_id` the tenant
//! does not hold is 409 `conflict` (at the approve, 409 `not_approvable`);
//! a pending create checks neither. A tenant
//! that does not exist is 403, as a tenant on which the caller holds no
//! `trust_admin` binding.
//!
//! A create, and an update that is not disable-only, in a disabled tenant
//! is 409 `tenant_disabled`, applied or pending alike, and writes nothing
//! (lead ruling, 2026-12-11): a create's after the authorization, the
//! acknowledgement (422) and the gate's policy step, before the algorithm
//! names, the egress entries and the database's checks; an update's after
//! those and after the 404 of a missing source and the 409 of a moved
//! revision (only the stored row decides its class), before the 400s of
//! the members it changes and the entries. A disable-only update, the short
//! disable and the full replace alike, is never refused for it, an
//! already-disabled source's included. The approve of a pending create or
//! widening update is checked again (see "Approve, cancel and reject").
//! Neither write resolves `ca_bundle_ref` or `reviewer_credential_ref`
//! within the tenant's secret namespace: an open item (tasks, "S4 write
//! router: open tasks").
//!
//! **The reads** (`GET .../trust-sources` and `GET
//! .../trust-sources/{source}`, [`SOURCE_READ_ROUTES`]) are the tenant's
//! `trust_admin`'s only (the role of the writes; another role's read is an
//! open item of the tasks), in one `REPEATABLE READ`, `READ ONLY`
//! transaction: the binding (401 for a credential that authenticates no
//! one, 403 for a usable one without it, on another tenant's path and on a
//! tenant that does not exist), then the source or the page. The single
//! read answers 200 with the bare source object (as an operation read
//! answers its operation), the object the writes answer; a source the
//! path's tenant does not hold, another tenant's included, is 404, the
//! bytes of a missing one. The list is one page of the tenant's sources by
//! ID byte-wise, enabled and disabled alike, `{"sources": [...], "next":
//! "<last ID>" | null}`, with the query of the operation lists (`limit`,
//! default [`DEFAULT_PAGE_SIZE`], clamped to `1..=500`, and the cursor
//! `after`; the same 400s; no filter). The page budget is 1 MiB of the
//! page body as written: the read fetches the leading sources whose
//! PostgreSQL estimate (`row_to_json` of the row and its ID, which only
//! bounds the fetch: a number beyond the 64-bit integers reads back longer
//! than PostgreSQL writes it) sums to at most 1 MiB, then measures each
//! source's object as it writes it and leaves out the trailing sources
//! while the body, its envelope, commas and `next` included, passes the
//! budget. A page always lists its first source, so a page body is at most
//! 1 MiB except a page of one source, listed alone whatever its size (a
//! source's `audiences`, `algorithms` and `proof_bounds` have no bound in
//! the database). Its `next` is as the keyset versions read's: the page's
//! last ID exactly when a source follows it, else `null`, a full page with
//! nothing behind it included. Both reads read `proof_bounds` as its
//! `jsonb` text and answer each source as the short disable does: an
//! integer from `i64::MIN` to `u64::MAX` exact, any other number beyond
//! `f64` precision rounded (a row holding only such numbers was always
//! read),
//! one beyond its range (raw SQL only) clamped to the largest finite `f64`
//! of its sign, and bounds that cannot be rendered (nested to
//! `serde_json`'s recursion limit of 128 or deeper, or otherwise
//! undecodable) `"proof_bounds": null`, for that source alone. A row beyond
//! range or too deep, which failed both reads (500, the list's for its
//! whole page) before they read the text, never fails a read now, and a
//! page lists its other sources as ever. A page measures each element as it writes it, so as rendered
//! (clamped or `null`). Neither read reads the tenant's status nor
//! skips a disabled source: a disabled tenant's sources stay readable. The
//! revision a `PATCH`, the short disable included, echoes as
//! `expected_revision` is the source's `revision` here.
//!
//! # Operators and role bindings
//!
//! In `operators` (S5d), for an instance `security_admin` only, on the
//! [`crate::admin`] operator writes, which authorize, gate, check and audit
//! (see their module docs); a route adds the request layer and nothing else
//! but a credential's path check. IDs are generated, never the body's; an
//! operator's identity string is derived from its key, never the body's.
//! Every create, credential add and enable is widening: it needs
//! `acknowledge_widening` (422 without it, under the gate or not), and the
//! library's gate decides whether it applies at once (`widening_second_approver`
//! off, or `single_actor_mode`) or is a pending instance operation (202, the
//! operation as the reads return it), which another instance
//! `security_admin` approves on the instance approve path. A disable and a
//! revocation narrow: never gated, no acknowledgement, 200.
//!
//! **The enrollment** (`POST /admin/v1/operators`) and **the credential
//! add** (`POST /admin/v1/operators/{admin}/credentials`, a rotation; the
//! operator may be disabled) take `{"public_key_der":"<base64url>",
//! "trust_anchor_ref":"<reference>"}` and the optional
//! `acknowledge_widening`: the key's DER `SubjectPublicKeyInfo` in canonical
//! unpadded base64url (anything else is 400; a key the server does not
//! accept, or whose algorithm the signature algorithm policy refuses, is
//! 400 too) and the reference, whose format only is checked (400). Applied,
//! the enrollment is 201 `{"result":"applied","object":{"operator":{...},
//! "credential":{...}}}`, the two rows it creates, and the add 201 with the
//! credential; a key already enrolled is 409 `conflict`.
//!
//! **The disable** (`PATCH /admin/v1/operators/{admin}`) and **the
//! revocation** (`PATCH /admin/v1/operators/{admin}/credentials/{credential}`)
//! take exactly `{"status":"disabled"}`: no route enables either row again
//! (no identity re-enable exists, and a revocation is permanent), so
//! `"enabled"` is 400. They answer 200 with the operator or the
//! credential. A repeated one is 409 `stale_revision` (the row has no
//! revision: its status is what moved); one that would leave no active
//! instance `security_admin` is 409 `conflict`. A credential that is not
//! the path operator's is 404, the bytes of a missing one: as for a keyset
//! version, the check runs after the library call, on its `Ok` and on the
//! two errors that only come after the credential was read
//! (`StaleRevision`, `LastSecurityAdmin`), never on another.
//!
//! **The role binding create** (`POST /admin/v1/operator-roles`) takes
//! `{"admin_id":"...","role":"<role>","tenant_id":"..."|null}`, all
//! required (`null` is the instance scope), and the optional
//! `acknowledge_widening`; 201 applied with the binding, and 409 `conflict`
//! for a binding that exists already. A role is one of
//! the five stored names (400 otherwise); a role whose scope the registry
//! refuses (a `client_admin` of the instance, say) is 400. **The enable and
//! the disable** (`PATCH /admin/v1/operator-roles/{binding}`) take
//! `{"status":"enabled"|"disabled","expected_revision":<integer>}` and the
//! optional `acknowledge_widening`, as a keyset version's (a binding's
//! operator, role and scope are immutable): 200 with the binding and its
//! new `revision`, a moved revision 409 `stale_revision`. A create or an
//! enable of a binding in a disabled tenant is 409 `tenant_disabled`.
//!
//! An operator, credential, binding or tenant that does not exist is 404:
//! the caller is an instance `security_admin`, who may read them all.
//!
//! **The lists** (`GET /admin/v1/operators`,
//! `GET /admin/v1/operators/{admin}/credentials`,
//! `GET /admin/v1/operator-roles`) take `limit` and `after` as the operation
//! lists and return `{"operators":[...],"next":...}`,
//! `{"credentials":[...],"next":...}` and
//! `{"operator_roles":[...],"next":...}`, by ID byte-wise, disabled and
//! revoked rows included, `next` set when the page is full. A credential
//! is listed as a summary (its IDs, status and revocation time), without
//! its public identity and trust anchor reference; an operator that does
//! not exist is 404. Each list reads in one `REPEATABLE READ`, `READ ONLY`
//! transaction: the caller's binding, then the page; a credential that
//! authenticates no one is 401, a usable one without the role 403.
//!
//! **The single-object reads** (`GET /admin/v1/operators/{admin}`,
//! `GET /admin/v1/operators/{admin}/credentials/{credential}`,
//! `GET /admin/v1/operator-roles/{binding}`; S4 write router open task (l))
//! answer 200 with the bare object (as an operation read answers its
//! operation), the object the row's writes answer (see "Objects"): the
//! operator as its disable answers it and as the list lists it, the binding
//! as its create, enable and disable answer it and as the list lists it,
//! and the credential as its add and its revocation answer it, its public
//! identity and trust anchor reference included, of which the list's
//! summary is the other members. The role and the order are the lists':
//! the binding in one such transaction (401, 403), then the row; one that
//! does not exist is 404, and so is a credential that is not the path
//! operator's, the bytes of a missing one. A query is ignored, as on an
//! operation's read.
//!
//! **Their operations** (`operator_enroll`, `operator_credential_add`,
//! `operator_role_binding_create`, `operator_role_binding_enable`) are
//! instance operations: read, approved, cancelled and rejected on the
//! instance paths as any other. Their `plan` is the library's closed plan,
//! verbatim, whose only key material is the public key (the same
//! base64url DER as the request's); the approve answers with the object
//! the direct write would (the enrollment's two rows, the credential, the
//! binding). An approve whose plan the stored state now refuses (an
//! operator or binding gone, a binding moved since the request, a key or
//! binding already taken, at the request or since (under the gate the
//! request checks no unique key), a key or algorithm refused) is 409
//! `not_approvable`: the approver cannot fix it, so cancel or reject it
//! (see "Errors"). A deadlock or serialization failure, two approvals that
//! each enable the other's `security_admin` binding say, is the retryable
//! 503.
//!
//! # Egress allowlist
//!
//! In `egress`, for an instance `security_admin` only (but the tenant
//! view, below), on the
//! [`crate::admin`] egress writes ([`create_egress_entry`],
//! [`enable_egress_entry`], [`disable_egress_entry`]), which authorize,
//! gate, check the destination rule and audit (see their module docs); a
//! route adds the request layer and nothing else. The entry's ID is
//! generated, never the body's. An entry's `purpose` and
//! `exact_destination` are immutable and it has no delete (IR-152).
//!
//! **The create** (`POST /admin/v1/egress-allowlist`) takes
//! `{"purpose":"oidc_discovery"|"jwks"|"token_review","exact_destination":"<URL>",
//! "status":"enabled"|"disabled"}`, all required, and the optional
//! `acknowledge_widening`; another `purpose` is 400. Every create is
//! widening, a disabled one included (IR-052, IR-152): 422 without the
//! acknowledgement, under the gate or not; then applied at once
//! (`widening_second_approver` off, or `single_actor_mode`), 201
//! `{"result":"applied","object":<the entry>}`, or pending, 202 with an
//! `egress_allowlist_entry_create` operation whose plan holds the entry's
//! ID, `purpose`, `exact_destination` and `status`. A destination that
//! fails the destination rule ([`is_valid_destination`]) is 400
//! `invalid_request` (`AdminWriteError::InvalidDestination`, a submitted
//! value), checked after the authorization (403), the acknowledgement (422)
//! and the gate's policy step, applied or pending alike, before any ID is
//! taken. Applied, a `(purpose, exact_destination)` pair another entry has,
//! enabled or disabled, is 409 `conflict`; a pending create checks no
//! unique key, so the pair is its approve's 409 `not_approvable`.
//!
//! **The enable and the disable** (`PATCH
//! /admin/v1/egress-allowlist/{entry}`) take
//! `{"status":"enabled"|"disabled","expected_revision":<integer>}` and the
//! optional `acknowledge_widening`, which only an enable reads; any other
//! member is 400. `"enabled"` is widening: 422 without the
//! acknowledgement, then 200 with the entry and its new `revision`, or 202
//! with an `egress_allowlist_entry_enable` operation at the expected
//! revision; a stored destination that fails the rule (only an entry
//! written outside the service has one) is 409 `conflict`
//! (`InvalidStoredDestination`). `"disabled"` narrows: never gated, no
//! acknowledgement, 200. A moved revision is 409 `stale_revision`, an entry
//! that does not exist 404.
//!
//! **The reads** (`GET /admin/v1/egress-allowlist` and `GET
//! /admin/v1/egress-allowlist/{entry}`, [`EGRESS_READ_ROUTES`]) are the
//! operator lists' and single reads' in their role and order: one
//! `REPEATABLE READ`, `READ ONLY` transaction, the binding (401, 403), then
//! the page or the row. The page is `{"egress_allowlist":[...],"next":...}`
//! by ID byte-wise, disabled entries included, with `limit` and `after` as
//! the operation lists, `next` set when the page is full; the single read
//! answers the bare entry, 404 for one that does not exist; a query is
//! ignored there.
//!
//! **Their operations** (`egress_allowlist_entry_create`,
//! `egress_allowlist_entry_enable`) are instance operations, read,
//! approved, cancelled and rejected on the instance paths; the approve
//! answers the entry. An approve whose plan the stored state now refuses (an
//! entry gone or moved, a pair or ID taken, a destination the rule refuses)
//! is 409 `not_approvable` (see "Errors").
//!
//! **The tenant view** (`GET /admin/v1/tenants/{tenant}/egress-allowlist`,
//! [`TENANT_EGRESS_READ_ROUTES`]; public-api §7.1, OQ-API-13) is the one
//! egress route a tenant operator calls: the read class of `{tenant}`'s
//! `trust_admin` or `auditor`, looked up in that order by the tenant read's
//! helper (`read_as_one_of`; OQ-WR-6 of
//! `docs/proposals/workload-admin-routes.md`), a binding on a disabled
//! tenant counting; an instance `security_admin`, an instance `auditor`
//! and any other tenant role are 403 (an instance `security_admin` reads
//! the instance routes). In one `REPEATABLE READ`, `READ ONLY`
//! transaction, the binding (401, 403), then the page: every instance entry
//! (an entry is instance-global, so every tenant sees every destination,
//! an accepted v0.1 property, IR-152), disabled ones included, by ID with
//! `limit`, `after` and `next` as the instance list, under the same member
//! name, `{"egress_allowlist":[{"id","purpose","exact_destination",
//! "status"},...],"next":...}`: no `revision`, as only an instance
//! `security_admin` writes an entry (inferred: the contract names the four
//! members and not the page; the paging is the instance list's). It reads
//! no tenant row: a role of a tenant that does not exist is held by no
//! binding, so such a path is 403.
//!
//! [`create_egress_entry`]: crate::admin::create_egress_entry
//! [`enable_egress_entry`]: crate::admin::enable_egress_entry
//! [`disable_egress_entry`]: crate::admin::disable_egress_entry
//! [`is_valid_destination`]: crate::admin::is_valid_destination
//!
//! # Resource servers
//!
//! In `resource_servers` (S10a-1 of
//! `docs/proposals/workload-admin-routes.md`; public-api API-163), for an
//! instance `security_admin` only, on the [`crate::admin`] resource server
//! writes (`create_resource_server`, `update_resource_server` and
//! [`disable_resource_server`]), which authorize, check the revision,
//! class an update and audit (see their module docs); a route adds the
//! request layer and nothing else. The ID is generated, never the body's.
//! No write is gated (a create is not in IR-052; a re-enable is in D3's
//! open group, OQ-WR-10), so no body takes `acknowledge_widening`: naming
//! it is 400, as is any other unknown member.
//!
//! **The create** (`POST /admin/v1/resource-servers`) takes exactly
//! `{"audience","name","allowed_profiles","scopes","constraint_versions",
//! "status"}`, all required: a profile is one of the stored profile names
//! as a JSON string (another is 400), a scope a string, and
//! `constraint_versions` a list, whose form the writer checks (see
//! [`crate::admin`], "Constraint schemas"): a nonempty list of
//! `{"version":<positive integer>,"dimensions":{<name>:{"required":<bool>}}}`,
//! the versions strictly increasing and including `1`, no other member, a
//! dimension name nonempty, at most 255 bytes and neither `version` nor
//! `authorization`; any other value is 400 `invalid_request`, after the
//! role and before the ID is generated. 201
//! `{"result":"applied","object":<the resource server>}`; an audience
//! another resource server has is 409 `conflict`, and a value a database
//! check refuses (an empty or spaced audience, an empty name, a scope that
//! is not a scope token, say) 400.
//!
//! **The update** (`PATCH /admin/v1/resource-servers/{rs}`) takes exactly
//! `{"name","allowed_profiles","scopes","constraint_versions","status",
//! "expected_revision"}`, replacing every mutable member (`audience` is
//! immutable, so naming it is 400), or the short disable of public-api
//! API-157, exactly `{"status":"disabled","expected_revision":n}`, which
//! writes `status` and the revision alone ([`disable_resource_server`])
//! and answers a stored `constraint_versions` it cannot render as `null`;
//! a body with any member more is the full replace (400 for the members it
//! lacks). Both answer 200 with the resource server at its new revision; a
//! moved revision is 409 `stale_revision`, a resource server that does not
//! exist 404. The writer reads `{rs}` in the write's own transaction after
//! the caller's role (a caller without it is 403, never 404) and before
//! anything else, so a missing one is 404 whatever the body's revision or
//! values (lead ruling on S10-0; no foreign-key refusal is mapped). A full
//! replace that is not disable-only (its other members as stored, under
//! `jsonb` equality, and the status `disabled`) checks the form of
//! `constraint_versions` as the create does (400 `invalid_request`, after
//! the revision), then locks the resource server row and refuses a schema
//! whose version 1 leaves out a dimension an enabled action of the server
//! requires with 409 `conflict` (disabled actions do not count); a
//! disable-only replace and the short disable check neither, so a disable
//! applies whatever form the stored value has. Not
//! covered: the full replace of a resource server whose stored
//! `constraint_versions` cannot be decoded (only raw SQL writes one) is 500
//! `server_error`, as `update_resource_server` reads the row strictly; its
//! short disable applies.
//!
//! **The reads** (`GET /admin/v1/resource-servers` and `GET
//! /admin/v1/resource-servers/{rs}`, [`RESOURCE_SERVER_READ_ROUTES`]) are
//! the egress allowlist reads' in their role and order: one `REPEATABLE
//! READ`, `READ ONLY` transaction, the binding (401, 403), then the page or
//! the row. The page is `{"resource_servers":[...],"next":...}` by ID
//! byte-wise, disabled ones included, with `limit` and `after` as the
//! operation lists, under the trust sources list's 1 MiB page budget: the
//! read fetches the leading rows whose PostgreSQL estimate (`row_to_json`
//! of the row and its ID) sums to at most 1 MiB, then leaves out the
//! trailing ones the body as written does not fit; a page always lists its
//! first resource server, and `next` is the page's last ID exactly when
//! one follows it, else `null`. The single read answers the bare object,
//! 404 for one that does not exist; a query is ignored there. Both read
//! `constraint_versions` as text and answer a stored value that cannot be
//! rendered (nested to `serde_json`'s recursion limit or deeper, or
//! otherwise undecodable) as `null`, for that resource server alone (a
//! number beyond `f64` range clamped), as the trust source reads answer
//! `proof_bounds`.
//!
//! [`disable_resource_server`]: crate::admin::disable_resource_server
//!
//! # Tenant assignments
//!
//! In `assignments` (S10a-2 of `docs/proposals/workload-admin-routes.md`;
//! public-api API-163), under a resource server's path, for an instance
//! `security_admin` only, on the [`crate::admin`] assignment writes
//! (`create_audience_tenant_assignment`,
//! `update_audience_tenant_assignment` and
//! [`disable_audience_tenant_assignment`]), which authorize, check the
//! tenant, the revision, class an update and audit. No write is gated (an
//! assignment create, enable or raise is in D3's open group, OQ-WR-10), so
//! no body takes `acknowledge_widening`, and the ID is generated.
//!
//! **The path's resource server.** Every route checks the caller's role
//! first (401, 403), then `{rs}`: one that does not exist is 404, never a
//! 409 or an empty page. The list checks it in its snapshot before the
//! page, and the create in its own transaction, after the role (the
//! instance `security_admin` binding, read as a read reads it) and before
//! the library call, so the 404 wins over every refusal of the library, a
//! disabled or missing body tenant's included (lead ruling, 2026-12-23).
//! An assignment of another resource server is 404 too, the bytes of a
//! missing one: the single read and an update check, after the role (and
//! before the library call), that a row of that ID and of `{rs}` exists and
//! that `{rs}` exists, so a stale revision or a disabled tenant never says
//! that the assignment exists, and nothing is written. The server is joined
//! rather than inferred from the foreign key, so a row written past the key
//! is 404 as well. The checks read no column of the rows they check (no
//! list is loaded or rendered) and take no lock: a server is never deleted
//! and an assignment's resource server is immutable.
//!
//! **The create** (`POST .../tenant-assignments`) takes exactly
//! `{"tenant_id","allowed_profiles","allowed_scopes","constraint_versions",
//! "status"}`, all required: the resource server is the path's, so a
//! `resource_server_id` member is unknown (400). 201 with the assignment; a
//! tenant that does not exist is 404, a disabled one 409 `tenant_disabled`
//! (a disabled assignment's create too), a `constraint_versions` that is
//! not a list of positive integers, strictly increasing and including `1`,
//! 400 `invalid_request` (after the tenant, before the ID; whether the
//! server's schema has those versions is not checked; [`crate::admin`],
//! "Constraint schemas"), a second assignment of the tenant
//! to the server 409 `conflict`, and a value a database check refuses 400.
//!
//! **The update** (`PATCH .../tenant-assignments/{assignment}`) takes
//! exactly `{"allowed_profiles","allowed_scopes","constraint_versions",
//! "status","expected_revision"}` (the tenant is immutable, so naming it is
//! 400), replacing every mutable member, or the short disable of public-api
//! API-157, which writes `status` and the revision alone
//! ([`disable_audience_tenant_assignment`]), applies in a disabled tenant
//! and answers a stored `constraint_versions` it cannot render as `null`.
//! Both answer 200 at the new revision; a moved revision is 409
//! `stale_revision`. In a disabled tenant a full replace applies only when
//! it is disable-only (the lists equal to the stored ones as `jsonb`, the
//! status disabled), else 409 `tenant_disabled`. A full replace that is not
//! disable-only then checks the form of `constraint_versions` as the
//! create does (400 `invalid_request`); a disable-only one and the short
//! disable do not, so a disable applies whatever form the stored value
//! has. Not covered: the full
//! replace of an assignment whose stored `constraint_versions` cannot be
//! decoded (only raw SQL writes one) is 500 `server_error`, as
//! `update_audience_tenant_assignment` reads the row strictly; its short
//! disable applies (tasks, "Full replace of a tenant assignment whose
//! stored `constraint_versions` cannot be decoded").
//!
//! **The reads** (`GET .../tenant-assignments` and `GET
//! .../tenant-assignments/{assignment}`, [`ASSIGNMENT_READ_ROUTES`]) are
//! the resource server reads', in one `REPEATABLE READ`, `READ ONLY`
//! transaction: the binding, then the resource server and the page, or the
//! row. The page is `{"tenant_assignments":[...],"next":...}`, the
//! server's assignments by ID byte-wise, disabled ones included, under the
//! same 1 MiB page budget and `next` rule; the single read answers the bare
//! object. Both answer a stored `constraint_versions` that cannot be
//! rendered as `null`, for that assignment alone.
//!
//! [`disable_audience_tenant_assignment`]: crate::admin::disable_audience_tenant_assignment
//!
//! # Resource actions
//!
//! In `actions` (S10a-3 of `docs/proposals/workload-admin-routes.md`;
//! public-api API-163), under a resource server's path, for an instance
//! `security_admin` only, on the [`crate::admin`] action writes
//! (`create_resource_action` and `update_resource_action`), which
//! authorize, check the revision, class an update and audit. No write is
//! gated (an action write is in D3's open group, OQ-WR-10), so no body
//! takes `acknowledge_widening`, and the ID is generated. The path's
//! resource server is checked as for the tenant assignments, before the
//! page, the row or the library call, and an action of another resource
//! server is 404, the same answer as a missing one, writing nothing.
//!
//! **The create** (`POST .../actions`) takes exactly
//! `{"action_name","required_scopes","accepted_profiles",
//! "required_resource_dimensions","live_check_required","stream_capable",
//! "max_stream_duration_seconds","max_session_lease_seconds","status"}`, all
//! required (the duration may be `null`): the resource server is the path's,
//! so a `resource_server_id` member is unknown (400). 201 with the action; an
//! `action_name` the server already has is 409 `conflict` (another server's
//! is not), and a value a database check refuses (a name with a space or over
//! 2048 bytes, a scope outside the scope syntax, an empty dimension, a
//! duration outside 1 to 3600 or set on an action that is not
//! `stream_capable`, a lease outside 1 to 15) 400. Unless the list holds an
//! empty name (that 400), each name of `required_resource_dimensions` must
//! be a dimension version 1 of the resource server's schema defines,
//! whatever the action's status: the
//! writer locks the resource server row and reads its schema (a stored
//! schema not in its form defines none), and a name it does not define is
//! 409 `conflict`, before the ID is generated ([`crate::admin`],
//! "Constraint schemas").
//!
//! **The update** (`PATCH .../actions/{action}`) takes exactly
//! `{"required_scopes","accepted_profiles","required_resource_dimensions",
//! "live_check_required","stream_capable","max_stream_duration_seconds",
//! "max_session_lease_seconds","status","expected_revision"}` (`action_name` is
//! immutable, so naming it is 400), replacing every mutable member: 200 at
//! the new revision, `resource_action.update`, or `.enable` or `.disable`
//! when only the status changes; a moved revision is 409 `stale_revision`.
//! Unless it is disable-only (every other member as stored, the status
//! `disabled`), it checks the dimensions as the create does, after the
//! revision: a name the server's schema does not define is 409 `conflict`,
//! an enable of a stored action included, so an action disabled while its
//! server's schema changed is enabled again only once its dimensions fit.
//! It has no short form: `{"status":"disabled","expected_revision":n}`
//! lacks members and is 400 (public-api API-157 names the objects that
//! have one), so `disable_resource_action` is served by no route. The full
//! replace reads the stored row strictly, which never fails on a stored
//! row: an action's lists are strings only, their domains refusing any
//! other value whatever writes it (`0003`).
//!
//! **The reads** (`GET .../actions` and `GET .../actions/{action}`,
//! [`ACTION_READ_ROUTES`]) are the tenant assignment reads': the page is
//! `{"actions":[...],"next":...}`, the server's actions by ID byte-wise,
//! disabled ones included, under the same 1 MiB page budget and `next`
//! rule; the single read answers the bare object.
//!
//! # Checkers
//!
//! In `checkers` (S10a-4 of `docs/proposals/workload-admin-routes.md`;
//! public-api API-163), under a resource server's path, for an instance
//! `security_admin` only, on the [`crate::admin`] checker writes
//! (`create_resource_server_checker`, `update_resource_server_checker`,
//! `add_resource_server_checker_tenant` and
//! `remove_resource_server_checker_tenant`), which authorize, check the key,
//! the tenant, the revision and the signature algorithm policy, class an
//! update and audit. No write is gated (a checker write is in D3's open
//! group), so no body takes `acknowledge_widening`, and the ID is
//! generated. The path's resource server is checked as for the tenant
//! assignments, before the page, the row or the library call, and a checker
//! of another resource server is 404, the same answer as a missing one,
//! writing nothing: a tenant set change under a missing server is 404
//! whatever its tenant (a missing or disabled one included).
//!
//! **The create** (`POST .../checker-identities`) takes exactly
//! `{"public_key_der","status"}`, the key the DER `SubjectPublicKeyInfo` as
//! canonical unpadded base64url (as an operator enrollment's; another form
//! is 400 from the request alone): 201 with the checker and an empty tenant
//! set. A key the server does not accept, or whose algorithm the signature
//! algorithm policy refuses, is 400 `invalid_request` (after the path's
//! server); a key another checker has is 409 `conflict`.
//!
//! **The update** (`PATCH .../checker-identities/{checker}`) takes exactly
//! `{"public_key_der","status","expected_revision"}`: a `null` key keeps
//! the stored one, a key rotates to it. 200 at the new revision, the tenant
//! set unchanged; `resource_server_checker.update`, or `.enable` or
//! `.disable` when only the status changes. The order is the library's
//! after the path's checks (tasks A65): a key it does not accept is
//! 400 before the stored row is read, a moved revision 409
//! `stale_revision`, and the policy is checked last, for a rotation to
//! another identity or a re-enable of the stored key (400). It has no short
//! form: `{"status":"disabled","expected_revision":n}` lacks a member and is
//! 400, and the full body with a `null` key disables without naming a stored
//! value, so `disable_resource_server_checker` is served by no route. The
//! update reads the stored row strictly, which never fails on a stored row:
//! its algorithm and status are text within their `CHECK`s and its tenant
//! set text rows (`0003`).
//!
//! **The tenant set** is written one tenant at a time. `POST
//! .../checker-identities/{checker}/tenants` takes exactly
//! `{"tenant_id","expected_revision"}`; `DELETE
//! .../tenants/{tenant}` takes exactly `{"expected_revision"}`. Each answers
//! 200 with the checker at the next revision (`resource_server_checker.update`).
//! An addition of a tenant that does not exist is 404, of a disabled one
//! 409 `tenant_disabled`, of one without an assignment of `{rs}`, of one
//! already in the set and to a full set (1,024 tenants) 409 `conflict`; a
//! removal applies in a disabled tenant (it narrows), and a tenant not in
//! the set is 404. A moved revision is 409 `stale_revision`; on a removal
//! the tenant's existence is checked first (404), then the revision, then
//! membership, so a repeated removal that applied is 409. A member whose
//! tenant row is gone (written past the foreign key) is 404 and cannot be
//! removed.
//!
//! **The reads** (`GET .../checker-identities` and `GET
//! .../checker-identities/{checker}`, [`CHECKER_READ_ROUTES`]) are the
//! tenant assignment reads': the page is
//! `{"checker_identities":[...],"next":...}`, the server's checkers by ID
//! byte-wise, disabled ones included, under the same 1 MiB page budget and
//! `next` rule; the single read answers the bare object.
//!
//! # Tenants
//!
//! In `tenants` (S10a-5 and S10a-6 of
//! `docs/proposals/workload-admin-routes.md`; public-api API-163), on the
//! [`crate::admin`] tenant writes (`create_tenant`, `update_tenant` and
//! `disable_tenant`), which authorize (instance `security_admin`),
//! generate a create's ID and `secret_namespace`, check the revision,
//! apply the disabled tenant's rule and audit; a route adds the request
//! layer and nothing else. No write is gated (a tenant create is not in
//! IR-052, an enable is in D3's open group, OQ-WR-10, and a disable
//! narrows), so no body takes `acknowledge_widening`.
//!
//! **The create** (`POST /admin/v1/tenants`) takes exactly
//! `{"name","status"}` (a disabled tenant may be created): 201
//! `{"result":"applied","object":<the tenant>}` at revision 1,
//! `tenant.create`. The ID and the `secret_namespace` are generated,
//! after the authorization (so a create refused there takes neither): the
//! namespace is `tns-` and 26 lowercase Crockford characters of 128 random
//! bits, a DNS-1123 label (IR-034; [`crate::ids`], "Secret namespaces"),
//! from the generator the IDs come from, and no body can name one: the ID,
//! `secret_namespace`, `created_at`, `revision` and the policy's two
//! mirrors are unknown members (400), as on the update. The library takes
//! the namespace only through [`crate::admin::GeneratedNamespace`] in a
//! normal build, so no route can pass another. An empty name is 400 (the
//! `0002` check); two tenants may share a name. A namespace already
//! stored (a collision of 128 random bits) would be 409 `conflict`; a
//! failure of the generator 500, writing nothing.
//!
//! **The update** (`PATCH /admin/v1/tenants/{tenant}`) takes exactly
//! `{"name","status","expected_revision"}`, replacing both mutable members
//! (the ID, `secret_namespace`, `created_at`, `revision` and the policy's
//! two mirrors are read-only, so naming one is 400), or the short disable
//! of public-api API-157, exactly `{"status":"disabled","expected_revision":n}`,
//! which writes `status` and the revision alone (`disable_tenant`; a pick
//! of S10a-5, OQ-WR-12: the full body names the stored name); a body with
//! any member more is the full replace (400 for the members it lacks).
//! Both answer 200 with the tenant at its new revision: `tenant.update`,
//! or `tenant.enable` or `tenant.disable` when only the status changes (the
//! short disable is always `tenant.disable`, on a disabled tenant too).
//! The library's order: the caller's role (403), then the tenant (404 for
//! one that does not exist), then the revision (409 `stale_revision`),
//! then, for a full replace, the disabled tenant's rule: in a disabled
//! tenant only a write that keeps the stored name applies (an enable, a
//! disable or no change), and a rename is 409
//! `tenant_disabled`, so a stale rename of a disabled tenant is
//! `stale_revision`. An empty name is 400 (the `0002` check); a name has
//! no other bound but the write's 64 KiB body.
//!
//! **The reads** (`GET /admin/v1/tenants` and `GET
//! /admin/v1/tenants/{tenant}`, [`TENANT_READ_ROUTES`]) read in one
//! `REPEATABLE READ`, `READ ONLY` transaction: the binding (401, 403), then
//! the page or the row, then the policy's two mirrors. The page is
//! `{"tenants":[...],"next":...}` by ID byte-wise, disabled ones included,
//! an instance `security_admin`'s only, under the same 1 MiB page budget
//! and `next` rule as the resource server list. The single read is the
//! tenant read class's (proposal, "The tenant read class", OQ-WR-6): an
//! instance `security_admin`, or an operator with an enabled binding of
//! any tenant role of `{tenant}` (`trust_admin`, `client_admin`,
//! `provider_admin`, `auditor`), a binding on a disabled tenant counting,
//! whatever the tenant's status; an instance `auditor` is not in it. The
//! bindings are looked up before any row is read, so a tenant role of
//! another tenant is 403 whether `{tenant}` exists or not, and only an
//! instance `security_admin` gets 404 for one that does not exist. The
//! single read answers the bare object; a query is ignored there.
//!
//! **The policy's mirrors.** Every answer of a tenant, the list's elements
//! and the update's included, carries `single_actor_mode` and
//! `widening_second_approver`, read from the policy row with the tenant (in
//! the read's snapshot, or in the write's transaction after its library
//! call), those two columns alone. A missing policy row (before bootstrap,
//! effectively unreachable after the authorization) is 503
//! `auth_unavailable` with `Retry-After: 1`, as the policy's own read
//! answers it, never a 404. A tenant's columns are text within their
//! `CHECK`s and its creation time within the `0007` range check, so a
//! stored tenant always renders; with that check dropped, a time an `i64`
//! of microseconds cannot hold is 500 on every route that answers the
//! tenant.
//!
//! # Principals and service identities
//!
//! In `principals` and `services` (S10a-7 of
//! `docs/proposals/workload-admin-routes.md`; public-api API-163), under a
//! tenant's path, for the tenant's `trust_admin` only, on the
//! [`crate::admin`] principal and service writes
//! (`create_workload_principal`, `update_principal`, `disable_principal`,
//! `create_service_principal`, `update_service_identity`,
//! `disable_service_identity`, `add_service_identity_resource_server` and
//! `remove_service_identity_resource_server`), which authorize, generate a
//! create's ID, check the revision, apply the disabled tenant's rule, class
//! an update and audit. No write is gated (a principal or service create is
//! not in IR-052, an enable is in D3's open group, and a service identity
//! write is in D3's open group), so no body takes `acknowledge_widening`.
//!
//! **The parent rule.** Every route checks its path after the caller's role
//! (403 first, so a tenant no binding can name is 403 whether it exists or
//! not) and before anything else, in the write's transaction or the read's:
//! a create and a list that the tenant exists, every other route that the
//! principal or identity exists and is of that tenant, the two joined to
//! the tenant row, and an identity to its service principal too, rather
//! than trusted to the foreign keys (the services' list leaves out an
//! identity without one). Each is 404 the same bytes otherwise, writing nothing, before every refusal of the
//! library (a disabled tenant's 409 included). A human principal is 404
//! too, the bytes of an ID no row holds: no route under a tenant's path
//! reads, lists or writes one (IR-043).
//!
//! **The principal create** (`POST .../principals`) takes exactly
//! `{"name","status"}`: 201 with a workload principal at revision 1,
//! `principal.create`. A name another workload principal of the tenant has
//! is 409 `conflict`; a create in a disabled tenant 409 `tenant_disabled`.
//! A service principal is created only with its service identity (below).
//! **The principal update** (`PATCH .../principals/{principal}`) takes
//! exactly `{"name","status","expected_revision"}` or the short disable of
//! API-157, `{"status":"disabled","expected_revision":n}`, as the tenant
//! update does, for a workload or a service principal: 200 at the new
//! revision, `principal.update`, or `.enable` or `.disable` when only the
//! status changes (the short disable is always `principal.disable`). The
//! library's order: the revision (409 `stale_revision`), then the disabled
//! tenant's rule (in a disabled tenant only a write that keeps the name and
//! leaves the principal disabled applies, else 409 `tenant_disabled`).
//!
//! **The service create** (`POST .../services`) takes exactly
//! `{"name","max_scopes","max_resource_constraints","resource_server_ids",
//! "status"}`: 201 with the service identity at revision 1, its service
//! principal created with it under the same ID and the same name and
//! status (`principal.create`, then `service_identity.create`); the
//! principal is read on its own path. More than 1,024 audiences are 400
//! (before the tenant); an audience the tenant has no enabled assignment of
//! 409 `conflict`, as is a name another service principal or identity of
//! the tenant has. **The service update** (`PATCH .../services/{service}`)
//! takes exactly `{"name","max_scopes","max_resource_constraints","status",
//! "expected_revision"}` (the audiences change on their own routes, so
//! `resource_server_ids` is unknown there) or the short disable: 200 with
//! the identity at its new revision, its audiences and its principal
//! unchanged (a rename renames the identity alone), `service_identity.update`,
//! or `.enable` or `.disable`. The full replace reads the stored row
//! strictly before its revision check, so an unrenderable stored
//! `max_resource_constraints` is 500 at a stale revision too, where the
//! short disable (rendered) is 409 `stale_revision`. **The audiences** are
//! written one at a time:
//! `POST .../services/{service}/audiences` takes exactly
//! `{"resource_server_id","expected_revision"}` and `DELETE
//! .../audiences/{rs}` exactly `{"expected_revision"}`, each 200 with the
//! identity at its next revision (`service_identity.update`). An addition
//! to a set full (1,024) at `expected_revision` is 409 `conflict` before
//! the tenant's status; otherwise, a stale revision included, a disabled
//! tenant is 409 `tenant_disabled` first, so a full set at a stale revision
//! is 409 `stale_revision` in an enabled tenant and `tenant_disabled` in a
//! disabled one; a removal narrows and applies in
//! a disabled tenant, and an audience not in the set is 404 after the
//! revision. `max_resource_constraints` is answered `null` where a read,
//! the short disable or a removal holds a stored value that cannot be
//! rendered; the full replace and an addition read it strictly (500).
//!
//! **The reads** (`GET .../principals`, `GET .../principals/{principal}`,
//! [`PRINCIPAL_READ_ROUTES`], and `GET .../services`, `GET
//! .../services/{service}`, [`SERVICE_READ_ROUTES`]) read in one
//! `REPEATABLE READ`, `READ ONLY` transaction, the `trust_admin` binding
//! first (as the keyset versions read): the pages are
//! `{"principals":[...],"next":...}`, the tenant's workload and service
//! principals, and `{"services":[...],"next":...}`, its service
//! identities, each by ID byte-wise, disabled ones included, under the
//! same 1 MiB page budget and `next` rule as the resource server list; the
//! single reads answer the bare object.
//!
//! # Principal bindings
//!
//! In `bindings` (S10a-8 of `docs/proposals/workload-admin-routes.md`;
//! public-api API-163), under a tenant's path, for the tenant's
//! `trust_admin` only, on the [`crate::admin`] binding writes
//! (`create_principal_binding`, `update_principal_binding`,
//! `disable_principal_binding` and `delete_principal_binding`), which
//! authorize, generate a create's ID, check the revision, class an update
//! from the stored row, take the gate's steps, apply the disabled tenant's
//! rule, check the required predicates and the references, and audit.
//!
//! **The parent rule.** As for the principals: after the caller's role
//! (403 first) and before anything else, in the write's transaction or the
//! read's, a create and a list check that the tenant row exists, every
//! other route that the binding exists, is of that tenant, and that its
//! tenant row, its trust source and its workload principal (of that tenant,
//! of the workload kind) exist, in one statement rather than trusted to the
//! foreign keys; the list leaves out a binding without its trust source or
//! its workload principal by the same condition, so the list and the
//! single read agree. Each is 404 the same bytes otherwise, writing
//! nothing, before every refusal of the library. A create's
//! `trust_source_id` and `workload_principal_id` are the library's checks,
//! not the path's: another tenant's source or principal, a missing one and
//! a service or human principal are 409 `conflict` (the insert's foreign
//! keys applied at once; the same refusal, by the same constraint, read at
//! a pending create's request).
//!
//! **The create** (`POST .../bindings`) takes exactly `{"name",
//! "trust_source_id","profile","claim_match_policy",
//! "workload_principal_id","status"}`, the policy a JSON object of strings,
//! and the optional `acknowledge_widening`. Every create is widening, a
//! disabled one included. The library's order: the role (403), the
//! acknowledgement (422 `widening_not_acknowledged`, whatever the gate),
//! the policy row and the mode, the tenant's status (409
//! `tenant_disabled`), the predicates the profile requires (400
//! `invalid_request`), a `trust_source_id` or `workload_principal_id` over
//! 255 bytes (400 `invalid_request`, applied or pending), then, pending, the
//! workload principal and the trust source (409 `conflict`) and the
//! operation's bound (400), or, applied, the insert: a reference the
//! foreign keys refuse is 409 `conflict`, a name the tenant's bindings hold
//! 409 `conflict`, a value a `0004` check refuses 400. Applied: 201 with
//! the binding at revision 1,
//! `principal_binding.create`; pending: 202 with the
//! `principal_binding_create` operation, read on the tenant's operation
//! path, whose plan names the binding by `binding_id` and carries the
//! stored trust source and workload principal for the approver. A name the
//! `0004` checks refuse (empty, a space or control character, over 2048
//! bytes) is 400 before the acknowledgement and the tenant's status,
//! applied or pending, so it is never queued; a widening full replace
//! refuses it at the same place. A pending create reads no unique key, so a
//! taken name is pending too, and its approve 409 `not_approvable`.
//!
//! **A lost create answer** (API-162). The name is unique among the
//! tenant's bindings, but it is only a hint: a `PATCH` can change it and a
//! delete remove it, and a create replayed under the gate reads no name, so
//! it queues another pending operation (202) whether or not the name is
//! taken. A client that lost a create's answer reads its open operations
//! first (`GET /admin/v1/tenants/{tenant}/operations`, which lists a
//! `trust_admin` its own; a `principal_binding_create` plan holds `name`
//! and `binding_id`), then the bindings; a match in either is no proof
//! that it is the lost create's. The outcome stays unknown: no automatic
//! retry, and an operator's reconciliation before any new create, as for
//! the tenant create. A gated `PATCH` or `DELETE` leaves the revision
//! unchanged while pending, so after a lost answer the requester reads its
//! open operations on the tenant path first, for one of its own of that
//! binding and of the write's kind (`principal_binding_update` or
//! `principal_binding_delete`) with the same expected revision (and, for an
//! update, the same values), and only then the binding; a request still in
//! flight can commit after those reads, so both are repeated after a
//! further wait. Even two rounds that agree do not allow a retry: that
//! takes independent confirmation that the original request settled and
//! neither applied nor queued the write; without it the outcome stays
//! unknown and the write is not run again.
//!
//! **The update** (`PATCH .../bindings/{binding}`) takes exactly
//! `{"name","profile","claim_match_policy","status","expected_revision"}`
//! and the optional `acknowledge_widening` (the trust source and the
//! workload principal are immutable: unknown members here, 400), or the
//! short disable of API-157, `{"status":"disabled","expected_revision":n}`.
//! The library reads the stored binding strictly, then checks the revision
//! (409 `stale_revision`), then classes the update: `"disabled"` with the
//! other three members as stored is disable-only, applied at once (200,
//! outcome `success`) without the acknowledgement, whatever the gate, in a
//! disabled tenant too: `principal_binding.disable`, or
//! `principal_binding.update` when the binding is already disabled, so that
//! nothing changes. Any other update, an enable and an update that leaves
//! an enabled binding as it is included, is
//! widening, as a create (422, the policy row and the mode, then 409
//! `tenant_disabled`, then 400 for a missing predicate; applied, 200 at the
//! new revision, `principal_binding.update`, or `.enable` when only the
//! status changes; pending, 202 with a `principal_binding_update`
//! operation at the stored revision). So a stale revision in a disabled
//! tenant is 409 `stale_revision`, and a widening update without the
//! acknowledgement in a disabled tenant is 422. The short disable is
//! status-only, never gated and never refused for the tenant's status,
//! with the same 404 and 409 `stale_revision`.
//!
//! **The delete** (`DELETE .../bindings/{binding}`) takes exactly
//! `{"expected_revision"}` and the optional `acknowledge_widening`. The
//! library's order: the role, the stored binding (strictly) and its
//! revision (409 `stale_revision`), an enabled binding (409 `conflict`,
//! before the gate, so before the 422), the acknowledgement (422), the
//! policy row and the mode, the tenant's status (409 `tenant_disabled`),
//! then a reference (a grant's binding row, a policy snapshot naming the
//! binding, or an open `service_grant_create` or `service_grant_binding_add`
//! operation naming the binding: 409 `conflict`), read without a lock when
//! pending and after the binding's `FOR UPDATE` lock when applied.
//! Applied: 200 with the binding as it was at the expected revision,
//! `principal_binding.delete`; pending: 202 with a
//! `principal_binding_delete` operation.
//!
//! **The gate.** Each widening binding write applies at once with
//! `widening_second_approver` off (outcome `success_widening`), or under
//! `single_actor_mode` for a requester who also holds instance
//! `security_admin` (`success_single_actor`), and is pending otherwise, a
//! tenant operation that an instance `security_admin` other than the
//! requester approves on the tenant's path. No binding write is in D3's
//! open group: with the toggle on, only the disable (the short disable and
//! a disable-only full replace) applies directly.
//!
//! **The stored policy.** Every read of a binding is strict, the list's,
//! the single read's and each write's (the short disable's and the
//! delete's included), before the revision check. The `0004` check keeps
//! each stored `claim_match_policy` an object of strings, so every stored
//! binding renders; with that check dropped by hand, a stored policy of
//! another shape is 500 `server_error` on each of them, at a stale revision
//! too, and fails, whole, a list page whose fetch budget selects it, one
//! the response would then trim included (a page that ends before the
//! fetch reaches it is answered).
//!
//! **The reads** (`GET .../bindings` and `GET .../bindings/{binding}`,
//! [`BINDING_READ_ROUTES`]) read in one `REPEATABLE READ`, `READ ONLY`
//! transaction, the `trust_admin` binding first: the page is
//! `{"bindings":[...],"next":...}`, the tenant's bindings by ID byte-wise,
//! disabled ones included, under the same 1 MiB page budget and `next`
//! rule as the resource server list; the single read answers the bare
//! object.
//!
//! # Service grants
//!
//! In `grants` (S10a-9 of `docs/proposals/workload-admin-routes.md`;
//! public-api API-163), under a tenant's path, for the tenant's
//! `trust_admin` only, on the [`crate::admin`] grant writes
//! (`create_service_grant`, `update_service_grant`, `disable_service_grant`,
//! `delete_service_grant`, `add_service_grant_binding`,
//! `remove_service_grant_binding`, `add_service_grant_resource_server` and
//! `remove_service_grant_resource_server`), which authorize, generate a
//! create's ID, check the revision and the stored grant, check the list-set
//! bounds and the caller's values, class an update from the stored row,
//! take the gate's steps, apply the disabled tenant's rule, check the
//! references and the answer's size, and audit.
//!
//! **The parent rule.** As for the bindings: after the caller's role (403
//! first) and before anything else, in the write's transaction or the
//! read's, a create and a list check that the tenant row exists, every
//! other route that the grant exists, is of that tenant, and that its
//! tenant row, its actor (a principal of that tenant, of the workload kind)
//! and, when it names one, its target (a service identity of that tenant
//! with its service principal) exist, in one statement rather than trusted
//! to the foreign keys; the list leaves out a grant without its actor or
//! its target by the same condition, so the list and the single read
//! agree. Each is 404 the same bytes otherwise, writing nothing, before
//! every refusal of the library. A create's actor, target, bindings and
//! audiences are the library's checks, not the path's (409 `conflict`).
//!
//! **The create** (`POST .../grants`) takes exactly `{"name",
//! "actor_principal_id","target_service_id","mode","scopes",
//! "default_scopes","resource_constraints","max_ttl","valid_until",
//! "status","activation_state","allowed_binding_ids",
//! "resource_server_ids"}`, every nullable member required, `max_ttl` in
//! seconds, `valid_until` integer microseconds since the Unix epoch or
//! `null` (outside the registry's range, 400 from the request's bytes),
//! and the optional `acknowledge_widening`. Every create is widening, a
//! disabled one included, but a dormant impersonation create (mode
//! `impersonation`, `disabled`, `requires_reapproval`), which applies at
//! once (201, outcome `success`) without the acknowledgement. The order:
//! the role (403), the tenant's row (404), more than 1,024 bindings or
//! audiences (400), the checks the database applies to the values alone
//! (400 `invalid_request`: a name empty, with a space or control
//! character, the C1 controls included, or over 2048 bytes; a scope or a
//! default scope that is not a `scope-token`; `max_ttl` outside 1 to 300;
//! `requires_reapproval` for another mode than `impersonation` or
//! `not_required` for it; an enabled impersonation grant; default scopes
//! empty or not among the scopes; the actor's or the target's ID over 255
//! bytes; a target for a `direct` grant or none for another mode; a
//! binding's or an audience's ID over 255 bytes), then a binding or an
//! audience named twice (409 `conflict`), the acknowledgement (422
//! `widening_not_acknowledged`, whatever the gate), the policy row and the
//! mode, the tenant's status (409 `tenant_disabled`), no binding (409
//! `conflict`); then, pending, the references (409 `conflict`: an
//! audience not assigned to the tenant or whose assignment is disabled,
//! an actor that is not a workload principal of the tenant, a target that
//! is not a service of the tenant, a binding missing or of another actor)
//! and the operation's bound on the grant its approve would answer (400),
//! or, applied, the insert (a name the tenant's grants hold and a
//! reference the foreign keys refuse, 409 `conflict`), then the same bound
//! on the grant the create answers (400, the insert taken back). So every
//! value no approve could insert is refused before the gate, the same with
//! the gate on as off, and never queued. Applied: 201 with the grant at
//! revision 1, `service_grant.create` (outcome `success_widening`,
//! `success_single_actor`, or `success` for a dormant create); pending:
//! 202 with the `service_grant_create` operation, read on the tenant's
//! operation path, whose plan names the grant by `grant_id` and carries the
//! stored bindings, resource servers and service principal for the
//! approver. A pending create reads no unique key, so a taken name is
//! pending too, and its approve 409 `not_approvable`.
//!
//! **The update** (`PATCH .../grants/{grant}`) takes exactly `{"name",
//! "scopes","default_scopes","resource_constraints","max_ttl",
//! "valid_until","status","activation_state","expected_revision"}` and the
//! optional `acknowledge_widening` (the actor, the target, the mode and
//! the lists are not changed here: unknown members, 400), or the short
//! disable of API-157, `{"status":"disabled","expected_revision":n}`. The
//! library reads the stored grant strictly, then checks the revision (409
//! `stale_revision`), then refuses an impersonation grant (409 `conflict`),
//! then classes the update: disable-only is `status` `"disabled"` and the
//! other seven members equal to the stored ones (the `jsonb` members under
//! `jsonb` equality, `valid_until` to the microsecond), applied at once
//! (200, outcome `success`) without the acknowledgement, whatever the gate,
//! in a disabled tenant too, with no size bound, writing the body's members
//! (a `1.0` for a stored `1` is stored as sent):
//! `service_grant.disable`, or `service_grant.update` when the grant is
//! already disabled, so that nothing changes. Any other update, an enable
//! and an update that leaves an enabled grant as it is included, is
//! widening: the value checks of the create's that an update can fail
//! (400: the name, the scopes, `max_ttl`, the activation state the stored
//! mode needs, the default scopes), the acknowledgement (422), the policy
//! row and the mode, the tenant's status (409 `tenant_disabled`), then,
//! pending, the bound (400) and 202 with a `service_grant_update` operation
//! at the stored revision, or, applied, the compare-and-set (a name taken,
//! 409 `conflict`), the bound on the grant it answers (400, the write
//! taken back) and 200 at the new revision: `service_grant.enable` when
//! only the status changes, from disabled, else `service_grant.update`
//! (outcome `success_widening` or `success_single_actor`). The short
//! disable is status-only (`service_grant.disable`, outcome `success`,
//! also when already disabled), never gated, never refused for the
//! tenant's status nor bounded, with the same 404, 409 `stale_revision`
//! and impersonation 409 `conflict`.
//!
//! **The delete** (`DELETE .../grants/{grant}`) takes exactly
//! `{"expected_revision"}` and the optional `acknowledge_widening`. The
//! library's order: the role, the stored grant (strictly) and its
//! revision (409 `stale_revision`), an enabled or impersonation grant (409
//! `conflict`, before the gate, so before the 422), the acknowledgement
//! (422), the policy row and the mode, the tenant's status (409
//! `tenant_disabled`), a `0017` policy snapshot naming the grant (409
//! `conflict`, nothing queued). Applied: 200 with the grant as it was at the
//! expected revision, `service_grant.delete`, no size bound; pending: 202
//! with a `service_grant_delete` operation, whose plan carries the whole
//! grant, so the operation's own size bound refuses it (400) for a grant
//! near the bound: the short disable is the incident path there.
//!
//! **The list sets.** `POST .../grants/{grant}/bindings` takes exactly
//! `{"binding_id","expected_revision"}` and `POST .../audiences`
//! `{"resource_server_id","expected_revision"}`, each with the optional
//! `acknowledge_widening`; the library's order: the role, the stored grant
//! (strictly) and its revision (409 `stale_revision`), an impersonation
//! grant (409 `conflict`), a set already of 1,024 (409 `conflict`), the
//! acknowledgement (422), the policy row and the mode, the tenant's status
//! (409 `tenant_disabled`), an ID over 255 bytes (400), a member already
//! listed (409 `conflict`), a binding missing or of another actor, or an
//! audience not assigned to the tenant or whose assignment is disabled
//! (409 `conflict`), then the bound on the grant it answers (400; the
//! approve's, pending, before the 202 with a `service_grant_binding_add`
//! or `service_grant_audience_add` operation; applied, after the list
//! statement, which it takes back). Applied: 200 with the grant at its new
//! revision, `service_grant.update` (outcome `success_widening` or
//! `success_single_actor`). `DELETE .../bindings/{binding}` and
//! `DELETE .../audiences/{rs}` take exactly `{"expected_revision"}` (no
//! acknowledgement: an unknown member, 400): they narrow, so they apply at
//! once (200 at the new revision, `service_grant.update`, outcome
//! `success`), in a disabled tenant too, with no size bound, after the role,
//! the stored grant, its revision and the impersonation refusal; a member
//! not listed is 404, and the grant's last binding is refused at the
//! commit (409 `conflict`). A grant may have no audience left.
//!
//! **The size bound.** A grant has no bound of its own in the database,
//! but every answer the service writes of it does: a create, a widening
//! update and a list addition are refused (400 `invalid_request`, nothing
//! written) when the grant they would answer is over the operation size
//! bound, queued or applied alike. A fail-safe write is never refused for
//! it: a disable-only update, the short disable, a removal, an applied
//! delete (a queued one, above). A read answers a stored grant of any
//! size, the list's page holding it alone when it passes the page budget.
//!
//! **A lost answer** (API-162). The name is unique among the tenant's
//! grants, but only a hint: a `PATCH` can change it and a delete remove
//! it, and a create replayed under the gate reads no name, so it queues
//! another operation whether or not the name is taken. A client that lost
//! a create's answer reads its own open operations first
//! (`GET /admin/v1/tenants/{tenant}/operations`; a `service_grant_create`
//! plan holds `name` and `grant_id`), then the grants; a match in either is
//! no proof that it is the lost create's, so no automatic retry, and an
//! operator's reconciliation before any new create. A gated `PATCH`,
//! `DELETE` or list addition leaves the revision unchanged while pending,
//! so after a lost answer the requester reads its open operations first,
//! for one of its own of that grant and of the write's kind
//! (`service_grant_update`, `service_grant_delete`,
//! `service_grant_binding_add` or `service_grant_audience_add`) with the
//! same expected revision (and the same values, or the same member), and
//! only then the grant; a request still in flight can commit after those
//! reads, so both are repeated after a further wait. Even two rounds that
//! agree do not allow a retry: that takes independent confirmation that the
//! original request settled and neither applied nor queued the write;
//! without it the outcome stays unknown and the write is not run again. Only
//! the short disable, a removal and a full replace sent without
//! `acknowledge_widening` are retried at the same expected revision: 409
//! `stale_revision` if it applied. A full replace sent with it may be
//! classed widening and queued (a reordered `jsonb` array is a change), so
//! it is reconciled as a gated `PATCH`.
//!
//! **The stored constraints.** The list, the single read, the short
//! disable and the removals read the stored grant with
//! `resource_constraints` rendered, answering `null` where the stored value
//! cannot be rendered; a full replace, an addition and a delete read it
//! strictly, so such a grant is 500 `server_error` on each. Another member
//! that does not decode (a `valid_until` out of range, written past the
//! checks) is 500 everywhere, and fails, whole, a list page whose fetch
//! budget selects it, one the response would then trim included (a page
//! that ends before the fetch reaches it is answered).
//!
//! **The reads** (`GET .../grants` and `GET .../grants/{grant}`,
//! [`GRANT_READ_ROUTES`]) read in one `REPEATABLE READ`, `READ ONLY`
//! transaction, the `trust_admin` binding first: the page is
//! `{"grants":[...],"next":...}`, the tenant's grants by ID byte-wise,
//! disabled ones included, under the same 1 MiB page budget and `next`
//! rule as the resource server list; the single read answers the bare
//! object.
//!
//! # Issuer keys
//!
//! In `issuer_keys`, for an instance `security_admin` only: the keys of the
//! public access-token signer (tasks T20.2; public-api API-153). The writes
//! are the [`crate::admin`] issuer key writes, which hold the life cycle's
//! rules (their module docs); no write is gated by a second approver.
//!
//! **The enrollment** (`POST /admin/v1/issuer-keys`) takes `algorithm`
//! (`ES256` or `ES384`), `public_key_der`, `signing_key_reference` and,
//! optionally, `valid_until`, and answers 201 with the key, an enabled
//! standby under a generated `kid`. The private key's file is not read. It
//! is 409 `conflict` while no audit sink is set and validated, or when this
//! server's forwarder failed to start, and for a public key a key already
//! holds.
//!
//! **The change** (`PATCH /admin/v1/issuer-keys/{kid}`) takes
//! `expected_revision` and exactly one of `signing_state` and `status`:
//! `{"signing_state":"active"}` promotes a standby (and retires the key that
//! was active), `{"signing_state":"retired"}` retires a standby and
//! `{"status":"disabled"}` disables a key in any state, for good. It answers
//! 200 with the key of the path. A promotion and a disable are not refused
//! for the audit sink: when none is ready, one log line with the alert
//! `issuer_key.audit_sink_not_ready`, the `kid` and the audit chain head
//! (`head_sequence`, `head_hash`) follows the `COMMIT`. A ready sink that
//! is failing is the forwarder's case, not this alert's: it logs the chain
//! head as `audit_sink.outage_head`.
//!
//! Known limit: the alert is lost when the write's outcome is unknown (a
//! `COMMIT` that failed with no SQLSTATE, answered 503, or a request dropped
//! past its deadline or at the drain's abort) though the write may have
//! committed. The next start's warning covers it only if the sink is still
//! missing.
//!
//! **The reads** (`GET /admin/v1/issuer-keys` and `GET
//! /admin/v1/issuer-keys/{kid}`, [`ISSUER_KEY_READ_ROUTES`]) are the egress
//! allowlist reads' in their role and order. The page is
//! `{"issuer_keys":[...],"next":...}` by `kid` byte-wise, retired and
//! disabled keys included. A key is `{"id","algorithm","public_key_der",
//! "signing_key_reference","published_at","activate_after","valid_until",
//! "signing_state","status","revision"}`: `id` is the `kid`, the public key
//! unpadded base64url, each time whole microseconds since the Unix epoch and
//! `valid_until` `null` for none.
//!
//! # Dry runs
//!
//! Every write route but an operation's approve, cancel and reject has a
//! dry run at the same method, its path with `/admin/v1/dry-run/` in place
//! of `/admin/v1/` ([`ADMIN_DRY_RUN_ROUTES`], the `DRY_RUN_*` paths; public
//! API-164, T13.3). Its handler is the write's, built for the dry runner
//! (`dry_run::Dry`) instead of the committing one: the choice is the
//! handler's type, made when the router is built, so a dry run route has
//! the write's route class, request layer, roles, refusals, status codes
//! and timeouts, and its transaction (opened as a write's, `open_write`)
//! is held in a type that cannot commit: after the write it runs
//! `SET CONSTRAINTS ALL IMMEDIATE`, reads what it shows and rolls back.
//! The body is the write's, run as acknowledged: where it takes
//! `acknowledge_widening` the member may be left out; where it does not, it
//! is refused (400) as the write refuses it.
//!
//! The answer is 200. A write that would go pending answers the operation
//! it would store: `dry_run` (`true`), `mode` (`pending`),
//! `acknowledgement_required`, `operation` (`tenant_id`, `kind`,
//! `expected_revision`, `expires_at`, `plan`) and `generated`. A write that
//! would apply answers:
//!
//! ```json
//! {"dry_run": true, "mode": "success" | "success_widening" | "success_single_actor",
//!  "acknowledgement_required": false,
//!  "events": ["<audit action>", ...],
//!  "changes": [{"kind": "<table>", "id": "..." | null,
//!               "before": {...} | null, "after": {...} | null}, ...],
//!  "not_shown": ["<request member>", ...], "generated": ["changes.0.after.id", ...]}
//! ```
//!
//! `events` are the actions of the audit events the write appended, in
//! order, and `mode` comes from their outcomes. `acknowledgement_required`
//! is whether the write would be refused without `acknowledge_widening`:
//! for the policy toggle the handler sets it from the request (turning
//! `widening_second_approver` off, applied or pending); for every other
//! write it is whether `mode` is not `success` (`pending` included). Each
//! change is an object as its
//! `GET` renders it, read on the write's transaction with that `GET`'s
//! authorization: `before` first, then the write, then `after`. A create
//! has `before` `null` and every member in `after`, a delete the reverse;
//! an update shows only the members that differ (a set whole). The members
//! an object takes from rows its revision does not cover are carried from
//! `before` into `after`, so never shown: a tenant's two policy mirrors,
//! and the policy's `single_actor_mode`, `audit_sink_config_digest` and
//! `audit_sink_validated_at` (written without a revision by `start`'s
//! mirror and the sink forwarder's validation record). An operator
//! enroll changes the operator and its credential, a service create the
//! service principal and the service identity; a set addition or removal
//! changes the set's owner. An ID the run generated is `null`, its place in
//! `generated` as a dotted path. `not_shown` names the request members the
//! write takes and no object renders: a keyset version create's
//! `public_jwks`, and `public_key_der` of an operator enroll, a credential
//! add, a checker create and a checker update that rotates the key. An
//! issuer key's promotion also retires the key that was active: its change
//! comes first, as its event does, and the answer is 503 `auth_unavailable`
//! when another write changed which key that is during the run. When
//! the write applies, the `before` read must be of the row the write
//! changed: of the revision the request expected (an operator's disable:
//! of an enabled one; a credential's revocation: of one whose `revoked_at`
//! is unset, the revocation's own check), or the answer is 503
//! `auth_unavailable` with `Retry-After`, as it is when that read found no
//! object and the write then did; a refusal of the write is never
//! replaced by one of the `before` read. The whole run is in a `dry_run`
//! tracing span.
//!
//! # Objects
//!
//! An object body (in `objects`) is built member by member from the
//! library's row: every column of the row but the ones named here, each
//! time as whole microseconds since the Unix epoch (a time an `i64` cannot
//! hold is 500), each enum as its stored name. A keyset version leaves out
//! its key set (`public_jwks`: the `fingerprint` names it). The policy is
//! `{"instance_id","widening_second_approver","single_actor_mode",
//! "audit_sink_config_digest","audit_sink_validated_at","revision"}`, the
//! same six members from its read, its toggle and the approve of a toggle
//! (one type): it leaves out the signature algorithm policy, and the audit
//! sink's two read-only mirrors are the digest's stored bytes in lowercase
//! hex and the validation time in whole microseconds since the Unix epoch
//! (as every other object's time), each `null` while unset and never left
//! out. A source names its CA bundle and
//! reviewer credential by reference, as its row does. Every object carries
//! its `revision`, but an operator and a credential, whose rows have none
//! (OQ-IR-16): an operator is `{"id","status","created_at"}`, a credential
//! `{"id","admin_id","public_identity","trust_anchor_ref","status",
//! "revoked_at"}` (its public identity the `spki-sha256:` digest the server
//! derived, never the key's bytes), a role binding
//! `{"id","admin_id","role","tenant_id","status","revision"}`, an
//! egress allowlist entry `{"id","purpose","exact_destination","status",
//! "revision"}` (no tenant: an entry is instance-global), a resource
//! server `{"id","audience","name","allowed_profiles","scopes",
//! "constraint_versions","status","revision"}`, a tenant assignment
//! `{"id","resource_server_id","tenant_id","allowed_profiles",
//! "allowed_scopes","constraint_versions","status","revision"}` (each
//! `constraint_versions` `null` where a read or the short disable cannot
//! render the stored value), a resource action
//! `{"id","resource_server_id","action_name","required_scopes",
//! "accepted_profiles","required_resource_dimensions",
//! "live_check_required","stream_capable","max_stream_duration_seconds",
//! "max_session_lease_seconds","status","revision"}` (only the duration may
//! be `null`),
//! a checker `{"id","resource_server_id","public_mtls_identity",
//! "key_algorithm","allowed_tenant_ids","status","revision"}` (its public
//! identity the `spki-sha256:` digest the server derived, as a
//! credential's, never the key's bytes; its tenant set by tenant ID), a
//! tenant `{"id","name","secret_namespace","status","created_at",
//! "revision","single_actor_mode","widening_second_approver"}` (the last
//! two the policy's read-only mirrors, see "Tenants"), a principal
//! `{"id","tenant_id","kind","name","status","created_at","revision"}`
//! (`kind` `workload` or `service`), a service identity
//! `{"id","tenant_id","name","max_scopes","max_resource_constraints",
//! "resource_server_ids","status","revision"}` (its audiences by resource
//! server ID byte-wise; `max_resource_constraints` `null` where a read, the
//! short disable or an audience removal cannot render the stored value), a
//! principal binding `{"id","tenant_id","name","trust_source_id",
//! "profile","claim_match_policy","workload_principal_id","status",
//! "revision"}` (its policy an object of strings by claim name byte-wise;
//! never a `null` member) and a service grant `{"id","tenant_id","name",
//! "actor_principal_id","target_service_id","mode","scopes",
//! "default_scopes","resource_constraints","max_ttl","valid_until",
//! "status","activation_state","allowed_binding_ids",
//! "resource_server_ids","revision"}` (`max_ttl` in seconds, `valid_until`
//! in whole microseconds or `null`, both lists by ID byte-wise;
//! `resource_constraints` `null` where a read, the short disable or a list
//! removal cannot render the stored value). An approve of a grant kind
//! answers the same object.
//!
//! # Errors
//!
//! Every error body is `{"error":"<code>"}`, `application/json`, and
//! nothing else: no description, no value of the request or of a row (no
//! ID, name, constraint, member or claim name), no key byte, and no
//! version member (ERR-072). Each code has one status. The order of the
//! checks makes the status itself say nothing more than the caller may
//! know: the peer first (401), then a malformed path or query (400)
//! and an unknown path or method (404), which the router answers from the
//! request alone, then the anchored check of the peer's trust anchor
//! references (401) and the operator's credential (401), then a malformed
//! body (400), then authorization
//! (403), before any target is read, then the target (404, the same bytes for a
//! missing object and for one outside the caller's scope). A 400 or the
//! router's 404 before the authorization tells a caller nothing of the
//! store: both depend on the request's bytes only. A write with a body is
//! the exception to that order: the extractor checks the anchor and the
//! credential before it reads the body, so a malformed body from a peer
//! whose anchor does not match is 401, not 400.
//!
//! **401 versus 403** (ERR-001, ERR-010, ERR-011). 401 `unauthenticated` is
//! a request without a verified peer identity ([`AdminPeer`] absent: no
//! client certificate the acceptor verified), a verified identity whose
//! credential's `trust_anchor_ref` is not one of the trust anchor
//! references the client chain verified under (the anchored check, D5: the
//! stored reference compared byte for byte with the names the acceptor
//! passes, before the credential's state or any binding is read, at every
//! entry of a request: `run_write`'s transaction, and `bounded_read`, the
//! one transaction of every read path, which checks before handing it to
//! its caller: `read_as`, `read_as_one_of`, `read_as_any_binding` and the
//! operation reads' transaction, the approve's and a keyset version
//! create's credential check, and the approve's approval reads), and a
//! verified identity that names no usable credential: none that is enabled
//! and unrevoked, of an enabled operator
//! ([`authenticate_operator`](crate::persistence::registry::authenticate_operator)).
//! A checked peer whose identity has no credential row is refused by the
//! anchored check itself, the same bytes: in a write's `READ COMMITTED`
//! transaction a credential committed after the check would otherwise be
//! authenticated by the next statement with its anchor never compared.
//! A usable credential without a binding of the needed role and scope (for
//! the instance-identity read, without any binding that counts) is
//! 403 `forbidden`, one value for every cause. The 401s are the same
//! bytes. Telling a 401 from a 403 is no oracle: the peer proved possession
//! of the key in the TLS handshake, so it learns the state of its own
//! credential only. The operation reads split the two
//! ([`OperationReadError`](crate::operation::OperationReadError)). The
//! service-layer writes of [`crate::admin`] and [`crate::trust`] return one
//! `Unauthorized` for both; the write layer splits them by calling
//! `authenticate_operator` first, in the write's transaction (see
//! "Writes"), so a write's `Unauthorized` maps to 403 only. A credential
//! revoked between the two reads gets that 403, about its own state.
//!
//! The mapping, by family (one pure function each in `error`, an
//! exhaustive `match` that names every variant of the crate's error
//! enums, the `Keyset(_)`, `Source(_)` and `Registry(_)` inside an
//! [`ApprovalError`](crate::operation::ApprovalError) included, so a new
//! variant fails the build; only the foreign [`sqlx::Error`] of
//! `RegistryError::Other` has a catch-all, a 500; the unit tests pin each
//! row):
//!
//! | Family | Variant | Status | Code |
//! | ------ | ------- | ------ | ---- |
//! | (request) | no [`AdminPeer`] | 401 | `unauthenticated` |
//! | (request) | malformed path, query or cursor; a path segment with a NUL on a write, a keyset version read, a trust sources read, an operator read, an egress allowlist read, a resource server read, a tenant assignment read, a resource action read, a checker read, a tenant read, a principal read, a service identity read, a principal binding read or a service grant read (an operation read answers it after authorization as an ID no row holds) | 400 | `invalid_request` |
//! | (request) | a write with a query, or whose `Content-Type` is not exactly `application/json` | 400 | `invalid_request` |
//! | (request) | a write body over its bound, not one JSON object, with a NUL, an unknown, read-only or repeated member, a missing member (a nullable one included) or a wrong type | 400 | `invalid_request` |
//! | (request) | an approve's `request_digest` that is not canonical unpadded base64url of 32 bytes; a cancel's or reject's body other than `{}` | 400 | `invalid_request` |
//! | (request) | a keyset version create's time outside the registry's range, or an `expires_at` not after its `effective_at` | 400 | `invalid_request` |
//! | (request) | an operator key's or a checker key's `public_key_der` that is not canonical unpadded base64url; a `role` that is not a stored role name; a disable's or revocation's `status` other than `"disabled"`; an egress entry create's `purpose` that is not a stored purpose name | 400 | `invalid_request` |
//! | (request) | an issuer key enrollment's `algorithm` that no algorithm is named, its `public_key_der` that is not canonical unpadded base64url or its `valid_until` outside the registry's range; a change that does not name exactly one of `signing_state` (`"active"`, `"retired"`) and `status` (`"disabled"`) | 400 | `invalid_request` |
//! | (operator credential) | a credential that is not the path operator's (after the library call authorized the caller; on its `Ok`, and on `StaleRevision` and `LastSecurityAdmin`) | 404 | `not_found` |
//! | (keyset version) | a version that is not on the path's keyset (after the library call authorized the caller; on its `Ok`, and on the errors only a read of the version can give: `StaleRevision`, `Overlap`, `TooManyEnabledVersions`, `StoredVersion`, `StoredFingerprintMismatch`) | 404 | `not_found` |
//! | (tenant assignment, resource action, checker) | a resource server `{rs}` that does not exist, or an assignment, action or checker of another resource server (after the caller's role, before any other read and before the library call of a write, so before its refusals) | 404 | `not_found` |
//! | (principal, service identity) | a tenant `{tenant}` that does not exist, or a principal or service identity that does not exist, is of another tenant or (a principal) is human (after the caller's `trust_admin` role, before any other read and before the library call of a write, so before its refusals) | 404 | `not_found` |
//! | (principal binding) | a tenant `{tenant}` that does not exist, or a binding that does not exist, is of another tenant, or whose trust source or workload principal is not there (after the caller's `trust_admin` role, before any other read and before the library call of a write, so before its refusals) | 404 | `not_found` |
//! | (service grant) | a tenant `{tenant}` that does not exist, or a grant that does not exist, is of another tenant, or whose actor or target is not there (after the caller's `trust_admin` role, before any other read and before the library call of a write, so before its refusals) | 404 | `not_found` |
//! | (service grant) | a create's or full replace's `valid_until` outside the registry's range (from the body's bytes, after the extractor's credential check and before the write's transaction) | 400 | `invalid_request` |
//! | (request) | unknown path or method, `HEAD` included | 404 | `not_found` |
//! | (read, write) | a checked peer whose credential's `trust_anchor_ref` is not, byte for byte, one of the trust anchor references its chain verified under, or that has no credential row (the anchored check, in the request's first transaction, before the credential and the binding are read: a binding that would answer 200 or 403 is never reached; for a write with a body it is before the body is read, so a malformed body is 401 too) | 401 | `unauthenticated` |
//! | (read, write) | a checked peer whose anchor matched and whose credential's stored `key_algorithm` the signature algorithm policy marks `blocked` (the anchored check, the same statement; slice 4), with a WARN `signature_algorithm.blocked` | 401 | `unauthenticated` |
//! | (read, write) | a checked peer whose anchor matched when the instance security policy row is missing or its stored text cannot be read (the anchored check, before the credential's status and bindings are read, so whatever they are; fails closed, the lead's ruling, 2026-12-28) | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | (write) | a peer that names no usable credential (for a write with a body, checked before the body is read too) | 401 | `unauthenticated` |
//! | (read) | the instance-identity read: a peer that names no usable credential (after the anchored check) | 401 | `unauthenticated` |
//! | (read) | the instance-identity read: a usable credential whose operator holds no enabled binding of any role, instance or on an enabled tenant (a binding on a disabled tenant does not count) | 403 | `forbidden` |
//! | (read) | a tenant's read: a usable credential whose operator holds neither an enabled instance `security_admin` binding nor an enabled binding of a tenant role of `{tenant}` (a binding on a disabled tenant counts), before the tenant is read, so for a `{tenant}` that does not exist too; only an instance `security_admin` gets 404 for one | 403 | `forbidden` |
//! | (read, write) | a tenant's answer: no instance security policy row for the tenant's two mirrors (after the authorization; never a 404) | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | (read) | the instance-identity read: a stored `instance_id` that is not a lowercase hyphenated UUIDv7 (after the authorization; never a 404); no instance security policy row only past the anchored check (the test-only unchecked peer), since a checked peer gets the anchored check's 503 first | 500 | `server_error` |
//! | (write) | `COMMIT` failed with no SQLSTATE (outcome unknown, answered by the write layer) | 503 | `auth_unavailable` |
//! | (write) | `COMMIT` failed with a SQLSTATE | as [`RegistryError`](crate::persistence::registry::RegistryError) (through [`from_registry`]): class `08`, `57P0x` 503 (outcome unknown); `40001`, `40P01` 503 + `Retry-After: 1`; `55P03`, `57014` (the write's lock or statement timeout, a deferred trigger's wait at `COMMIT` say) 503 + `Retry-After: 1`, rolled back; any other as its row | |
//! | [`IdError`](crate::ids::IdError) | `SourceFailed`, `Exhausted` | 500 | `server_error` (D1: writes nothing) |
//! | [`IdentityError`](crate::identity::IdentityError) | every variant | 400 | `invalid_request` |
//! | [`RegistryError`](crate::persistence::registry::RegistryError) | `NotFound` | 404 | `not_found` |
//! | | `StaleRevision` | 409 | `stale_revision` |
//! | | `AlreadyExists`, `Guard` | 409 | `conflict` |
//! | | `Invariant` `Check`, `NotNull` | 400 | `invalid_request` |
//! | | `Invariant` `ForeignKey`, `AssignmentActive`, `EgressEntryEnabled` | 409 | `conflict` |
//! | | `Invariant` `SameTenantOperation`, `DistinctApprover` (tripwires) | 500 | `server_error` |
//! | | `UnreadableTimestamp` | 500 | `server_error` |
//! | | `Retry` (`40001`, `40P01`) | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | | `Other`: `Io`, `Tls`, `PoolTimedOut`, `PoolClosed`; SQLSTATE class `08`, `53`, prefix `57P0` (`57P01` to `57P05`) | 503 | `auth_unavailable` |
//! | | `Other`: `55P03`, `57014` (lock or statement timeout: a write's or a read's, a `GET`'s or one a write runs before its transaction, `lock_timeout` or `statement_timeout`, each the effective bound of "The transaction", [`DEFAULT_LOCK_TIMEOUT`] and [`DEFAULT_STATEMENT_TIMEOUT`] by default and smaller under a stricter session setting; nothing written) | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | | `Other`: anything else (a decode failure, an unknown SQLSTATE, a constraint not in [`KNOWN_CONSTRAINTS`](crate::persistence::registry::KNOWN_CONSTRAINTS)) | 500 | `server_error` |
//! | | `ReservedActorId`, `RequiredPredicate` | 400 | `invalid_request` |
//! | [`AdminWriteError`](crate::admin::AdminWriteError) | `Unauthorized`, `PrincipalKindNotAllowed` (on the principal routes the path's check answers a human principal 404 first, and the route maps a `PrincipalKindNotAllowed` the library still returned to 404) | 403 | `forbidden` |
//! | | `TenantDisabled` | 409 | `tenant_disabled` |
//! | | `InvalidDestination` (a create's submitted destination), `InvalidTrustAnchorRef` (an operator credential's submitted reference), `AlgorithmRefused` (a submitted operator key whose algorithm the signature algorithm policy refuses) | 400 | `invalid_request` |
//! | | `InvalidStoredDestination` (an enable's stored destination) | 409 | `conflict` |
//! | | `LastSecurityAdmin` (a narrowing operator write that would leave no active instance `security_admin`) | 409 | `conflict` |
//! | | `WideningNotAcknowledged` | 422 | `widening_not_acknowledged` |
//! | | `SecondApproverRequired` (no write returns it: every gated write has its operation kind and goes pending with the gate on) | 409 | `conflict` |
//! | | `ListSetTooLarge` (a create's submitted list set over the list-set bound of 1,024 members) | 400 | `invalid_request` |
//! | | `ListSetFull` (an addition to a list set that already holds 1,024 members) | 409 | `conflict` |
//! | | `InvalidConstraintSchema` (a resource server's or an assignment's submitted `constraint_versions` not in its form, "Resource servers", "Tenant assignments") | 400 | `invalid_request` |
//! | | `UnknownResourceDimension` (an action that requires a dimension version 1 of its resource server's schema does not define, "Resource actions"), `RequiredDimensionInUse` (a resource server schema that leaves out a dimension an enabled action requires, "Resource servers") | 409 | `conflict` |
//! | | `PolicyUnavailable` (a missing row is effectively unreachable; an unreadable signature algorithm policy: see below) | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | | `UnsupportedIsolation` | 500 | `server_error` |
//! | | `InvalidKeyReference` (an issuer key enrollment's `signing_key_reference` that is not a plain file name), `InvalidKeyValidity` (a `valid_until` not after the key's `activate_after`) | 400 | `invalid_request` |
//! | | `AuditSinkRequired` (an issuer key enrollment while no audit sink is set and validated), `IssuerKeyNotPromotable` (not an enabled standby, or outside its `activate_after` and `valid_until`), `IssuerKeyNotRetirable` (not a standby) | 409 | `conflict` |
//! | | `PublicKey(_)`, `Id(_)`, `Registry(_)` | as [`IdentityError`](crate::identity::IdentityError), [`IdError`](crate::ids::IdError), [`RegistryError`](crate::persistence::registry::RegistryError) | |
//! | [`ApprovalError`](crate::operation::ApprovalError) (the approve, cancel, reject and toggle routes; an object body's `UnreadableTimestamp` and the 202's read-back as `Registry(_)`) | `Unauthorized` (a cancel of another operator's operation on the instance path included), `SelfApproval` (a reject by the requester included) | 403 | `forbidden` |
//! | | `NotFound` (an operation outside the path, and a cancel of another operator's operation on a tenant path) | 404 | `not_found` |
//! | | `NotApprovable(_)` (every reason) | 409 | `not_approvable` |
//! | | `EchoMismatch`, `RequesterNotAuthorized` | 409 | `conflict` |
//! | | `StaleRevision` (the toggle's: the policy row is not at its `expected_revision`, at the request or at the approve) | 409 | `stale_revision` |
//! | | `WideningNotAcknowledged` | 422 | `widening_not_acknowledged` |
//! | | `PlanIntegrity`, `UnsupportedIsolation` | 500 | `server_error` |
//! | | `PolicyUnavailable` (the policy read's missing row too) | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | | `Keyset(Upload(_))`, `Keyset(PrivateMemberInProvenance)`, `Source(InvalidDestination)`, `Source(AlgorithmName)` (the stored plan's values) | 409 | `not_approvable` |
//! | | `Registry(Invariant Check, NotNull)`, also inside `Keyset(_)`, `Source(_)` and `Operator(Registry(_))` (D7: the constraints run at approve only) | 409 | `not_approvable` |
//! | | `Operator(PublicKey(_))`, `Operator(InvalidTrustAnchorRef)`, `Operator(AlgorithmRefused)`, `Operator(Registry(NotFound))` (an operator kind's plan: its key, or an operator or binding that does not exist) | 409 | `not_approvable` |
//! | | `Operator(Registry(StaleRevision))`, `Operator(Registry(AlreadyExists))` (a binding moved since the request, or a key or binding already taken, at the request or since: not the approver's own conflict; the operation can only be cancelled or rejected) | 409 | `not_approvable` |
//! | | `Keyset(Registry(StaleRevision))`, `Source(Registry(StaleRevision))`, `Keyset(Registry(AlreadyExists))`, `Source(Registry(AlreadyExists))`, `Keyset(Overlap(_))`, `Keyset(TooManyEnabledVersions)` (a keyset, version or source moved since the request; a name, cluster or ID already taken; a version that would now overlap an enabled one or pass the cap: the approver cannot fix it; lead ruling, 2026-12-12; the direct writes keep `stale_revision` and `conflict`) | 409 | `not_approvable` |
//! | | `Egress(Registry(StaleRevision))`, `Egress(Registry(AlreadyExists))`, `Egress(Registry(NotFound))`, `Egress(InvalidDestination)`, `Egress(InvalidStoredDestination)` (an egress kind's entry moved since the request, a pair or ID already taken, at the request or since, an entry gone, a destination the rule refuses: the approver cannot fix it; `docs/proposals/egress-gated-operation-kinds.md`) | 409 | `not_approvable` |
//! | | `Grant(Registry(StaleRevision))`, `Grant(Registry(NotFound))`, `Grant(Registry(AlreadyExists))`, `Grant(Registry(Guard))`, `Grant(Registry(Invariant ForeignKey, AssignmentActive, Check, NotNull))` (a grant kind's grant or a create plan's stored object moved since the request or gone, a name or ID already taken, a delete's grant enabled since, a reference or a value the stored state now refuses: the approver cannot fix it; `docs/proposals/workload-admin-routes.md`, "The pending path") | 409 | `not_approvable` |
//! | | `Grant(TenantDisabled)` (a grant kind's tenant disabled since the request; the operation stays pending) | 409 | `tenant_disabled` |
//! | | `Binding(Registry(StaleRevision))`, `Binding(Registry(NotFound))`, `Binding(Registry(AlreadyExists))`, `Binding(Registry(Guard))`, `Binding(Registry(RequiredPredicate))`, `Binding(Registry(Invariant ForeignKey, AssignmentActive, Check, NotNull))` (a binding kind's binding, trust source or workload principal moved since the request or gone, a name or ID already taken, a delete's binding enabled or referenced since, a policy without a predicate its profile requires, a value the stored state now refuses: the approver cannot fix it) | 409 | `not_approvable` |
//! | | `Binding(TenantDisabled)` (a binding kind's tenant disabled since the request; the operation stays pending) | 409 | `tenant_disabled` |
//! | | `Operator(Registry(Retry))`, `Egress(Registry(Retry))`, `Grant(Registry(Retry))`, `Binding(Registry(Retry))`, `Keyset(Registry(Retry))`, `Source(Registry(Retry))` (`40001`, `40P01`) | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | | any other `Keyset(_)`, `Source(_)`, `Operator(_)`, `Egress(_)`, `Grant(_)`, `Binding(_)`, `Registry(_)` | as their family | |
//! | [`KeysetWriteError`](crate::trust::KeysetWriteError) | `Unauthorized` | 403 | `forbidden` |
//! | | `Upload(_)`, `PrivateMemberInProvenance` | 400 | `invalid_request` |
//! | | `Overlap(_)`, `TooManyEnabledVersions` (at the approve, 409 `not_approvable`) | 409 | `conflict` |
//! | | `TenantDisabled` (a version create or enable, a keyset create or re-enable, or a keyset update that is not disable-only, in a disabled tenant, at the request or at the approve) | 409 | `tenant_disabled` |
//! | | `WideningNotAcknowledged` | 422 | `widening_not_acknowledged` |
//! | | `StoredVersion`, `StoredFingerprintMismatch`, `UnsupportedIsolation` | 500 | `server_error` |
//! | | `WorkerUnavailable` | 503 | `auth_unavailable` |
//! | | `ValidationBusy`, `PolicyUnavailable` | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | | `Registry(_)` | as [`RegistryError`](crate::persistence::registry::RegistryError) | |
//! | [`SourceWriteError`](crate::trust::SourceWriteError) | `Unauthorized` | 403 | `forbidden` |
//! | | `InvalidDestination`, `AlgorithmName` (reason `Unknown`, and `Refused` by the signature algorithm policy) | 400 | `invalid_request` |
//! | | `EgressNotAllowed` | 409 | `conflict` |
//! | | `TenantDisabled` (a create or an update that is not disable-only in a disabled tenant, at the request or at the approve) | 409 | `tenant_disabled` |
//! | | `WideningNotAcknowledged` | 422 | `widening_not_acknowledged` |
//! | | `UnsupportedIsolation` | 500 | `server_error` |
//! | | `PolicyUnavailable` | 503 + `Retry-After: 1` | `auth_unavailable` |
//! | | `Registry(_)` | as [`RegistryError`](crate::persistence::registry::RegistryError) | |
//! | [`OperationReadError`](crate::operation::OperationReadError) | `Unauthenticated` (no usable credential) | 401 | `unauthenticated` |
//! | | `Unauthorized` | 403 | `forbidden` |
//! | | `NotFound` | 404 | `not_found` |
//! | | `PlanIntegrity` | 500 | `server_error` |
//! | | `Registry(_)` | as [`RegistryError`](crate::persistence::registry::RegistryError) | |
//!
//! The classes, which a variant of a later family follows: 400 for a
//! request or a submitted value that breaks a syntax or value rule,
//! whatever the stored state (a value the request did not submit, a stored
//! plan's or a stored row's, is the stored state's: 409); 422 only for a
//! well-formed write that lacks the widening acknowledgement the server's
//! rule asks for (the second-approver proposal's mapping, section 10); 409
//! for a refusal by the stored state (a moved revision, a duplicate, a
//! missing or disabled referenced row, a disabled tenant, an operation that
//! is no longer approvable, a stored plan or destination a check refuses);
//! 401 for a peer or credential that authenticates no one; 403 for a
//! refusal of the
//! caller's authority, an `PrincipalKindNotAllowed` included (inferred:
//! IR-043 limits what this path's authority reaches, ERR-011); 500 for a
//! server or data-integrity error, where nothing was written; 503 for an
//! unavailable store or worker, with `Retry-After` when a retry of the
//! whole request may succeed (the proposal's mapping).
//!
//! "Whatever the stored state" is the class of the code, not an order: a
//! submitted value's 400 can still come after a check of the stored state
//! that refuses first. The operator writes run the library's order: the
//! caller's authorization (403), the acknowledgement (422) and the policy
//! row, then the target's checks, then the submitted values. So a
//! credential add to an operator that does not exist is 404 even with a
//! key the server does not accept or a trust anchor reference of another
//! format (a `public_key_der` that is not base64url, a malformed body, is
//! 400 before anything); a role binding create checks
//! the operator (404) and then a tenant binding's tenant (404, or 409
//! `tenant_disabled`) before its scope (400 for a role its scope does not
//! allow); and an enrollment's or credential add's key whose algorithm the
//! signature algorithm policy refuses (`AlgorithmRefused`, 400) depends on
//! the policy row as stored, not on the request's bytes alone.
//!
//! `PolicyUnavailable` (no instance security policy row, D18; the policy's
//! read answers a missing row as the toggle's `ApprovalError` variant) is
//! effectively
//! unreachable for a missing row after the authorization: bootstrap writes
//! the policy row in the transaction that enrolls the first operator, so
//! before it no credential authorizes anything. It is also the answer when
//! the row's signature algorithm policy is not canonical (its `CHECK`
//! dropped by hand), on every write that needs that policy, never read as
//! the default (`docs/proposals/signature-algorithm-policy.md`, section 2,
//! "Fail closed on a bad value"); a disable-only trust source update needs
//! none and still applies. It keeps its retryable 503 (a store state that
//! never widens, cleared once the row is readable) rather than a 500. A
//! trust source create reads its tenant before that policy, so in a
//! disabled tenant it is 409 `tenant_disabled` instead; a widening update
//! and every approve read the policy before the tenant, so the 503 comes
//! first there (see "Trust sources"). That order is the handlers': for a
//! peer whose anchor matches, the anchored check reads the policy before
//! any of them and is this 503 first. A tenant's answer reads the policy's
//! two mirrors after its library call or its row, so a missing row is that
//! 503 there too (see "Tenants").
//!
//! This is the proposed mapping of the S4 PR (lead decision, 2026-11-24,
//! "the admin error-to-HTTP mapping is proposed in the S4 PR"); every row
//! not quoted from the proposal is inferred.
//!
//! # Wire codes
//!
//! Reused: `unauthenticated`, `forbidden` and `auth_unavailable`, the
//! frozen reasons of errors-retry section 2 (ERR-070; the admin store
//! outage is the "store outage" of `auth_unavailable`), and
//! `invalid_request` and `server_error`, the OAuth `error` values
//! (RFC 6749). Proposed here (origin `proposed` in the catalogue):
//! `not_found`, `stale_revision`, `conflict`, `not_approvable`,
//! `tenant_disabled` and `widening_not_acknowledged`. The wire error
//! catalogue `tests/conformance/fixtures/_wire/errors.v1.json` lists these
//! eleven codes, each with its status and `Retry-After`, and the
//! `harness::wire_errors` tests of the `pg` test target (`tests/pg.rs`) pin
//! it to [`ErrorCode::ALL`], [`ErrorCode::status`] and
//! [`RETRY_AFTER_SECONDS`].

mod actions;
mod approvals;
mod assignments;
mod bindings;
mod checkers;
mod config;
mod dry_run;
mod egress;
mod error;
mod grants;
mod identity;
mod issuer_keys;
mod keyset_parents;
mod keysets;
mod listen;
mod objects;
mod operations;
mod operators;
mod page_body;
mod peer;
mod policy;
mod principals;
mod resource_servers;
// The serve loop of the admin listener (S7a-4) and its rustls acceptor
// (`serve::tls`, S7b-3, the one production `Accepted`), run by `listen`.
mod serve;
mod services;
mod sources;
mod tenants;
mod write;

use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

use axum::{
    Router,
    handler::Handler,
    http::{HeaderValue, Method, header},
    middleware::map_response,
    response::Response,
    routing::{MethodRouter, delete, get, patch, post},
};

#[cfg(test)]
pub(crate) use approvals::approved_body_bytes;
pub use config::{
    AdminConfigError, AdminTimeouts, DEADLINE_MARGIN, LOCK_TIMEOUT_VAR, STATEMENT_TIMEOUT_VAR,
    request_deadline,
};
pub use error::{
    AdminHttpError, ErrorCode, RETRY_AFTER_SECONDS, from_admin_write, from_approval, from_id,
    from_identity, from_keyset_write, from_operation_read, from_registry, from_source_write,
};
pub use listen::{AdminListener, AdminListenerError, BoundAdminListener};
pub use operations::DEFAULT_PAGE_SIZE;
pub use peer::AdminPeer;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use peer::test_support;
#[doc(hidden)]
pub use serve::tls::verify_scheme_codes_for_tests;
pub use write::{
    DEFAULT_LOCK_TIMEOUT, DEFAULT_STATEMENT_TIMEOUT, KEYSET_UPLOAD_BODY_LIMIT, MAX_TIMEOUT_MILLIS,
    WRITE_BODY_LIMIT, effective_bound,
};

use dry_run::Dry;
use serve::RouteClass;
use write::{Commit, Runner};

use crate::ids::{IdGenerator, RandomIds};
use crate::jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS};
use crate::operation::Clock;
use crate::persistence::PgPool;

/// `GET`: one page of the open instance operations.
pub const INSTANCE_OPERATIONS: &str = "/admin/v1/operations";
/// `GET`: one instance operation.
pub const INSTANCE_OPERATION: &str = "/admin/v1/operations/{operation}";
/// `GET`: one page of the open operations of `{tenant}`.
pub const TENANT_OPERATIONS: &str = "/admin/v1/tenants/{tenant}/operations";
/// `GET`: one operation of `{tenant}`.
pub const TENANT_OPERATION: &str = "/admin/v1/tenants/{tenant}/operations/{operation}";

/// Every read route of [`admin_router`], all `GET`.
pub const ADMIN_ROUTES: [&str; 4] = [
    INSTANCE_OPERATIONS,
    INSTANCE_OPERATION,
    TENANT_OPERATIONS,
    TENANT_OPERATION,
];

/// `POST`: approve one pending instance operation.
pub const INSTANCE_APPROVE: &str = "/admin/v1/operations/{operation}/approve";
/// `POST`: cancel one pending instance operation (its requester).
pub const INSTANCE_CANCEL: &str = "/admin/v1/operations/{operation}/cancel";
/// `POST`: reject one pending instance operation (another approver).
pub const INSTANCE_REJECT: &str = "/admin/v1/operations/{operation}/reject";
/// `POST`: approve one pending operation of `{tenant}`.
pub const TENANT_APPROVE: &str = "/admin/v1/tenants/{tenant}/operations/{operation}/approve";
/// `POST`: cancel one pending operation of `{tenant}` (its requester).
pub const TENANT_CANCEL: &str = "/admin/v1/tenants/{tenant}/operations/{operation}/cancel";
/// `POST`: reject one pending operation of `{tenant}` (another approver).
pub const TENANT_REJECT: &str = "/admin/v1/tenants/{tenant}/operations/{operation}/reject";
/// `PATCH`: the widening toggle of the instance security policy; `GET`:
/// read the policy.
pub const INSTANCE_SECURITY_POLICY: &str = "/admin/v1/instance-security-policy";
/// `POST`: create a trust keyset of `{tenant}`, the parent of its versions;
/// `GET`: one page of its keysets.
pub const KEYSETS: &str = "/admin/v1/tenants/{tenant}/keysets";
/// `PATCH`: update the keyset `{keyset}` of `{tenant}` (its name and status;
/// no short form); `GET`: read it.
pub const KEYSET: &str = "/admin/v1/tenants/{tenant}/keysets/{keyset}";
/// `POST`: create a version of the keyset `{keyset}` of `{tenant}`; `GET`:
/// one page of its versions.
pub const KEYSET_VERSIONS: &str = "/admin/v1/tenants/{tenant}/keysets/{keyset}/versions";
/// `PATCH`: enable or disable the version `{version}` of the keyset
/// `{keyset}` of `{tenant}`; `GET`: read it.
pub const KEYSET_VERSION: &str = "/admin/v1/tenants/{tenant}/keysets/{keyset}/versions/{version}";
/// `POST`: create a trust source of `{tenant}`; `GET`: one page of its
/// trust sources.
pub const TRUST_SOURCES: &str = "/admin/v1/tenants/{tenant}/trust-sources";
/// `PATCH`: update the trust source `{source}` of `{tenant}`; `GET`: read
/// it.
pub const TRUST_SOURCE: &str = "/admin/v1/tenants/{tenant}/trust-sources/{source}";

/// The keyset reads of [`admin_router`], all `GET`: the page of a tenant's
/// keysets and one keyset (see the module docs, "Keysets"), the versions
/// read and one version (see "Keyset versions"). Not in [`ADMIN_ROUTES`],
/// which stays the operation reads' (its wire tests read an operation on
/// each).
pub const KEYSET_READ_ROUTES: [&str; 4] = [KEYSETS, KEYSET, KEYSET_VERSIONS, KEYSET_VERSION];

/// The trust source reads of [`admin_router`], all `GET`: the page of a
/// tenant's sources and one source (see the module docs, "Trust
/// sources"). A table of its own, beside [`KEYSET_READ_ROUTES`]; not in
/// [`ADMIN_ROUTES`], which stays the operation reads'.
pub const SOURCE_READ_ROUTES: [&str; 2] = [TRUST_SOURCES, TRUST_SOURCE];

/// The instance security policy's read of [`admin_router`], `GET` (see the
/// module docs, "The instance security policy"). A table of its own,
/// beside [`SOURCE_READ_ROUTES`]; not in [`ADMIN_ROUTES`], which stays the
/// operation reads'.
pub const POLICY_READ_ROUTES: [&str; 1] = [INSTANCE_SECURITY_POLICY];

/// `GET`: the installation's `instance_id`, for every authenticated
/// operator (public-api OQ-API-16).
pub const INSTANCE_IDENTITY: &str = "/admin/v1/instance-identity";

/// The instance-identity read of [`admin_router`], `GET` (see the module
/// docs, "The instance identity"): the one route of the router whose
/// caller is any operator with a binding that counts, a tenant role's
/// included. A table of its own, beside [`POLICY_READ_ROUTES`]; not in
/// [`ADMIN_ROUTES`], which stays the operation reads'.
pub const IDENTITY_READ_ROUTES: [&str; 1] = [INSTANCE_IDENTITY];

/// `GET`: one page of operators; `POST`: enroll one.
pub const OPERATORS: &str = "/admin/v1/operators";
/// `PATCH`: disable the operator `{admin}`; `GET`: read it.
pub const OPERATOR: &str = "/admin/v1/operators/{admin}";
/// `GET`: one page of the credentials of `{admin}`; `POST`: add one.
pub const OPERATOR_CREDENTIALS: &str = "/admin/v1/operators/{admin}/credentials";
/// `PATCH`: revoke the credential `{credential}` of `{admin}`; `GET`: read
/// it.
pub const OPERATOR_CREDENTIAL: &str = "/admin/v1/operators/{admin}/credentials/{credential}";
/// `GET`: one page of role bindings; `POST`: create one.
pub const OPERATOR_ROLES: &str = "/admin/v1/operator-roles";
/// `PATCH`: enable or disable the role binding `{binding}`; `GET`: read it.
pub const OPERATOR_ROLE: &str = "/admin/v1/operator-roles/{binding}";

/// Every operator read route of [`admin_router`], all `GET` (see the module
/// docs, "Operators and role bindings"): the three lists and the one
/// object of each; a table of its own, beside [`ADMIN_ROUTES`], which stays
/// the operation reads'.
pub const OPERATOR_READ_ROUTES: [&str; 6] = [
    OPERATORS,
    OPERATOR,
    OPERATOR_CREDENTIALS,
    OPERATOR_CREDENTIAL,
    OPERATOR_ROLES,
    OPERATOR_ROLE,
];

/// `GET`: one page of the instance egress allowlist entries; `POST`:
/// create one.
pub const EGRESS_ALLOWLIST: &str = "/admin/v1/egress-allowlist";
/// `PATCH`: enable or disable the egress allowlist entry `{entry}`; `GET`:
/// read it.
pub const EGRESS_ENTRY: &str = "/admin/v1/egress-allowlist/{entry}";

/// The egress allowlist reads of [`admin_router`], all `GET` (see the
/// module docs, "Egress allowlist"): the page of entries and one entry. A
/// table of its own, beside [`OPERATOR_READ_ROUTES`]; not in
/// [`ADMIN_ROUTES`], which stays the operation reads'.
pub const EGRESS_READ_ROUTES: [&str; 2] = [EGRESS_ALLOWLIST, EGRESS_ENTRY];

/// `GET`: one page of the instance egress allowlist entries as the tenant
/// view lists them, for the tenant's `trust_admin` or `auditor`.
pub const TENANT_EGRESS_ALLOWLIST: &str = "/admin/v1/tenants/{tenant}/egress-allowlist";

/// The tenant view of the egress allowlist on [`admin_router`], `GET` (see
/// the module docs, "Egress allowlist"). A table of its own, beside
/// [`EGRESS_READ_ROUTES`], as its read class is not theirs (the tenant's
/// `trust_admin` or `auditor`, not an instance `security_admin`); not in
/// [`ADMIN_ROUTES`], which stays the operation reads'.
pub const TENANT_EGRESS_READ_ROUTES: [&str; 1] = [TENANT_EGRESS_ALLOWLIST];

/// `GET`: one page of resource servers; `POST`: create one.
pub const RESOURCE_SERVERS: &str = "/admin/v1/resource-servers";
/// `PATCH`: update or disable the resource server `{rs}`; `GET`: read it.
pub const RESOURCE_SERVER: &str = "/admin/v1/resource-servers/{rs}";

/// The resource server reads of [`admin_router`], all `GET` (see the module
/// docs, "Resource servers"): the page of resource servers and one. A table
/// of its own, beside [`EGRESS_READ_ROUTES`]; not in [`ADMIN_ROUTES`],
/// which stays the operation reads'.
pub const RESOURCE_SERVER_READ_ROUTES: [&str; 2] = [RESOURCE_SERVERS, RESOURCE_SERVER];

/// `GET`: one page of the tenant assignments of the resource server `{rs}`;
/// `POST`: create one.
pub const TENANT_ASSIGNMENTS: &str = "/admin/v1/resource-servers/{rs}/tenant-assignments";
/// `PATCH`: update or disable the assignment `{assignment}` of `{rs}`;
/// `GET`: read it.
pub const TENANT_ASSIGNMENT: &str =
    "/admin/v1/resource-servers/{rs}/tenant-assignments/{assignment}";

/// The tenant assignment reads of [`admin_router`], all `GET` (see the
/// module docs, "Tenant assignments"): the page of a resource server's
/// assignments and one. A table of its own, beside
/// [`RESOURCE_SERVER_READ_ROUTES`]; not in [`ADMIN_ROUTES`], which stays the
/// operation reads'.
pub const ASSIGNMENT_READ_ROUTES: [&str; 2] = [TENANT_ASSIGNMENTS, TENANT_ASSIGNMENT];

/// `GET`: one page of the actions of the resource server `{rs}`; `POST`:
/// create one.
pub const RESOURCE_ACTIONS: &str = "/admin/v1/resource-servers/{rs}/actions";
/// `PATCH`: update the action `{action}` of `{rs}` (a full replace, no short
/// form); `GET`: read it.
pub const RESOURCE_ACTION: &str = "/admin/v1/resource-servers/{rs}/actions/{action}";

/// The resource action reads of [`admin_router`], all `GET` (see the module
/// docs, "Resource actions"): the page of a resource server's actions and
/// one. A table of its own, beside [`ASSIGNMENT_READ_ROUTES`]; not in
/// [`ADMIN_ROUTES`], which stays the operation reads'.
pub const ACTION_READ_ROUTES: [&str; 2] = [RESOURCE_ACTIONS, RESOURCE_ACTION];

/// `GET`: one page of the checkers of the resource server `{rs}`; `POST`:
/// create one.
pub const CHECKER_IDENTITIES: &str = "/admin/v1/resource-servers/{rs}/checker-identities";
/// `PATCH`: rotate the key of the checker `{checker}` of `{rs}` or change
/// its status (no short form); `GET`: read it.
pub const CHECKER_IDENTITY: &str = "/admin/v1/resource-servers/{rs}/checker-identities/{checker}";
/// `POST`: add one tenant to the tenant set of the checker `{checker}` of
/// `{rs}`.
pub const CHECKER_TENANTS: &str =
    "/admin/v1/resource-servers/{rs}/checker-identities/{checker}/tenants";
/// `DELETE`: remove the tenant `{tenant}` from the tenant set of the
/// checker `{checker}` of `{rs}`.
pub const CHECKER_TENANT: &str =
    "/admin/v1/resource-servers/{rs}/checker-identities/{checker}/tenants/{tenant}";

/// The checker reads of [`admin_router`], all `GET` (see the module docs,
/// "Checkers"): the page of a resource server's checkers and one. A table
/// of its own, beside [`ACTION_READ_ROUTES`]; not in [`ADMIN_ROUTES`], which
/// stays the operation reads'.
pub const CHECKER_READ_ROUTES: [&str; 2] = [CHECKER_IDENTITIES, CHECKER_IDENTITY];

/// `GET`: one page of tenants; `POST`: create one (its ID and
/// `secret_namespace` generated, S10a-6).
pub const TENANTS: &str = "/admin/v1/tenants";
/// `PATCH`: update or disable the tenant `{tenant}`; `GET`: read it (the
/// tenant read class).
pub const TENANT: &str = "/admin/v1/tenants/{tenant}";

/// The tenant reads of [`admin_router`], all `GET` (see the module docs,
/// "Tenants"): the page of tenants and one. A table of its own, beside
/// [`CHECKER_READ_ROUTES`]; not in [`ADMIN_ROUTES`], which stays the
/// operation reads'.
pub const TENANT_READ_ROUTES: [&str; 2] = [TENANTS, TENANT];

/// `GET`: one page of the workload and service principals of `{tenant}`;
/// `POST`: create a workload principal (S10a-7).
pub const PRINCIPALS: &str = "/admin/v1/tenants/{tenant}/principals";
/// `PATCH`: update or disable the workload or service principal
/// `{principal}` of `{tenant}`; `GET`: read it.
pub const PRINCIPAL: &str = "/admin/v1/tenants/{tenant}/principals/{principal}";

/// The principal reads of [`admin_router`], all `GET` (see the module docs,
/// "Principals and service identities"): the page of a tenant's workload
/// and service principals and one. A table of its own, beside
/// [`TENANT_READ_ROUTES`]; not in [`ADMIN_ROUTES`], which stays the
/// operation reads'.
pub const PRINCIPAL_READ_ROUTES: [&str; 2] = [PRINCIPALS, PRINCIPAL];

/// `GET`: one page of the service identities of `{tenant}`; `POST`: create
/// a service principal with its service identity (S10a-7).
pub const SERVICES: &str = "/admin/v1/tenants/{tenant}/services";
/// `PATCH`: update or disable the service identity `{service}` of
/// `{tenant}`; `GET`: read it.
pub const SERVICE: &str = "/admin/v1/tenants/{tenant}/services/{service}";
/// `POST`: add one audience to the service identity `{service}` of
/// `{tenant}`.
pub const SERVICE_AUDIENCES: &str = "/admin/v1/tenants/{tenant}/services/{service}/audiences";
/// `DELETE`: remove the audience `{rs}` from the service identity
/// `{service}` of `{tenant}`.
pub const SERVICE_AUDIENCE: &str = "/admin/v1/tenants/{tenant}/services/{service}/audiences/{rs}";

/// The service identity reads of [`admin_router`], all `GET` (see the
/// module docs, "Principals and service identities"): the page of a
/// tenant's service identities and one. A table of its own, beside
/// [`PRINCIPAL_READ_ROUTES`]; not in [`ADMIN_ROUTES`], which stays the
/// operation reads'.
pub const SERVICE_READ_ROUTES: [&str; 2] = [SERVICES, SERVICE];

/// `GET`: one page of the principal bindings of `{tenant}`; `POST`: create
/// one (S10a-8).
pub const BINDINGS: &str = "/admin/v1/tenants/{tenant}/bindings";
/// `PATCH`: update or disable the principal binding `{binding}` of
/// `{tenant}`; `DELETE`: delete it; `GET`: read it.
pub const BINDING: &str = "/admin/v1/tenants/{tenant}/bindings/{binding}";

/// The principal binding reads of [`admin_router`], all `GET` (see the
/// module docs, "Principal bindings"): the page of a tenant's bindings and
/// one. A table of its own, beside [`SERVICE_READ_ROUTES`]; not in
/// [`ADMIN_ROUTES`], which stays the operation reads'.
pub const BINDING_READ_ROUTES: [&str; 2] = [BINDINGS, BINDING];

/// `GET`: one page of the service grants of `{tenant}`; `POST`: create one
/// (S10a-9).
pub const GRANTS: &str = "/admin/v1/tenants/{tenant}/grants";
/// `PATCH`: update or disable the service grant `{grant}` of `{tenant}`;
/// `DELETE`: delete it; `GET`: read it.
pub const GRANT: &str = "/admin/v1/tenants/{tenant}/grants/{grant}";
/// `POST`: add an allowed binding to the grant `{grant}` of `{tenant}`.
pub const GRANT_BINDINGS: &str = "/admin/v1/tenants/{tenant}/grants/{grant}/bindings";
/// `DELETE`: remove the allowed binding `{binding}` from the grant
/// `{grant}` of `{tenant}`.
pub const GRANT_BINDING: &str = "/admin/v1/tenants/{tenant}/grants/{grant}/bindings/{binding}";
/// `POST`: add an audience to the grant `{grant}` of `{tenant}`.
pub const GRANT_AUDIENCES: &str = "/admin/v1/tenants/{tenant}/grants/{grant}/audiences";
/// `DELETE`: remove the audience `{rs}` from the grant `{grant}` of
/// `{tenant}`.
pub const GRANT_AUDIENCE: &str = "/admin/v1/tenants/{tenant}/grants/{grant}/audiences/{rs}";

/// The service grant reads of [`admin_router`], all `GET` (see the module
/// docs, "Service grants"): the page of a tenant's grants and one. A table
/// of its own, beside [`BINDING_READ_ROUTES`]; not in [`ADMIN_ROUTES`],
/// which stays the operation reads'.
pub const GRANT_READ_ROUTES: [&str; 2] = [GRANTS, GRANT];

/// `GET`: one page of the issuer keys; `POST`: enroll one.
pub const ISSUER_KEYS: &str = "/admin/v1/issuer-keys";
/// `PATCH`: promote, retire or disable the issuer key `{kid}`; `GET`: read
/// it.
pub const ISSUER_KEY: &str = "/admin/v1/issuer-keys/{kid}";

/// The issuer key reads of [`admin_router`], all `GET` (see the module docs,
/// "Issuer keys"): the page of keys and one. A table of its own, beside
/// [`GRANT_READ_ROUTES`]; not in [`ADMIN_ROUTES`], which stays the operation
/// reads'.
pub const ISSUER_KEY_READ_ROUTES: [&str; 2] = [ISSUER_KEYS, ISSUER_KEY];

/// Every write route of [`admin_router`], with its one method (see the
/// module docs, "Writes"). Each later write route is listed here, not in
/// [`ADMIN_ROUTES`], which stays the operation reads'.
pub const ADMIN_WRITE_ROUTES: [(Method, &str); 51] = [
    (Method::POST, INSTANCE_APPROVE),
    (Method::POST, INSTANCE_CANCEL),
    (Method::POST, INSTANCE_REJECT),
    (Method::POST, TENANT_APPROVE),
    (Method::POST, TENANT_CANCEL),
    (Method::POST, TENANT_REJECT),
    (Method::PATCH, INSTANCE_SECURITY_POLICY),
    (Method::POST, KEYSETS),
    (Method::PATCH, KEYSET),
    (Method::POST, KEYSET_VERSIONS),
    (Method::PATCH, KEYSET_VERSION),
    (Method::POST, TRUST_SOURCES),
    (Method::PATCH, TRUST_SOURCE),
    (Method::POST, OPERATORS),
    (Method::PATCH, OPERATOR),
    (Method::POST, OPERATOR_CREDENTIALS),
    (Method::PATCH, OPERATOR_CREDENTIAL),
    (Method::POST, OPERATOR_ROLES),
    (Method::PATCH, OPERATOR_ROLE),
    (Method::POST, EGRESS_ALLOWLIST),
    (Method::PATCH, EGRESS_ENTRY),
    (Method::POST, RESOURCE_SERVERS),
    (Method::PATCH, RESOURCE_SERVER),
    (Method::POST, TENANT_ASSIGNMENTS),
    (Method::PATCH, TENANT_ASSIGNMENT),
    (Method::POST, RESOURCE_ACTIONS),
    (Method::PATCH, RESOURCE_ACTION),
    (Method::POST, CHECKER_IDENTITIES),
    (Method::PATCH, CHECKER_IDENTITY),
    (Method::POST, CHECKER_TENANTS),
    (Method::DELETE, CHECKER_TENANT),
    (Method::POST, TENANTS),
    (Method::PATCH, TENANT),
    (Method::POST, PRINCIPALS),
    (Method::PATCH, PRINCIPAL),
    (Method::POST, SERVICES),
    (Method::PATCH, SERVICE),
    (Method::POST, SERVICE_AUDIENCES),
    (Method::DELETE, SERVICE_AUDIENCE),
    (Method::POST, BINDINGS),
    (Method::PATCH, BINDING),
    (Method::DELETE, BINDING),
    (Method::POST, GRANTS),
    (Method::PATCH, GRANT),
    (Method::DELETE, GRANT),
    (Method::POST, GRANT_BINDINGS),
    (Method::DELETE, GRANT_BINDING),
    (Method::POST, GRANT_AUDIENCES),
    (Method::DELETE, GRANT_AUDIENCE),
    (Method::POST, ISSUER_KEYS),
    (Method::PATCH, ISSUER_KEY),
];

/// The dry run of [`INSTANCE_SECURITY_POLICY`]'s write.
pub const DRY_RUN_INSTANCE_SECURITY_POLICY: &str = "/admin/v1/dry-run/instance-security-policy";
/// The dry run of [`KEYSETS`]'s write.
pub const DRY_RUN_KEYSETS: &str = "/admin/v1/dry-run/tenants/{tenant}/keysets";
/// The dry run of [`KEYSET`]'s write.
pub const DRY_RUN_KEYSET: &str = "/admin/v1/dry-run/tenants/{tenant}/keysets/{keyset}";
/// The dry run of [`KEYSET_VERSIONS`]'s write.
pub const DRY_RUN_KEYSET_VERSIONS: &str =
    "/admin/v1/dry-run/tenants/{tenant}/keysets/{keyset}/versions";
/// The dry run of [`KEYSET_VERSION`]'s write.
pub const DRY_RUN_KEYSET_VERSION: &str =
    "/admin/v1/dry-run/tenants/{tenant}/keysets/{keyset}/versions/{version}";
/// The dry run of [`TRUST_SOURCES`]'s write.
pub const DRY_RUN_TRUST_SOURCES: &str = "/admin/v1/dry-run/tenants/{tenant}/trust-sources";
/// The dry run of [`TRUST_SOURCE`]'s write.
pub const DRY_RUN_TRUST_SOURCE: &str = "/admin/v1/dry-run/tenants/{tenant}/trust-sources/{source}";
/// The dry run of [`OPERATORS`]'s write.
pub const DRY_RUN_OPERATORS: &str = "/admin/v1/dry-run/operators";
/// The dry run of [`OPERATOR`]'s write.
pub const DRY_RUN_OPERATOR: &str = "/admin/v1/dry-run/operators/{admin}";
/// The dry run of [`OPERATOR_CREDENTIALS`]'s write.
pub const DRY_RUN_OPERATOR_CREDENTIALS: &str = "/admin/v1/dry-run/operators/{admin}/credentials";
/// The dry run of [`OPERATOR_CREDENTIAL`]'s write.
pub const DRY_RUN_OPERATOR_CREDENTIAL: &str =
    "/admin/v1/dry-run/operators/{admin}/credentials/{credential}";
/// The dry run of [`OPERATOR_ROLES`]'s write.
pub const DRY_RUN_OPERATOR_ROLES: &str = "/admin/v1/dry-run/operator-roles";
/// The dry run of [`OPERATOR_ROLE`]'s write.
pub const DRY_RUN_OPERATOR_ROLE: &str = "/admin/v1/dry-run/operator-roles/{binding}";
/// The dry run of [`EGRESS_ALLOWLIST`]'s write.
pub const DRY_RUN_EGRESS_ALLOWLIST: &str = "/admin/v1/dry-run/egress-allowlist";
/// The dry run of [`EGRESS_ENTRY`]'s write.
pub const DRY_RUN_EGRESS_ENTRY: &str = "/admin/v1/dry-run/egress-allowlist/{entry}";
/// The dry run of [`RESOURCE_SERVERS`]'s write.
pub const DRY_RUN_RESOURCE_SERVERS: &str = "/admin/v1/dry-run/resource-servers";
/// The dry run of [`RESOURCE_SERVER`]'s write.
pub const DRY_RUN_RESOURCE_SERVER: &str = "/admin/v1/dry-run/resource-servers/{rs}";
/// The dry run of [`TENANT_ASSIGNMENTS`]'s write.
pub const DRY_RUN_TENANT_ASSIGNMENTS: &str =
    "/admin/v1/dry-run/resource-servers/{rs}/tenant-assignments";
/// The dry run of [`TENANT_ASSIGNMENT`]'s write.
pub const DRY_RUN_TENANT_ASSIGNMENT: &str =
    "/admin/v1/dry-run/resource-servers/{rs}/tenant-assignments/{assignment}";
/// The dry run of [`RESOURCE_ACTIONS`]'s write.
pub const DRY_RUN_RESOURCE_ACTIONS: &str = "/admin/v1/dry-run/resource-servers/{rs}/actions";
/// The dry run of [`RESOURCE_ACTION`]'s write.
pub const DRY_RUN_RESOURCE_ACTION: &str =
    "/admin/v1/dry-run/resource-servers/{rs}/actions/{action}";
/// The dry run of [`CHECKER_IDENTITIES`]'s write.
pub const DRY_RUN_CHECKER_IDENTITIES: &str =
    "/admin/v1/dry-run/resource-servers/{rs}/checker-identities";
/// The dry run of [`CHECKER_IDENTITY`]'s write.
pub const DRY_RUN_CHECKER_IDENTITY: &str =
    "/admin/v1/dry-run/resource-servers/{rs}/checker-identities/{checker}";
/// The dry run of [`CHECKER_TENANTS`]'s write.
pub const DRY_RUN_CHECKER_TENANTS: &str =
    "/admin/v1/dry-run/resource-servers/{rs}/checker-identities/{checker}/tenants";
/// The dry run of [`CHECKER_TENANT`]'s write.
pub const DRY_RUN_CHECKER_TENANT: &str =
    "/admin/v1/dry-run/resource-servers/{rs}/checker-identities/{checker}/tenants/{tenant}";
/// The dry run of [`TENANTS`]'s write.
pub const DRY_RUN_TENANTS: &str = "/admin/v1/dry-run/tenants";
/// The dry run of [`TENANT`]'s write.
pub const DRY_RUN_TENANT: &str = "/admin/v1/dry-run/tenants/{tenant}";
/// The dry run of [`PRINCIPALS`]'s write.
pub const DRY_RUN_PRINCIPALS: &str = "/admin/v1/dry-run/tenants/{tenant}/principals";
/// The dry run of [`PRINCIPAL`]'s write.
pub const DRY_RUN_PRINCIPAL: &str = "/admin/v1/dry-run/tenants/{tenant}/principals/{principal}";
/// The dry run of [`SERVICES`]'s write.
pub const DRY_RUN_SERVICES: &str = "/admin/v1/dry-run/tenants/{tenant}/services";
/// The dry run of [`SERVICE`]'s write.
pub const DRY_RUN_SERVICE: &str = "/admin/v1/dry-run/tenants/{tenant}/services/{service}";
/// The dry run of [`SERVICE_AUDIENCES`]'s write.
pub const DRY_RUN_SERVICE_AUDIENCES: &str =
    "/admin/v1/dry-run/tenants/{tenant}/services/{service}/audiences";
/// The dry run of [`SERVICE_AUDIENCE`]'s write.
pub const DRY_RUN_SERVICE_AUDIENCE: &str =
    "/admin/v1/dry-run/tenants/{tenant}/services/{service}/audiences/{rs}";
/// The dry run of [`BINDINGS`]'s write.
pub const DRY_RUN_BINDINGS: &str = "/admin/v1/dry-run/tenants/{tenant}/bindings";
/// The dry run of [`BINDING`]'s two writes.
pub const DRY_RUN_BINDING: &str = "/admin/v1/dry-run/tenants/{tenant}/bindings/{binding}";
/// The dry run of [`GRANTS`]'s write.
pub const DRY_RUN_GRANTS: &str = "/admin/v1/dry-run/tenants/{tenant}/grants";
/// The dry run of [`GRANT`]'s two writes.
pub const DRY_RUN_GRANT: &str = "/admin/v1/dry-run/tenants/{tenant}/grants/{grant}";
/// The dry run of [`GRANT_BINDINGS`]'s write.
pub const DRY_RUN_GRANT_BINDINGS: &str =
    "/admin/v1/dry-run/tenants/{tenant}/grants/{grant}/bindings";
/// The dry run of [`GRANT_BINDING`]'s write.
pub const DRY_RUN_GRANT_BINDING: &str =
    "/admin/v1/dry-run/tenants/{tenant}/grants/{grant}/bindings/{binding}";
/// The dry run of [`GRANT_AUDIENCES`]'s write.
pub const DRY_RUN_GRANT_AUDIENCES: &str =
    "/admin/v1/dry-run/tenants/{tenant}/grants/{grant}/audiences";
/// The dry run of [`GRANT_AUDIENCE`]'s write.
pub const DRY_RUN_GRANT_AUDIENCE: &str =
    "/admin/v1/dry-run/tenants/{tenant}/grants/{grant}/audiences/{rs}";

/// The dry run of [`ISSUER_KEYS`]'s write.
pub const DRY_RUN_ISSUER_KEYS: &str = "/admin/v1/dry-run/issuer-keys";
/// The dry run of [`ISSUER_KEY`]'s write.
pub const DRY_RUN_ISSUER_KEY: &str = "/admin/v1/dry-run/issuer-keys/{kid}";

/// Every dry run route of [`admin_router`] (see the module docs, "Dry
/// runs"): each write of [`ADMIN_WRITE_ROUTES`] but the approve, cancel and
/// reject of an operation, at the same method, its path's `/admin/v1/`
/// prefix `/admin/v1/dry-run/`. A table of its own: [`ADMIN_WRITE_ROUTES`]
/// stays the writes'.
pub const ADMIN_DRY_RUN_ROUTES: [(Method, &str); 45] = [
    (Method::PATCH, DRY_RUN_INSTANCE_SECURITY_POLICY),
    (Method::POST, DRY_RUN_KEYSETS),
    (Method::PATCH, DRY_RUN_KEYSET),
    (Method::POST, DRY_RUN_KEYSET_VERSIONS),
    (Method::PATCH, DRY_RUN_KEYSET_VERSION),
    (Method::POST, DRY_RUN_TRUST_SOURCES),
    (Method::PATCH, DRY_RUN_TRUST_SOURCE),
    (Method::POST, DRY_RUN_OPERATORS),
    (Method::PATCH, DRY_RUN_OPERATOR),
    (Method::POST, DRY_RUN_OPERATOR_CREDENTIALS),
    (Method::PATCH, DRY_RUN_OPERATOR_CREDENTIAL),
    (Method::POST, DRY_RUN_OPERATOR_ROLES),
    (Method::PATCH, DRY_RUN_OPERATOR_ROLE),
    (Method::POST, DRY_RUN_EGRESS_ALLOWLIST),
    (Method::PATCH, DRY_RUN_EGRESS_ENTRY),
    (Method::POST, DRY_RUN_RESOURCE_SERVERS),
    (Method::PATCH, DRY_RUN_RESOURCE_SERVER),
    (Method::POST, DRY_RUN_TENANT_ASSIGNMENTS),
    (Method::PATCH, DRY_RUN_TENANT_ASSIGNMENT),
    (Method::POST, DRY_RUN_RESOURCE_ACTIONS),
    (Method::PATCH, DRY_RUN_RESOURCE_ACTION),
    (Method::POST, DRY_RUN_CHECKER_IDENTITIES),
    (Method::PATCH, DRY_RUN_CHECKER_IDENTITY),
    (Method::POST, DRY_RUN_CHECKER_TENANTS),
    (Method::DELETE, DRY_RUN_CHECKER_TENANT),
    (Method::POST, DRY_RUN_TENANTS),
    (Method::PATCH, DRY_RUN_TENANT),
    (Method::POST, DRY_RUN_PRINCIPALS),
    (Method::PATCH, DRY_RUN_PRINCIPAL),
    (Method::POST, DRY_RUN_SERVICES),
    (Method::PATCH, DRY_RUN_SERVICE),
    (Method::POST, DRY_RUN_SERVICE_AUDIENCES),
    (Method::DELETE, DRY_RUN_SERVICE_AUDIENCE),
    (Method::POST, DRY_RUN_BINDINGS),
    (Method::PATCH, DRY_RUN_BINDING),
    (Method::DELETE, DRY_RUN_BINDING),
    (Method::POST, DRY_RUN_GRANTS),
    (Method::PATCH, DRY_RUN_GRANT),
    (Method::DELETE, DRY_RUN_GRANT),
    (Method::POST, DRY_RUN_GRANT_BINDINGS),
    (Method::DELETE, DRY_RUN_GRANT_BINDING),
    (Method::POST, DRY_RUN_GRANT_AUDIENCES),
    (Method::DELETE, DRY_RUN_GRANT_AUDIENCE),
    (Method::POST, DRY_RUN_ISSUER_KEYS),
    (Method::PATCH, DRY_RUN_ISSUER_KEY),
];

/// What the admin handlers share: the pool, the clock (a list's "open at
/// now", a write's time), the ID generator of the writes, the allowed
/// algorithm set of the keyset writes and approvals, and the
/// `lock_timeout` and `statement_timeout` of every write's transaction and
/// every read's.
#[derive(Clone)]
pub struct AdminState {
    pool: PgPool,
    clock: Arc<dyn Clock + Send>,
    ids: Arc<dyn IdGenerator>,
    allowed: &'static [Algorithm],
    lock_timeout: Duration,
    statement_timeout: Duration,
    /// Set by the unit tests of the refusals of a request's bytes, which
    /// have no store: the write extractor skips its credential check. Read
    /// only under `cfg!(test)`.
    reads_bodies_unchecked: bool,
    /// Whether the configured sink's forwarder failed to start: the policy
    /// row's validation is then not trusted by the issuer keys' alert.
    sink_forwarder_failed: bool,
}

impl AdminState {
    /// The state of the production router: [`RandomIds`],
    /// [`DEFAULT_ALLOWED_ALGORITHMS`] as the allowed set (interim, until
    /// the deployment configures it; OQ-TP-3), and the timeouts of the
    /// writes and the reads [`DEFAULT_LOCK_TIMEOUT`] and [`DEFAULT_STATEMENT_TIMEOUT`]
    /// (`main` sets the configured ones, [`AdminTimeouts`], with
    /// [`AdminState::with_timeouts`] before it serves the admin listener).
    pub fn new(pool: PgPool, clock: Arc<dyn Clock + Send>) -> Self {
        Self {
            pool,
            clock,
            ids: Arc::new(RandomIds::new()),
            allowed: DEFAULT_ALLOWED_ALGORITHMS,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            statement_timeout: DEFAULT_STATEMENT_TIMEOUT,
            reads_bodies_unchecked: false,
            sink_forwarder_failed: false,
        }
    }

    /// The same state for a server whose configured sink's forwarder failed
    /// to start: a promotion or a disable alerts, whatever the policy row
    /// holds (public-api API-153).
    #[must_use]
    pub fn with_failed_sink_forwarder(self) -> Self {
        Self {
            sink_forwarder_failed: true,
            ..self
        }
    }

    /// The same state with `ids` as the writes' ID generator (a test's
    /// deterministic or failing one).
    #[must_use]
    pub fn with_ids(self, ids: Arc<dyn IdGenerator>) -> Self {
        Self { ids, ..self }
    }

    /// The same state with `lock_timeout` and `statement_timeout` as the
    /// bounds of every write's transaction and every read's (see the module
    /// docs, "The transaction"; the name predates the reads' bounds): a
    /// test's shorter ones. Each is taken in whole
    /// milliseconds, at least 1 (PostgreSQL reads 0 as no timeout), and is
    /// an upper bound: a stricter setting of the session wins
    /// ([`effective_bound`]).
    #[must_use]
    pub fn with_write_timeouts(self, lock_timeout: Duration, statement_timeout: Duration) -> Self {
        Self {
            lock_timeout,
            statement_timeout,
            ..self
        }
    }

    /// The same state with the bounds of a parsed configuration
    /// ([`AdminTimeouts::from_lookup`]): [`AdminState::with_write_timeouts`]
    /// with its two bounds. `AdminTimeouts::default()` gives the state's own
    /// defaults, 5 s and 30 s.
    #[must_use]
    pub fn with_timeouts(self, timeouts: AdminTimeouts) -> Self {
        self.with_write_timeouts(timeouts.lock_timeout(), timeouts.statement_timeout())
    }
}

/// The admin router (see the module docs): the operation reads of D4, the
/// other reads (the instance-identity read among them) and the writes of
/// [`ADMIN_WRITE_ROUTES`]. Never merged into [`crate::app`]; served only
/// by the admin listener ([`AdminListener`], D5). A route's `HEAD` is
/// the fallback's, not its `GET` handler's.
pub fn admin_router(state: AdminState) -> Router {
    // Later slices add their write routes to `registered()`, each with the
    // route class of its handler's phases, listed in ADMIN_WRITE_ROUTES and
    // the module docs, its handler taking an `AdminWrite` (which extracts
    // the peer first) and calling `run_write`.
    finish(routes(), state)
}

/// One route of [`registered`]: the method it is listed with (`GET` for a
/// read of [`ADMIN_ROUTES`], [`KEYSET_READ_ROUTES`],
/// [`SOURCE_READ_ROUTES`], [`POLICY_READ_ROUTES`],
/// [`IDENTITY_READ_ROUTES`], [`OPERATOR_READ_ROUTES`],
/// [`EGRESS_READ_ROUTES`], [`TENANT_EGRESS_READ_ROUTES`],
/// [`RESOURCE_SERVER_READ_ROUTES`],
/// [`ASSIGNMENT_READ_ROUTES`], [`ACTION_READ_ROUTES`],
/// [`CHECKER_READ_ROUTES`], [`TENANT_READ_ROUTES`],
/// [`PRINCIPAL_READ_ROUTES`], [`SERVICE_READ_ROUTES`],
/// [`BINDING_READ_ROUTES`] or [`GRANT_READ_ROUTES`], its one method for a
/// write of [`ADMIN_WRITE_ROUTES`]), its path, the route class of its
/// handler's phases (which picks the serve loop's request deadline D, see
/// `serve`'s module docs, "The request deadline D") and its method
/// router. A path that is a read and a write is two routes (a binding's or
/// a grant's, a read and two writes, three), whose method routers
/// [`routes`] merges.
type Route = (Method, &'static str, RouteClass, MethodRouter<AdminState>);

/// Every route of [`admin_router`] with its route class, the one source of
/// [`routes`] (the router) and of [`route_class`] (the serve loop's
/// classifier), so no route is routed without a class or classed without
/// a route. A unit test pins its methods and paths to [`ADMIN_ROUTES`],
/// [`KEYSET_READ_ROUTES`], [`SOURCE_READ_ROUTES`], [`POLICY_READ_ROUTES`],
/// [`IDENTITY_READ_ROUTES`], [`OPERATOR_READ_ROUTES`],
/// [`EGRESS_READ_ROUTES`], [`TENANT_EGRESS_READ_ROUTES`],
/// [`RESOURCE_SERVER_READ_ROUTES`],
/// [`ASSIGNMENT_READ_ROUTES`], [`ACTION_READ_ROUTES`],
/// [`CHECKER_READ_ROUTES`], [`TENANT_READ_ROUTES`],
/// [`PRINCIPAL_READ_ROUTES`], [`SERVICE_READ_ROUTES`],
/// [`BINDING_READ_ROUTES`], [`GRANT_READ_ROUTES`] and
/// [`ADMIN_WRITE_ROUTES`] and [`ADMIN_DRY_RUN_ROUTES`], so a route missing
/// from the tables (which drive the tests that every route is 401 without
/// a peer) fails it. A read's class is [`RouteClass::Read`]; a write names
/// its own, and its dry run has the same.
fn registered() -> Vec<Route> {
    let mut routes = vec![
        read(INSTANCE_OPERATIONS, operations::list_instance),
        read(INSTANCE_OPERATION, operations::read_instance),
        read(TENANT_OPERATIONS, operations::list_tenant),
        read(TENANT_OPERATION, operations::read_tenant),
        read(KEYSETS, keyset_parents::list),
        read(KEYSET, keyset_parents::read),
        read(KEYSET_VERSIONS, keysets::list),
        read(KEYSET_VERSION, keysets::read),
        read(TRUST_SOURCES, sources::list),
        read(TRUST_SOURCE, sources::read),
        read(INSTANCE_SECURITY_POLICY, policy::read),
        read(INSTANCE_IDENTITY, identity::read),
        write_post(
            INSTANCE_APPROVE,
            RouteClass::Approve,
            approvals::approve_instance,
        ),
        write_post(
            INSTANCE_CANCEL,
            RouteClass::Write,
            approvals::cancel_instance,
        ),
        write_post(
            INSTANCE_REJECT,
            RouteClass::Write,
            approvals::reject_instance,
        ),
        write_post(
            TENANT_APPROVE,
            RouteClass::Approve,
            approvals::approve_tenant,
        ),
        write_post(TENANT_CANCEL, RouteClass::Write, approvals::cancel_tenant),
        write_post(TENANT_REJECT, RouteClass::Write, approvals::reject_tenant),
        read(OPERATORS, operators::list_operators),
        read(OPERATOR, operators::read_operator),
        read(OPERATOR_CREDENTIALS, operators::list_credentials),
        read(OPERATOR_CREDENTIAL, operators::read_credential),
        read(OPERATOR_ROLES, operators::list_roles),
        read(OPERATOR_ROLE, operators::read_binding),
        read(EGRESS_ALLOWLIST, egress::list),
        read(EGRESS_ENTRY, egress::read),
        read(TENANT_EGRESS_ALLOWLIST, egress::list_tenant),
        read(RESOURCE_SERVERS, resource_servers::list),
        read(RESOURCE_SERVER, resource_servers::read),
        read(TENANT_ASSIGNMENTS, assignments::list),
        read(TENANT_ASSIGNMENT, assignments::read),
        read(RESOURCE_ACTIONS, actions::list),
        read(RESOURCE_ACTION, actions::read),
        read(CHECKER_IDENTITIES, checkers::list),
        read(CHECKER_IDENTITY, checkers::read),
        read(TENANTS, tenants::list),
        read(TENANT, tenants::read),
        read(PRINCIPALS, principals::list),
        read(PRINCIPAL, principals::read),
        read(SERVICES, services::list),
        read(SERVICE, services::read),
        read(BINDINGS, bindings::list),
        read(BINDING, bindings::read),
        read(GRANTS, grants::list),
        read(GRANT, grants::read),
        read(ISSUER_KEYS, issuer_keys::list),
        read(ISSUER_KEY, issuer_keys::read),
    ];
    routes.extend(runnable::<Commit>());
    // The dry runs: the same writes run by `Dry`, each at its path of
    // ADMIN_DRY_RUN_ROUTES, which lists them in the order of `runnable` (a
    // unit test pins each to its write's method and path).
    routes.extend(
        runnable::<Dry>()
            .into_iter()
            .zip(ADMIN_DRY_RUN_ROUTES)
            .map(|((_, _, class, methods), (method, path))| (method, path, class, methods)),
    );
    routes
}

/// Every write that has a dry run (each of [`ADMIN_WRITE_ROUTES`] but the
/// approve, cancel and reject of an operation), in the order of
/// [`ADMIN_DRY_RUN_ROUTES`], its handler run by `R`: [`Commit`] on its own
/// path, [`Dry`] on its dry run's.
fn runnable<R: Runner>() -> [Route; 45] {
    [
        write_patch(
            INSTANCE_SECURITY_POLICY,
            RouteClass::Write,
            policy::toggle::<R>,
        ),
        write_post(KEYSETS, RouteClass::Write, keyset_parents::create::<R>),
        write_patch(KEYSET, RouteClass::Write, keyset_parents::update::<R>),
        write_post(
            KEYSET_VERSIONS,
            RouteClass::KeysetCreate,
            keysets::create::<R>,
        ),
        write_patch(KEYSET_VERSION, RouteClass::Write, keysets::update::<R>),
        write_post(TRUST_SOURCES, RouteClass::Write, sources::create::<R>),
        write_patch(TRUST_SOURCE, RouteClass::Write, sources::update::<R>),
        write_post(OPERATORS, RouteClass::Write, operators::enroll::<R>),
        write_patch(OPERATOR, RouteClass::Write, operators::disable::<R>),
        write_post(
            OPERATOR_CREDENTIALS,
            RouteClass::Write,
            operators::add_credential::<R>,
        ),
        write_patch(
            OPERATOR_CREDENTIAL,
            RouteClass::Write,
            operators::revoke::<R>,
        ),
        write_post(
            OPERATOR_ROLES,
            RouteClass::Write,
            operators::create_binding::<R>,
        ),
        write_patch(
            OPERATOR_ROLE,
            RouteClass::Write,
            operators::update_binding::<R>,
        ),
        write_post(EGRESS_ALLOWLIST, RouteClass::Write, egress::create::<R>),
        write_patch(EGRESS_ENTRY, RouteClass::Write, egress::update::<R>),
        write_post(
            RESOURCE_SERVERS,
            RouteClass::Write,
            resource_servers::create::<R>,
        ),
        write_patch(
            RESOURCE_SERVER,
            RouteClass::Write,
            resource_servers::update::<R>,
        ),
        write_post(
            TENANT_ASSIGNMENTS,
            RouteClass::Write,
            assignments::create::<R>,
        ),
        write_patch(
            TENANT_ASSIGNMENT,
            RouteClass::Write,
            assignments::update::<R>,
        ),
        write_post(RESOURCE_ACTIONS, RouteClass::Write, actions::create::<R>),
        write_patch(RESOURCE_ACTION, RouteClass::Write, actions::update::<R>),
        write_post(CHECKER_IDENTITIES, RouteClass::Write, checkers::create::<R>),
        write_patch(CHECKER_IDENTITY, RouteClass::Write, checkers::update::<R>),
        write_post(
            CHECKER_TENANTS,
            RouteClass::Write,
            checkers::add_tenant::<R>,
        ),
        write_delete(
            CHECKER_TENANT,
            RouteClass::Write,
            checkers::remove_tenant::<R>,
        ),
        write_post(TENANTS, RouteClass::Write, tenants::create::<R>),
        write_patch(TENANT, RouteClass::Write, tenants::update::<R>),
        write_post(PRINCIPALS, RouteClass::Write, principals::create::<R>),
        write_patch(PRINCIPAL, RouteClass::Write, principals::update::<R>),
        write_post(SERVICES, RouteClass::Write, services::create::<R>),
        write_patch(SERVICE, RouteClass::Write, services::update::<R>),
        write_post(
            SERVICE_AUDIENCES,
            RouteClass::Write,
            services::add_audience::<R>,
        ),
        write_delete(
            SERVICE_AUDIENCE,
            RouteClass::Write,
            services::remove_audience::<R>,
        ),
        write_post(BINDINGS, RouteClass::Write, bindings::create::<R>),
        write_patch(BINDING, RouteClass::Write, bindings::update::<R>),
        write_delete(BINDING, RouteClass::Write, bindings::delete::<R>),
        write_post(GRANTS, RouteClass::Write, grants::create::<R>),
        write_patch(GRANT, RouteClass::Write, grants::update::<R>),
        write_delete(GRANT, RouteClass::Write, grants::delete::<R>),
        write_post(GRANT_BINDINGS, RouteClass::Write, grants::add_binding::<R>),
        write_delete(
            GRANT_BINDING,
            RouteClass::Write,
            grants::remove_binding::<R>,
        ),
        write_post(
            GRANT_AUDIENCES,
            RouteClass::Write,
            grants::add_audience::<R>,
        ),
        write_delete(
            GRANT_AUDIENCE,
            RouteClass::Write,
            grants::remove_audience::<R>,
        ),
        write_post(ISSUER_KEYS, RouteClass::Write, issuer_keys::create::<R>),
        write_patch(ISSUER_KEY, RouteClass::Write, issuer_keys::update::<R>),
    ]
}

/// A read: `handler` on `GET`, of the read class; its `HEAD` is the
/// fallback's.
fn read<H, T>(path: &'static str, handler: H) -> Route
where
    H: Handler<T, AdminState>,
    T: 'static,
{
    (
        Method::GET,
        path,
        RouteClass::Read,
        get(handler).head(unknown),
    )
}

/// A write of `class`: `handler` on `POST` alone.
fn write_post<H, T>(path: &'static str, class: RouteClass, handler: H) -> Route
where
    H: Handler<T, AdminState>,
    T: 'static,
{
    (Method::POST, path, class, post(handler))
}

/// A write of `class`: `handler` on `PATCH` alone.
fn write_patch<H, T>(path: &'static str, class: RouteClass, handler: H) -> Route
where
    H: Handler<T, AdminState>,
    T: 'static,
{
    (Method::PATCH, path, class, patch(handler))
}

/// A write of `class`: `handler` on `DELETE` alone.
fn write_delete<H, T>(path: &'static str, class: RouteClass, handler: H) -> Route
where
    H: Handler<T, AdminState>,
    T: 'static,
{
    (Method::DELETE, path, class, delete(handler))
}

/// The routes of [`admin_router`]: those of [`registered`], and no other.
fn routes() -> Router<AdminState> {
    registered()
        .into_iter()
        .fold(Router::new(), |router, (_, path, _, methods)| {
            router.route(path, methods)
        })
}

/// The class of the route of [`registered`] that the router matches for
/// `method` and `target` (a request's path): the serve loop's classifier,
/// which picks the request's deadline D. Matched as the router (`matchit`)
/// matches, segment by segment, a `{parameter}` taking one segment, which
/// may be empty unless it is the path's last. `None` when no route matches
/// (the router's fallback answers it), a route's `HEAD` included (a read
/// is registered on `GET`).
pub(crate) fn route_class(method: &Method, target: &str) -> Option<RouteClass> {
    /// The method, path and class of every route of [`registered`],
    /// without its method router: built once.
    static CLASSES: LazyLock<Vec<(Method, &'static str, RouteClass)>> = LazyLock::new(|| {
        registered()
            .into_iter()
            .map(|(method, pattern, class, _)| (method, pattern, class))
            .collect()
    });
    CLASSES
        .iter()
        .find(|(routed, pattern, _)| routed == method && matches_pattern(pattern, target))
        .map(|(_, _, class)| *class)
}

/// Whether `target` matches the route pattern `pattern`, as the router
/// (`matchit`) matches it (see [`route_class`]).
fn matches_pattern(pattern: &str, target: &str) -> bool {
    let mut templates = pattern.split('/');
    let mut segments = target.split('/');
    loop {
        match (templates.next(), segments.next()) {
            (None, None) => return true,
            (Some(template), Some(segment))
                if template.starts_with('{') && template.ends_with('}') =>
            {
                // `matchit` takes an empty parameter in the middle of a
                // path, not at its end.
                if segment.is_empty() && templates.clone().next().is_none() {
                    return false;
                }
            }
            (Some(template), Some(segment)) if template == segment => {}
            _ => return false,
        }
    }
}

/// `routes` with the fallbacks, the state and the response layer: the
/// router of [`admin_router`], and of the unit tests' write routes.
///
/// The layer wraps the routed router whole, as the one service of an outer
/// router with no route: `axum` adds `Allow` to a method-not-allowed answer
/// after a layer of [`Router::layer`] ran (that layer wraps each route's
/// handlers, inside the method routing), so only a layer outside the
/// routing sees, and removes, it. The outer router calls the inner one as
/// a nested service: it adds no `Allow`, no matched path and no path
/// parameter of its own.
fn finish(routes: Router<AdminState>, state: AdminState) -> Router {
    let routed = routes
        .fallback(unknown)
        .method_not_allowed_fallback(unknown)
        .with_state(state);
    Router::new()
        .fallback_service(routed)
        .layer(map_response(response_headers))
}

/// An unknown path or method, and a route's `HEAD`: 401 without a peer,
/// else 404.
async fn unknown(_: AdminPeer) -> AdminHttpError {
    AdminHttpError::NOT_FOUND
}

/// Sets `Cache-Control: no-store` on every response of the router, and
/// removes the `Allow` header that `axum` adds to the answer of a method a
/// path does not serve: a wrong method is the neutral answer of an unknown
/// path, which names no method.
async fn response_headers(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().remove(header::ALLOW);
    response
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode},
    };
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tower::ServiceExt;

    use super::*;
    use crate::operation::SystemClock;

    /// A pool that never connects: these tests never reach the store.
    fn state() -> AdminState {
        let options = PgConnectOptions::new().host("127.0.0.1").port(1);
        let pool = PgPoolOptions::new().connect_lazy_with(options);
        AdminState::new(pool, Arc::new(SystemClock))
    }

    /// `with_timeouts` puts each parsed bound in its own field: a lock
    /// bound of 150 ms and a statement bound of 9 s, which a swap of the
    /// two arguments would show, and the defaults without a configuration.
    #[tokio::test]
    async fn with_timeouts_sets_each_bound_in_its_own_field() {
        let configured = AdminTimeouts::from_lookup(|name| match name {
            "SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS" => Some("150".into()),
            "SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS" => Some("9000".into()),
            _ => None,
        })
        .unwrap();
        let state = state().with_timeouts(configured);
        assert_eq!(state.lock_timeout, Duration::from_millis(150));
        assert_eq!(state.statement_timeout, Duration::from_millis(9000));
        let state = self::state().with_timeouts(AdminTimeouts::default());
        assert_eq!(state.lock_timeout, DEFAULT_LOCK_TIMEOUT);
        assert_eq!(state.statement_timeout, DEFAULT_STATEMENT_TIMEOUT);
    }

    /// `(method, path)` pairs in one order (a [`Method`] has none of its
    /// own).
    fn sorted(mut routes: Vec<(Method, &'static str)>) -> Vec<(Method, &'static str)> {
        routes.sort_by(|(a, a_path), (b, b_path)| (a.as_str(), a_path).cmp(&(b.as_str(), b_path)));
        routes
    }

    /// The router registers exactly the routes of the twenty tables,
    /// each once: every read of [`ADMIN_ROUTES`], [`KEYSET_READ_ROUTES`],
    /// [`SOURCE_READ_ROUTES`], [`POLICY_READ_ROUTES`],
    /// [`IDENTITY_READ_ROUTES`], [`OPERATOR_READ_ROUTES`],
    /// [`EGRESS_READ_ROUTES`], [`TENANT_EGRESS_READ_ROUTES`],
    /// [`RESOURCE_SERVER_READ_ROUTES`],
    /// [`ASSIGNMENT_READ_ROUTES`], [`ACTION_READ_ROUTES`],
    /// [`CHECKER_READ_ROUTES`], [`TENANT_READ_ROUTES`],
    /// [`PRINCIPAL_READ_ROUTES`], [`SERVICE_READ_ROUTES`],
    /// [`BINDING_READ_ROUTES`], [`GRANT_READ_ROUTES`] and
    /// [`ISSUER_KEY_READ_ROUTES`] on `GET` and every
    /// write of [`ADMIN_WRITE_ROUTES`] and [`ADMIN_DRY_RUN_ROUTES`] on its
    /// one method, and nothing else. The table-driven tests
    /// (`write::tests`) prove every listed route 401 without a peer; this
    /// one leaves no route outside them.
    #[test]
    fn the_router_registers_exactly_the_twenty_tables() {
        let listed = sorted(
            ADMIN_ROUTES
                .into_iter()
                .chain(KEYSET_READ_ROUTES)
                .chain(SOURCE_READ_ROUTES)
                .chain(POLICY_READ_ROUTES)
                .chain(IDENTITY_READ_ROUTES)
                .chain(OPERATOR_READ_ROUTES)
                .chain(EGRESS_READ_ROUTES)
                .chain(TENANT_EGRESS_READ_ROUTES)
                .chain(RESOURCE_SERVER_READ_ROUTES)
                .chain(ASSIGNMENT_READ_ROUTES)
                .chain(ACTION_READ_ROUTES)
                .chain(CHECKER_READ_ROUTES)
                .chain(TENANT_READ_ROUTES)
                .chain(PRINCIPAL_READ_ROUTES)
                .chain(SERVICE_READ_ROUTES)
                .chain(BINDING_READ_ROUTES)
                .chain(GRANT_READ_ROUTES)
                .chain(ISSUER_KEY_READ_ROUTES)
                .map(|path| (Method::GET, path))
                .chain(ADMIN_WRITE_ROUTES)
                .chain(ADMIN_DRY_RUN_ROUTES)
                .collect(),
        );
        let registered = sorted(
            registered()
                .into_iter()
                .map(|(method, path, _, _)| (method, path))
                .collect(),
        );
        assert_eq!(registered, listed);
        let mut once = listed.clone();
        once.dedup();
        assert_eq!(once, listed, "a route listed twice");
        // `routes` builds the router from `registered` alone; axum panics
        // on a method registered twice on one path.
        drop(routes());
    }

    /// Each dry run route is its write's: the same method, and the write's
    /// path with `/admin/v1/dry-run/` for `/admin/v1/`; the writes that
    /// have none are the approve, cancel and reject of an operation. The
    /// order is [`runnable`]'s, which registers each dry run with its
    /// write's handler and class.
    #[test]
    fn each_dry_run_is_its_writes() {
        let operations = [
            INSTANCE_APPROVE,
            INSTANCE_CANCEL,
            INSTANCE_REJECT,
            TENANT_APPROVE,
            TENANT_CANCEL,
            TENANT_REJECT,
        ];
        let writes: Vec<(Method, String)> = ADMIN_WRITE_ROUTES
            .into_iter()
            .filter(|(_, path)| !operations.contains(path))
            .map(|(method, path)| {
                let rest = path.strip_prefix("/admin/v1/").unwrap();
                (method, format!("/admin/v1/dry-run/{rest}"))
            })
            .collect();
        let dry: Vec<(Method, String)> = ADMIN_DRY_RUN_ROUTES
            .into_iter()
            .map(|(method, path)| (method, path.to_owned()))
            .collect();
        assert_eq!(dry, writes);
        let committed: Vec<(Method, String)> = runnable::<Commit>()
            .into_iter()
            .map(|(method, path, _, _)| {
                let rest = path.strip_prefix("/admin/v1/").unwrap();
                (method, format!("/admin/v1/dry-run/{rest}"))
            })
            .collect();
        assert_eq!(committed, dry);
        let classes = |routes: [Route; 45]| routes.map(|(_, _, class, _)| class);
        assert_eq!(classes(runnable::<Commit>()), classes(runnable::<Dry>()));
    }

    /// Each route, read or write, with its parameters filled in, and other
    /// `/admin` paths.
    fn admin_paths() -> Vec<String> {
        let mut paths = read_paths();
        paths.extend(ADMIN_WRITE_ROUTES.map(|(_, route)| filled(route)));
        paths.extend(ADMIN_DRY_RUN_ROUTES.map(|(_, route)| filled(route)));
        paths.extend(
            [
                "/admin",
                "/admin/",
                "/admin/v1",
                "/admin/v1/tenants/",
                "/admin/v1/tenants/ten_a/x",
                "/admin/v1/operations/op_1/approve",
                "/admin/v1/tenants/ten_a/operations/op_1/approve",
                "/admin/v1/tenants/ten_a/operations/op_1/cancel",
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1/x",
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1/tenants/ten_a/x",
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_1/x",
                "/admin/v1/resource-servers/rsrv_1/actions/act_1/x",
                "/admin/v1/instance-security-policy",
                "/admin/v1/instance-identity/x",
                "/admin/v1/operators/adm_1/credentials/acr_1/x",
                "/admin/v1/operator-roles/rb_1/x",
                "/admin/v1/tenants/ten_a/trust-sources/tsrc_1/x",
                "/admin/v1/egress-allowlist/egr_1/x",
                "/admin/v1/tenants/ten_a/egress-allowlist/egr_1",
                "/admin/v1/tenants/ten_a/principals/wld_1/x",
                "/admin/v1/tenants/ten_a/services/svc_1/x",
                "/admin/v1/tenants/ten_a/services/svc_1/audiences/rsrv_1/x",
                "/admin/v1/tenants/ten_a/bindings/rb_1/x",
                "/admin/v1/tenants/ten_a/grants/grt_1/x",
                "/admin/v1/tenants/ten_a/grants/grt_1/bindings/rb_1/x",
                "/admin/v1/tenants/ten_a/grants/grt_1/audiences/rsrv_1/x",
            ]
            .map(String::from),
        );
        paths
    }

    /// Every read route, of the eighteen read tables ([`ADMIN_ROUTES`],
    /// [`KEYSET_READ_ROUTES`], [`SOURCE_READ_ROUTES`],
    /// [`POLICY_READ_ROUTES`], [`IDENTITY_READ_ROUTES`],
    /// [`OPERATOR_READ_ROUTES`], [`EGRESS_READ_ROUTES`],
    /// [`TENANT_EGRESS_READ_ROUTES`],
    /// [`RESOURCE_SERVER_READ_ROUTES`], [`ASSIGNMENT_READ_ROUTES`],
    /// [`ACTION_READ_ROUTES`], [`CHECKER_READ_ROUTES`],
    /// [`TENANT_READ_ROUTES`], [`PRINCIPAL_READ_ROUTES`],
    /// [`SERVICE_READ_ROUTES`], [`BINDING_READ_ROUTES`],
    /// [`GRANT_READ_ROUTES`], [`ISSUER_KEY_READ_ROUTES`]), with its
    /// parameters filled in ([`filled`]);
    /// for the read tests of `write::tests` too.
    pub(super) fn read_paths() -> Vec<String> {
        ADMIN_ROUTES
            .into_iter()
            .chain(KEYSET_READ_ROUTES)
            .chain(SOURCE_READ_ROUTES)
            .chain(POLICY_READ_ROUTES)
            .chain(IDENTITY_READ_ROUTES)
            .chain(OPERATOR_READ_ROUTES)
            .chain(EGRESS_READ_ROUTES)
            .chain(TENANT_EGRESS_READ_ROUTES)
            .chain(RESOURCE_SERVER_READ_ROUTES)
            .chain(ASSIGNMENT_READ_ROUTES)
            .chain(ACTION_READ_ROUTES)
            .chain(CHECKER_READ_ROUTES)
            .chain(TENANT_READ_ROUTES)
            .chain(PRINCIPAL_READ_ROUTES)
            .chain(SERVICE_READ_ROUTES)
            .chain(BINDING_READ_ROUTES)
            .chain(GRANT_READ_ROUTES)
            .chain(ISSUER_KEY_READ_ROUTES)
            .map(filled)
            .collect()
    }

    /// Every `GET` route [`registered`] gives the router, with its
    /// parameters filled in ([`filled`]): what [`read_paths`] must cover.
    pub(super) fn registered_read_paths() -> Vec<String> {
        registered()
            .into_iter()
            .filter(|(method, _, _, _)| *method == Method::GET)
            .map(|(_, route, _, _)| filled(route))
            .collect()
    }

    /// [`read_paths`], the eighteen read tables, is exactly the router's `GET`
    /// routes, each once: a read route added to the router but to no table
    /// read here (a nineteenth read table, say) fails this, so the tests driven
    /// by [`read_paths`] (the held table lock of `write::tests` among them)
    /// cannot miss it.
    #[test]
    fn the_read_paths_are_every_get_route() {
        let mut tables = read_paths();
        tables.sort();
        let mut router = registered_read_paths();
        router.sort();
        assert_eq!(tables, router);
        let mut once = tables.clone();
        once.dedup();
        assert_eq!(once, tables, "a read route listed twice");
    }

    /// `route` with its parameters filled in.
    fn filled(route: &str) -> String {
        route
            .replace("{tenant}", "ten_a")
            .replace("{operation}", "op_1")
            .replace("{keyset}", "ks_1")
            .replace("{version}", "tkv_1")
            .replace("{admin}", "adm_1")
            .replace("{credential}", "acr_1")
            .replace("{binding}", "rb_1")
            .replace("{source}", "tsrc_1")
            .replace("{entry}", "egr_1")
            .replace("{rs}", "rsrv_1")
            .replace("{assignment}", "ata_1")
            .replace("{action}", "act_1")
            .replace("{checker}", "chk_1")
            .replace("{principal}", "wld_1")
            .replace("{service}", "svc_1")
            .replace("{grant}", "grt_1")
            .replace("{kid}", "isk_1")
    }

    const METHODS: [Method; 6] = [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PATCH,
        Method::PUT,
        Method::DELETE,
    ];

    fn request(method: &Method, path: &str, peer: bool) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-client-cert", "spki-sha256:spoofed")
            .body(Body::empty())
            .unwrap();
        if peer {
            let peer = AdminPeer::from_peer_spki(
                &[
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51,
                    0xf4, 0x58, 0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb,
                    0x53, 0x90, 0x68, 0x97, 0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51,
                    0x8d, 0x91, 0x63, 0xf0, 0xe4,
                ],
                [],
            )
            .unwrap();
            request.extensions_mut().insert(peer);
        }
        request
    }

    /// The plaintext app serves no admin path, for any method, also when
    /// the request carries a peer extension.
    #[tokio::test]
    async fn the_plaintext_app_answers_404_for_every_admin_path() {
        for path in admin_paths() {
            for method in &METHODS {
                for peer in [false, true] {
                    // No admin path reaches the pool, which never connects.
                    let pool = sqlx::postgres::PgPoolOptions::new()
                        .connect_lazy("postgres://nobody@127.0.0.1:1/none")
                        .unwrap();
                    let response = crate::app(pool)
                        .oneshot(request(method, &path, peer))
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
                }
            }
        }
    }

    /// Without a peer, every path and method of the admin router is 401
    /// `unauthenticated` with `no-store`, before the store is reached.
    #[tokio::test]
    async fn the_admin_router_answers_401_without_a_peer() {
        for path in admin_paths() {
            for method in &METHODS {
                let response = admin_router(state())
                    .oneshot(request(method, &path, false))
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::UNAUTHORIZED,
                    "{method} {path}"
                );
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                let body = to_bytes(response.into_body(), 1024).await.unwrap();
                // A `HEAD` response has no body.
                if method == Method::HEAD {
                    assert_eq!(body, "", "{path}");
                } else {
                    assert_eq!(body, "{\"error\":\"unauthenticated\"}");
                }
            }
        }
    }

    /// With a peer, an unknown path or method, and a route's `HEAD`, is 404
    /// `not_found`, before the store is reached; a malformed query is 400.
    #[tokio::test]
    async fn unknown_paths_and_bad_queries_need_no_store() {
        let unknown = [
            (Method::GET, "/admin"),
            // A tenant is created on the collection only, never replaced or
            // deleted, the collection is not patched, and nothing is read
            // under one but the routes of its objects.
            (Method::POST, "/admin/v1/tenants/"),
            (Method::PATCH, "/admin/v1/tenants"),
            (Method::PUT, "/admin/v1/tenants"),
            (Method::DELETE, "/admin/v1/tenants"),
            (Method::POST, "/admin/v1/tenants/ten_a"),
            (Method::PUT, "/admin/v1/tenants/ten_a"),
            (Method::DELETE, "/admin/v1/tenants/ten_a"),
            (Method::GET, "/admin/v1/tenants/"),
            (Method::GET, "/admin/v1/tenants/ten_a/"),
            (Method::GET, "/admin/v1/tenants/ten_a/x"),
            (Method::PATCH, "/admin/v1/tenants/ten_a/x"),
            (Method::GET, "/admin/v1/operations/op_1/approve"),
            (
                Method::PUT,
                "/admin/v1/tenants/ten_a/operations/op_1/cancel",
            ),
            // The policy is read and toggled, never created, replaced or
            // deleted, and nothing is under it.
            (Method::POST, "/admin/v1/instance-security-policy"),
            (Method::PUT, "/admin/v1/instance-security-policy"),
            (Method::DELETE, "/admin/v1/instance-security-policy"),
            (Method::GET, "/admin/v1/instance-security-policy/x"),
            (Method::GET, "/admin/v1/instance-security-policy/"),
            // The instance identity is read only, and nothing is under it.
            (Method::POST, "/admin/v1/instance-identity"),
            (Method::PATCH, "/admin/v1/instance-identity"),
            (Method::PUT, "/admin/v1/instance-identity"),
            (Method::DELETE, "/admin/v1/instance-identity"),
            (Method::GET, "/admin/v1/instance-identity/"),
            (Method::GET, "/admin/v1/instance-identity/x"),
            (Method::GET, "/admin/v1/instance-identities"),
            (
                Method::GET,
                "/admin/v1/instance-identity/019a9f3c-5b2e-7c41-9d8e-0123456789ab",
            ),
            (Method::POST, "/admin/v1/operations/op_1/revoke"),
            (Method::POST, "/admin/v1/operations"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/operations/op_1"),
            (Method::PATCH, "/admin/v1/tenants/ten_a/operations"),
            // A keyset takes only its own methods (no delete, no short
            // form), and nothing under it but its versions, or its path
            // with a trailing slash, is read; a version takes only its own
            // methods too.
            (Method::PATCH, "/admin/v1/tenants/ten_a/keysets"),
            (Method::PUT, "/admin/v1/tenants/ten_a/keysets"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/keysets"),
            (Method::POST, "/admin/v1/tenants/ten_a/keysets/ks_1"),
            (Method::PUT, "/admin/v1/tenants/ten_a/keysets/ks_1"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/keysets/ks_1"),
            (Method::GET, "/admin/v1/tenants/ten_a/keysets/"),
            (Method::GET, "/admin/v1/tenants/ten_a/keysets/ks_1/"),
            (Method::GET, "/admin/v1/tenants/ten_a/keysets/ks_1/x"),
            (Method::PATCH, "/admin/v1/tenants/ten_a/keysets/ks_1/status"),
            (Method::PUT, "/admin/v1/tenants/ten_a/keysets/ks_1/versions"),
            (
                Method::DELETE,
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions",
            ),
            (
                Method::PATCH,
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions",
            ),
            (
                Method::POST,
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions/tkv_1",
            ),
            (
                Method::DELETE,
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions/tkv_1",
            ),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions/tkv_1/",
            ),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions/tkv_1/x",
            ),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions/",
            ),
            // No route deletes or replaces an operator, a credential or a
            // binding, and nothing under one, or its path with a trailing
            // slash, is read.
            (Method::DELETE, "/admin/v1/operators/adm_1"),
            (Method::PUT, "/admin/v1/operators/adm_1"),
            (Method::PATCH, "/admin/v1/operators"),
            (Method::GET, "/admin/v1/operators/"),
            (Method::GET, "/admin/v1/operators/adm_1/"),
            (Method::DELETE, "/admin/v1/operators/adm_1/credentials"),
            (Method::GET, "/admin/v1/operators/adm_1/credentials/"),
            (Method::GET, "/admin/v1/operators/adm_1/credentials/acr_1/"),
            (Method::GET, "/admin/v1/operators/adm_1/credentials/acr_1/x"),
            (Method::POST, "/admin/v1/operators/adm_1/credentials/acr_1"),
            (
                Method::DELETE,
                "/admin/v1/operators/adm_1/credentials/acr_1",
            ),
            (Method::PUT, "/admin/v1/operators/adm_1/credentials/acr_1"),
            (Method::DELETE, "/admin/v1/operator-roles/rb_1"),
            (Method::PUT, "/admin/v1/operator-roles/rb_1"),
            (Method::POST, "/admin/v1/operator-roles/rb_1"),
            (Method::PATCH, "/admin/v1/operator-roles"),
            (Method::GET, "/admin/v1/operator-roles/"),
            (Method::GET, "/admin/v1/operator-roles/rb_1/"),
            (Method::GET, "/admin/v1/operator-roles/rb_1/x"),
            // A trust source is not replaced or deleted, and nothing
            // under it is read.
            (Method::PATCH, "/admin/v1/tenants/ten_a/trust-sources"),
            (Method::PUT, "/admin/v1/tenants/ten_a/trust-sources"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/trust-sources"),
            (Method::POST, "/admin/v1/tenants/ten_a/trust-sources/tsrc_1"),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/trust-sources/tsrc_1/x",
            ),
            (Method::GET, "/admin/v1/tenants/ten_a/trust-sources/"),
            (Method::PUT, "/admin/v1/tenants/ten_a/trust-sources/tsrc_1"),
            (
                Method::DELETE,
                "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
            ),
            (
                Method::PATCH,
                "/admin/v1/tenants/ten_a/trust-sources/tsrc_1/x",
            ),
            // An egress allowlist entry is not replaced or deleted (no
            // delete exists, IR-152), the collection is not patched, and
            // nothing under an entry is read; the tenant view is a read
            // alone, of the collection only.
            (Method::PATCH, "/admin/v1/egress-allowlist"),
            (Method::PUT, "/admin/v1/egress-allowlist"),
            (Method::DELETE, "/admin/v1/egress-allowlist"),
            (Method::POST, "/admin/v1/egress-allowlist/egr_1"),
            (Method::PUT, "/admin/v1/egress-allowlist/egr_1"),
            (Method::DELETE, "/admin/v1/egress-allowlist/egr_1"),
            (Method::GET, "/admin/v1/egress-allowlist/"),
            (Method::GET, "/admin/v1/egress-allowlist/egr_1/"),
            (Method::GET, "/admin/v1/egress-allowlist/egr_1/x"),
            (Method::PATCH, "/admin/v1/egress-allowlist/egr_1/x"),
            (Method::POST, "/admin/v1/tenants/ten_a/egress-allowlist"),
            (Method::PATCH, "/admin/v1/tenants/ten_a/egress-allowlist"),
            (Method::GET, "/admin/v1/tenants/ten_a/egress-allowlist/"),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/egress-allowlist/egr_1",
            ),
            // A resource server is not replaced or deleted, the collection
            // is not patched, and nothing under one but its tenant
            // assignments, actions and checkers is served.
            (Method::PATCH, "/admin/v1/resource-servers"),
            (Method::PUT, "/admin/v1/resource-servers"),
            (Method::DELETE, "/admin/v1/resource-servers"),
            (Method::POST, "/admin/v1/resource-servers/rsrv_1"),
            (Method::PUT, "/admin/v1/resource-servers/rsrv_1"),
            (Method::DELETE, "/admin/v1/resource-servers/rsrv_1"),
            (Method::GET, "/admin/v1/resource-servers/"),
            (Method::GET, "/admin/v1/resource-servers/rsrv_1/"),
            (Method::GET, "/admin/v1/resource-servers/rsrv_1/x"),
            (Method::PATCH, "/admin/v1/resource-servers/rsrv_1/x"),
            // An assignment is not replaced or deleted (no delete exists),
            // the collection is not patched, and nothing under one is read.
            (
                Method::PATCH,
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments",
            ),
            (
                Method::DELETE,
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments",
            ),
            (
                Method::POST,
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_1",
            ),
            (
                Method::DELETE,
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_1",
            ),
            (
                Method::GET,
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments/",
            ),
            (
                Method::GET,
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_1/x",
            ),
            // An action is not replaced or deleted (no delete exists), the
            // collection is not patched, and nothing under one is read.
            (Method::PATCH, "/admin/v1/resource-servers/rsrv_1/actions"),
            (Method::DELETE, "/admin/v1/resource-servers/rsrv_1/actions"),
            (Method::PUT, "/admin/v1/resource-servers/rsrv_1/actions"),
            (
                Method::POST,
                "/admin/v1/resource-servers/rsrv_1/actions/act_1",
            ),
            (
                Method::PUT,
                "/admin/v1/resource-servers/rsrv_1/actions/act_1",
            ),
            (
                Method::DELETE,
                "/admin/v1/resource-servers/rsrv_1/actions/act_1",
            ),
            (Method::GET, "/admin/v1/resource-servers/rsrv_1/actions/"),
            (
                Method::GET,
                "/admin/v1/resource-servers/rsrv_1/actions/act_1/x",
            ),
            // A checker is not replaced or deleted (no delete exists), the
            // collection is not patched, its tenant set is not read, and a
            // tenant of the set is only removed.
            (
                Method::PATCH,
                "/admin/v1/resource-servers/rsrv_1/checker-identities",
            ),
            (
                Method::DELETE,
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1",
            ),
            (
                Method::PUT,
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1",
            ),
            (
                Method::GET,
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1/tenants",
            ),
            (
                Method::DELETE,
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1/tenants",
            ),
            (
                Method::GET,
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1/tenants/ten_a",
            ),
            (
                Method::PATCH,
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1/tenants/ten_a",
            ),
            (
                Method::GET,
                "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1/x",
            ),
            // A principal or a service identity is not replaced or deleted
            // (no delete exists), a collection is not patched, nothing under
            // a principal is served, a service identity's audiences are not
            // read, and an audience of one is only removed.
            (Method::PATCH, "/admin/v1/tenants/ten_a/principals"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/principals"),
            (Method::POST, "/admin/v1/tenants/ten_a/principals/wld_1"),
            (Method::PUT, "/admin/v1/tenants/ten_a/principals/wld_1"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/principals/wld_1"),
            (Method::GET, "/admin/v1/tenants/ten_a/principals/"),
            (Method::GET, "/admin/v1/tenants/ten_a/principals/wld_1/x"),
            (Method::PATCH, "/admin/v1/tenants/ten_a/services"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/services"),
            (Method::POST, "/admin/v1/tenants/ten_a/services/svc_1"),
            (Method::PUT, "/admin/v1/tenants/ten_a/services/svc_1"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/services/svc_1"),
            (Method::GET, "/admin/v1/tenants/ten_a/services/"),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/services/svc_1/audiences",
            ),
            (
                Method::DELETE,
                "/admin/v1/tenants/ten_a/services/svc_1/audiences",
            ),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/services/svc_1/audiences/rsrv_1",
            ),
            (
                Method::PATCH,
                "/admin/v1/tenants/ten_a/services/svc_1/audiences/rsrv_1",
            ),
            (Method::GET, "/admin/v1/tenants/ten_a/services/svc_1/x"),
            // A binding is not replaced, a collection is not patched or
            // deleted, and nothing under a binding is served.
            (Method::PATCH, "/admin/v1/tenants/ten_a/bindings"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/bindings"),
            (Method::POST, "/admin/v1/tenants/ten_a/bindings/rb_1"),
            (Method::PUT, "/admin/v1/tenants/ten_a/bindings/rb_1"),
            (Method::GET, "/admin/v1/tenants/ten_a/bindings/"),
            (Method::GET, "/admin/v1/tenants/ten_a/bindings/rb_1/x"),
            // A grant is not replaced, a collection is not patched or
            // deleted, a list set is not read or replaced, and a list-set
            // member is only removed.
            (Method::PATCH, "/admin/v1/tenants/ten_a/grants"),
            (Method::DELETE, "/admin/v1/tenants/ten_a/grants"),
            (Method::POST, "/admin/v1/tenants/ten_a/grants/grt_1"),
            (Method::PUT, "/admin/v1/tenants/ten_a/grants/grt_1"),
            (Method::GET, "/admin/v1/tenants/ten_a/grants/"),
            (Method::GET, "/admin/v1/tenants/ten_a/grants/grt_1/x"),
            (Method::GET, "/admin/v1/tenants/ten_a/grants/grt_1/bindings"),
            (Method::PUT, "/admin/v1/tenants/ten_a/grants/grt_1/bindings"),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/grants/grt_1/audiences",
            ),
            (
                Method::DELETE,
                "/admin/v1/tenants/ten_a/grants/grt_1/audiences",
            ),
            (
                Method::GET,
                "/admin/v1/tenants/ten_a/grants/grt_1/bindings/rb_1",
            ),
            (
                Method::POST,
                "/admin/v1/tenants/ten_a/grants/grt_1/bindings/rb_1",
            ),
            (
                Method::PATCH,
                "/admin/v1/tenants/ten_a/grants/grt_1/audiences/rsrv_1",
            ),
        ];
        let heads = ADMIN_ROUTES
            .into_iter()
            .chain(KEYSET_READ_ROUTES)
            .chain(SOURCE_READ_ROUTES)
            .chain(POLICY_READ_ROUTES)
            .chain(IDENTITY_READ_ROUTES)
            .chain(OPERATOR_READ_ROUTES)
            .chain(EGRESS_READ_ROUTES)
            .chain(TENANT_EGRESS_READ_ROUTES)
            .chain(RESOURCE_SERVER_READ_ROUTES)
            .chain(ASSIGNMENT_READ_ROUTES)
            .chain(ACTION_READ_ROUTES)
            .chain(CHECKER_READ_ROUTES)
            .chain(TENANT_READ_ROUTES)
            .chain(PRINCIPAL_READ_ROUTES)
            .chain(SERVICE_READ_ROUTES)
            .chain(BINDING_READ_ROUTES)
            .chain(GRANT_READ_ROUTES)
            .chain(ISSUER_KEY_READ_ROUTES)
            .chain(ADMIN_WRITE_ROUTES.map(|(_, route)| route))
            .map(|route| (Method::HEAD, filled(route)));
        for (method, path) in heads {
            // The `GET` handler would reach the store, which this pool never
            // connects to (a 503); the fallback answers 404 before it.
            let response = admin_router(state())
                .oneshot(request(&method, &path, true))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        }
        for (method, path) in unknown {
            let response = admin_router(state())
                .oneshot(request(&method, path, true))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(body, "{\"error\":\"not_found\"}");
        }
        for query in [
            "limit=x",
            "limit=-1",
            "limit=4294967296",
            "after=a&after=b",
            "after=a%00b",
            "cursor=a",
            "limit=1&tenant=ten_b",
        ] {
            for path in [
                "/admin/v1/operations",
                "/admin/v1/tenants/ten_a/operations",
                "/admin/v1/tenants/ten_a/keysets",
                "/admin/v1/tenants/ten_a/keysets/ks_1/versions",
                "/admin/v1/tenants/ten_a/trust-sources",
                OPERATORS,
                "/admin/v1/operators/adm_1/credentials",
                OPERATOR_ROLES,
                EGRESS_ALLOWLIST,
                RESOURCE_SERVERS,
                "/admin/v1/resource-servers/rsrv_1/tenant-assignments",
                "/admin/v1/resource-servers/rsrv_1/actions",
                "/admin/v1/tenants/ten_a/principals",
                "/admin/v1/tenants/ten_a/services",
                "/admin/v1/tenants/ten_a/bindings",
                "/admin/v1/tenants/ten_a/grants",
            ] {
                let uri = format!("{path}?{query}");
                let response = admin_router(state())
                    .oneshot(request(&Method::GET, &uri, true))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
                let body = to_bytes(response.into_body(), 1024).await.unwrap();
                assert_eq!(body, "{\"error\":\"invalid_request\"}");
            }
        }
        for path in [
            "/admin/v1/operations/%FF",
            "/admin/v1/tenants/%FF/keysets",
            "/admin/v1/tenants/ten%00a/keysets",
            "/admin/v1/tenants/ten_a/keysets?after=a%00b",
            "/admin/v1/tenants/%FF/keysets/ks_1",
            "/admin/v1/tenants/ten_a/keysets/%FF",
            "/admin/v1/tenants/ten%00a/keysets/ks_1",
            "/admin/v1/tenants/ten_a/keysets/ks%001",
            "/admin/v1/tenants/ten_a/keysets/%FF/versions",
            "/admin/v1/tenants/%FF/keysets/ks_1/versions",
            "/admin/v1/tenants/ten_a/keysets/ks%001/versions",
            "/admin/v1/tenants/ten%00a/keysets/ks_1/versions",
            "/admin/v1/tenants/ten_a/keysets/ks_1/versions?after=a%00b",
            "/admin/v1/tenants/%FF/trust-sources",
            "/admin/v1/tenants/ten%00a/trust-sources",
            "/admin/v1/tenants/ten_a/trust-sources?after=a%00b",
            "/admin/v1/tenants/%FF/trust-sources/tsrc_1",
            "/admin/v1/tenants/ten_a/trust-sources/%FF",
            "/admin/v1/tenants/ten%00a/trust-sources/tsrc_1",
            "/admin/v1/tenants/ten_a/trust-sources/tsrc%001",
            "/admin/v1/tenants/ten_a/keysets/ks_1/versions/%FF",
            "/admin/v1/tenants/ten_a/keysets/ks_1/versions/tkv%001",
            "/admin/v1/tenants/ten_a/keysets/ks%001/versions/tkv_1",
            "/admin/v1/tenants/ten%00a/keysets/ks_1/versions/tkv_1",
            "/admin/v1/operators/%FF",
            "/admin/v1/operators/adm%001",
            "/admin/v1/operators/adm_1/credentials/%FF",
            "/admin/v1/operators/adm_1/credentials/acr%001",
            "/admin/v1/operators/adm%001/credentials/acr_1",
            "/admin/v1/operator-roles/%FF",
            "/admin/v1/operator-roles/rb%001",
            "/admin/v1/egress-allowlist/%FF",
            "/admin/v1/egress-allowlist/egr%001",
            "/admin/v1/egress-allowlist?after=a%00b",
            "/admin/v1/resource-servers/%FF",
            "/admin/v1/resource-servers/rsrv%001",
            "/admin/v1/resource-servers?after=a%00b",
            "/admin/v1/resource-servers/%FF/tenant-assignments",
            "/admin/v1/resource-servers/rsrv%001/tenant-assignments",
            "/admin/v1/resource-servers/rsrv_1/tenant-assignments?after=a%00b",
            "/admin/v1/resource-servers/rsrv_1/tenant-assignments/%FF",
            "/admin/v1/resource-servers/rsrv_1/tenant-assignments/ata%001",
            "/admin/v1/resource-servers/rsrv%001/tenant-assignments/ata_1",
            "/admin/v1/resource-servers/%FF/actions",
            "/admin/v1/resource-servers/rsrv%001/actions",
            "/admin/v1/resource-servers/rsrv_1/actions?after=a%00b",
            "/admin/v1/resource-servers/rsrv_1/actions/%FF",
            "/admin/v1/resource-servers/rsrv_1/actions/act%001",
            "/admin/v1/resource-servers/rsrv%001/actions/act_1",
            "/admin/v1/tenants/%FF/principals",
            "/admin/v1/tenants/ten%00a/principals",
            "/admin/v1/tenants/ten_a/principals?after=a%00b",
            "/admin/v1/tenants/ten_a/principals/%FF",
            "/admin/v1/tenants/ten_a/principals/wld%001",
            "/admin/v1/tenants/ten%00a/principals/wld_1",
            "/admin/v1/tenants/%FF/services",
            "/admin/v1/tenants/ten%00a/services",
            "/admin/v1/tenants/ten_a/services?after=a%00b",
            "/admin/v1/tenants/ten_a/services/%FF",
            "/admin/v1/tenants/ten_a/services/svc%001",
            "/admin/v1/tenants/ten%00a/services/svc_1",
            "/admin/v1/tenants/%FF/bindings",
            "/admin/v1/tenants/ten%00a/bindings",
            "/admin/v1/tenants/ten_a/bindings?after=a%00b",
            "/admin/v1/tenants/ten_a/bindings/%FF",
            "/admin/v1/tenants/ten_a/bindings/rb%001",
            "/admin/v1/tenants/ten%00a/bindings/rb_1",
            "/admin/v1/tenants/%FF/grants",
            "/admin/v1/tenants/ten%00a/grants",
            "/admin/v1/tenants/ten_a/grants?after=a%00b",
            "/admin/v1/tenants/ten_a/grants/%FF",
            "/admin/v1/tenants/ten_a/grants/grt%001",
            "/admin/v1/tenants/ten%00a/grants/grt_1",
        ] {
            let response = admin_router(state())
                .oneshot(request(&Method::GET, path, true))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(body, "{\"error\":\"invalid_request\"}");
        }
    }

    /// Every method `axum` could name in an `Allow` header for a route of
    /// this router.
    const OFFERED: [Method; 7] = [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PUT,
        Method::PATCH,
        Method::DELETE,
        Method::OPTIONS,
    ];

    /// Each registered path, filled in, with the methods it serves (a
    /// read's `HEAD` is not one: the fallback answers it).
    fn served() -> Vec<(String, Vec<Method>)> {
        let mut served: Vec<(String, Vec<Method>)> = Vec::new();
        for (method, route, _, _) in registered() {
            let path = filled(route);
            match served.iter_mut().find(|(known, _)| *known == path) {
                Some((_, methods)) => methods.push(method),
                None => served.push((path, vec![method])),
            }
        }
        served
    }

    /// The answer's status, `Cache-Control` and body, and no `Allow`.
    async fn assert_no_allow(
        response: Response,
        method: &Method,
        status: StatusCode,
        body: &str,
        what: &str,
    ) {
        assert_eq!(response.status(), status, "{what}");
        assert!(
            response.headers().get(header::ALLOW).is_none(),
            "{what}: Allow {:?}",
            response.headers().get(header::ALLOW)
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store",
            "{what}"
        );
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        // A `HEAD` response has no body.
        let expected = if *method == Method::HEAD { "" } else { body };
        assert_eq!(bytes, expected, "{what}");
    }

    /// A method a route's path does not serve, on every registered path,
    /// is the neutral answer of an unknown path, with no `Allow` header
    /// naming the methods the path does serve: 401 `unauthenticated`
    /// without a peer, 404 `not_found` with one, `no-store` either way.
    #[tokio::test]
    async fn a_wrong_method_answers_no_allow_header() {
        let mut probed = 0;
        for (path, methods) in served() {
            for method in OFFERED.iter().filter(|method| !methods.contains(method)) {
                for (peer, status, body) in [
                    (
                        false,
                        StatusCode::UNAUTHORIZED,
                        "{\"error\":\"unauthenticated\"}",
                    ),
                    (true, StatusCode::NOT_FOUND, "{\"error\":\"not_found\"}"),
                ] {
                    let response = admin_router(state())
                        .oneshot(request(method, &path, peer))
                        .await
                        .unwrap();
                    let what = format!("{method} {path}, peer {peer}");
                    assert_no_allow(response, method, status, body, &what).await;
                    probed += 1;
                }
            }
        }
        // The paths probed are exactly those of the twenty route tables
        // (which `registered` is tested against), not a prefix of them.
        let tables: std::collections::BTreeSet<String> = ADMIN_ROUTES
            .iter()
            .chain(&KEYSET_READ_ROUTES)
            .chain(&SOURCE_READ_ROUTES)
            .chain(&POLICY_READ_ROUTES)
            .chain(&IDENTITY_READ_ROUTES)
            .chain(&OPERATOR_READ_ROUTES)
            .chain(&EGRESS_READ_ROUTES)
            .chain(&TENANT_EGRESS_READ_ROUTES)
            .chain(&RESOURCE_SERVER_READ_ROUTES)
            .chain(&ASSIGNMENT_READ_ROUTES)
            .chain(&ACTION_READ_ROUTES)
            .chain(&CHECKER_READ_ROUTES)
            .chain(&TENANT_READ_ROUTES)
            .chain(&PRINCIPAL_READ_ROUTES)
            .chain(&SERVICE_READ_ROUTES)
            .chain(&BINDING_READ_ROUTES)
            .chain(&GRANT_READ_ROUTES)
            .chain(&ISSUER_KEY_READ_ROUTES)
            .copied()
            .chain(ADMIN_WRITE_ROUTES.iter().map(|(_, route)| *route))
            .chain(ADMIN_DRY_RUN_ROUTES.iter().map(|(_, route)| *route))
            .map(filled)
            .collect();
        let probed_paths: std::collections::BTreeSet<String> =
            served().into_iter().map(|(path, _)| path).collect();
        assert_eq!(probed_paths, tables);
        // Each path is probed with every offered method it does not serve,
        // with and without a peer: a path serving k methods has 7 - k, and
        // the registered (method, path) pairs are the sum of the k.
        assert_eq!(
            probed,
            2 * (OFFERED.len() * served().len() - registered().len())
        );
    }

    /// A route's own answers carry no `Allow` either: every registered
    /// route's 401 without a peer, a list's 400 for a malformed query and a
    /// write's 400 for a body without `Content-Type`, each with `no-store`.
    #[tokio::test]
    async fn a_routes_own_answers_carry_no_allow_header() {
        for (method, route, _, _) in registered() {
            let path = filled(route);
            let response = admin_router(state())
                .oneshot(request(&method, &path, false))
                .await
                .unwrap();
            let what = format!("{method} {path} without a peer");
            assert_no_allow(
                response,
                &method,
                StatusCode::UNAUTHORIZED,
                "{\"error\":\"unauthenticated\"}",
                &what,
            )
            .await;
        }
        for route in ADMIN_ROUTES
            .into_iter()
            .chain(KEYSET_READ_ROUTES)
            .chain(OPERATOR_READ_ROUTES)
            .chain(EGRESS_READ_ROUTES)
            .chain(TENANT_EGRESS_READ_ROUTES)
            .chain(RESOURCE_SERVER_READ_ROUTES)
            .chain(ASSIGNMENT_READ_ROUTES)
            .chain(ACTION_READ_ROUTES)
            .chain(CHECKER_READ_ROUTES)
            .chain(TENANT_READ_ROUTES)
            .chain(PRINCIPAL_READ_ROUTES)
            .chain(SERVICE_READ_ROUTES)
            .chain(BINDING_READ_ROUTES)
            .chain(GRANT_READ_ROUTES)
            .chain(ISSUER_KEY_READ_ROUTES)
            .filter(|route| !route.ends_with('}'))
            .chain([TRUST_SOURCES])
        {
            let uri = format!("{}?limit=x", filled(route));
            let response = admin_router(state())
                .oneshot(request(&Method::GET, &uri, true))
                .await
                .unwrap();
            assert_no_allow(
                response,
                &Method::GET,
                StatusCode::BAD_REQUEST,
                "{\"error\":\"invalid_request\"}",
                &uri,
            )
            .await;
        }
        for (method, route) in ADMIN_WRITE_ROUTES {
            let path = filled(route);
            let response = admin_router(state())
                .oneshot(request(&method, &path, true))
                .await
                .unwrap();
            let what = format!("{method} {path} without a Content-Type");
            assert_no_allow(
                response,
                &method,
                StatusCode::BAD_REQUEST,
                "{\"error\":\"invalid_request\"}",
                &what,
            )
            .await;
        }
    }
}
