//! Audited, authorized operator writes (T13.2, T13.3; design section 7.2;
//! identity-registry sections 1 and 5.2; public-api section 7.1).
//!
//! The registry's bare writers ([`crate::persistence::registry`]) check
//! nothing the database does not, authorize no one and append no audit
//! event. This module is the write path above them for the workload
//! provisioning objects of M1a ([`workload`]): tenants, workload and service
//! principals, service identities with their audiences, principal bindings,
//! service grants, resource servers, audience tenant assignments, checkers
//! with their tenant sets, and resource actions; for the instance-global
//! egress allowlist ([`egress`]; see "Egress allowlist"); and for operators,
//! their credentials and their role bindings ([`operator`], S5b, whose own
//! docs give its gate, its pending operations (S5c), its last-admin refusal
//! and its events). The public access-token signer's keys are written by
//! [`issuer_key`], whose docs give its life cycle and its audit sink rule.
//! Each write of the other modules,
//! in the caller's transaction:
//!
//! 1. runs only under `READ COMMITTED`
//!    ([`AdminWriteError::UnsupportedIsolation`] otherwise), as the trust
//!    writes do ([`crate::trust`]);
//! 2. authorizes the presented credential for the one role and scope the
//!    write needs (see "Who"), locked until the transaction ends once the
//!    write succeeds (see "Errors and rollback" for an `Err`); an egress
//!    entry create or enable, which is widening, then passes the gate's
//!    acknowledgement and policy steps (see "Egress allowlist"), and so
//!    does a widening grant or binding write, after step 3 (see "D3 and the
//!    grant and binding writes");
//! 3. for an update, reads the stored row and checks the caller's expected
//!    revision (IR-022), and the compare-and-set of the write checks it
//!    again; [`workload::disable_tenant`] and the removals from a checker's
//!    tenants ([`workload::remove_resource_server_checker_tenant`]) and
//!    from a service identity's audiences
//!    ([`workload::remove_service_identity_resource_server`]) read no
//!    stored row and rely on that compare-and-set alone, and so do
//!    [`egress::enable_egress_entry`] and [`egress::disable_egress_entry`],
//!    which change only `status` and need no stored column before it (an
//!    enable applied at once checks the destination of the row it returns;
//!    a pending one reads the stored row for its plan, see "Egress
//!    allowlist"); the additions to those two sets
//!    ([`workload::add_resource_server_checker_tenant`],
//!    [`workload::add_service_identity_resource_server`]) read the owner's
//!    revision with the set's count and return a missing or stale owner
//!    after the tenant check (see "List sets");
//! 4. for a create, takes the new object's ID from the [`IdGenerator`]
//!    the request carries (IR-020, IR-022; T10.2), never from the caller
//!    (a tenant create its `secret_namespace` too, after its ID, see "Not
//!    done here"), after every check of the request's input (a checker's
//!    key is derived into its identity first, see "Not done here"; an
//!    egress entry's destination is checked first, see "Egress allowlist");
//! 5. calls the registry writer, or, for [`workload::disable_resource_server`],
//!    [`workload::disable_audience_tenant_assignment`],
//!    [`workload::disable_service_identity`] and
//!    [`workload::disable_service_grant`], one statement
//!    of its own that sets only `status` and `revision`, so the other
//!    columns are not read into Rust and written back (a `jsonb` number an
//!    `f64` cannot hold is kept as stored); these four and the list
//!    removals ([`workload::remove_service_identity_resource_server`],
//!    [`workload::remove_service_grant_binding`],
//!    [`workload::remove_service_grant_resource_server`]) read the stored
//!    row (step 3, if they read one) and their answer with the object's
//!    free-form `jsonb` member rendered from its text
//!    ([`Rendered`](crate::persistence::registry::Rendered), the trust
//!    sources' rule), so a stored member that does not decode (nesting of
//!    128 levels or more: only a row written
//!    outside the service holds one) stops none of these incident writes
//!    (a number beyond `f64` range is clamped and still renders; `rendered`
//!    is false only for a member that still fails to parse after clamping,
//!    which is then replaced by its default), and their answer's
//!    `rendered` is false for such a member (the list additions, widening
//!    and no incident path, read it strictly, so such a member refuses
//!    them); the egress entry writers'
//!    registry status update sets only those two columns too;
//!    [`workload::disable_principal_binding`] writes the stored columns
//!    back through the registry writer, since a binding's `jsonb` holds
//!    only strings, which read back exactly; a binding delete first locks
//!    the binding and reads its references (see "D3 and the grant and
//!    binding writes");
//! 6. appends the write's audit event, whose ID the generator gives too,
//!    and returns the row with the stored event ([`Audited`]).
//!
//! The functions check the caller themselves. The router of
//! [`crate::admin_http`] calls those of the routes it serves (its module
//! docs list them); the others have no endpoint yet.
//!
//! # Who
//!
//! The function builds the operator request itself, so a caller cannot ask
//! for another role or scope. Roles do not inherit one another (public-api
//! API-120), and a scope is satisfied only by a binding of exactly that
//! scope (identity-registry section 5.2, "Fail-closed scope").
//!
//! - **Instance `security_admin`**: a tenant create, update or disable
//!   (public-api section 7.1, `/admin/v1/tenants`; identity-registry
//!   sections 1 and 5.2; design section 7.2); a resource server create,
//!   update or disable (`/admin/v1/resource-servers`; IR-070); an audience
//!   tenant assignment create, update or disable (`/tenant-assignments`;
//!   identity-registry section 1; T14.1 and IR-071: no tenant
//!   self-assignment); a checker create, update or disable and a change of
//!   its tenant set (`/checker-identities`; IR-090; identity-registry
//!   section 10, `ResourceServerChecker.allowed_tenant_ids`); a resource
//!   action create, update or disable (`/actions`; IR-100); an egress
//!   allowlist entry create, enable or disable (`/admin/v1/egress-allowlist`;
//!   IR-152: owned by instance `security_admin`, tenant operators only choose
//!   from it, so a tenant `trust_admin` is refused like any other role);
//!   every operator write of [`operator`]: an enrollment, a credential
//!   rotation or revocation, an identity disable, and a role binding
//!   create, enable or disable, a tenant role's included
//!   (`/admin/v1/operators`, `/admin/v1/operator-roles`; identity-registry
//!   section 1: the operator tables are instance authority).
//! - **`trust_admin` of the principal's tenant**: a workload principal
//!   create, and a workload or service principal update or disable
//!   (public-api section 7.1, `/admin/v1/tenants/{tenant}/principals`;
//!   identity-registry section 5.1 and IR-043; the lead ruling of
//!   2026-11-21 that only workload and service principals change through
//!   this path); a service principal create, with its service identity
//!   ([`workload::create_service_principal`]), a service identity update,
//!   disable and audience change, a service grant create, update,
//!   disable and delete, and a principal binding create, update, disable
//!   and delete (identity-registry section 1, "Tenant (scoped roles)":
//!   service principals, bindings and grants are tenant-owned; public-api
//!   section 7.1, `/admin/v1/tenants/{tenant}/services`, `/bindings` and
//!   `/grants`). A grant or binding write that may be gated asks in the
//!   same locked lookup whether the operator also holds instance
//!   `security_admin`, which only `single_actor_mode` needs (see "D3 and
//!   the grant and binding writes"); only the `trust_admin` authorizes it.
//!
//! Every miss is the one [`AdminWriteError::Unauthorized`]: an unknown
//! credential, a revoked or disabled one, a disabled operator, no binding
//! or a disabled one, a binding of another role (an `auditor`, a
//! `client_admin`, a `trust_admin` asking for an instance write, a
//! `security_admin` asking for a principal write) or of another scope
//! (another tenant's `trust_admin`, an instance `auditor` for a tenant).
//! The authorization comes before any read of the target, so a refused
//! caller learns nothing about it, not even whether it exists. A principal
//! is read by its tenant and ID, so an authorized `trust_admin` that names
//! another tenant's principal under its own tenant gets
//! [`RegistryError::NotFound`], as for a missing one.
//!
//! The lookup is [`authorize_operator_locked`]: the operator's identity,
//! credential and role binding `FOR SHARE`, in the `0005` order, in the
//! write's savepoint, so once the write succeeds a revocation, a disable or
//! a binding change waits for the caller's commit or rollback
//! (identity-registry section 5.2, "Point in time or locked"); a write that
//! returns `Err` rolls the savepoint back, which releases them. Tenant
//! status is not part of it: the writes check it themselves, after the
//! authorization (see "Disabled tenants").
//!
//! # Disabled tenants
//!
//! The contracts do not say which operator writes a disabled tenant
//! refuses: ADR-014 item 11 (OQ-ADR014-1) lists issuance, live checks,
//! admission and refresh as what it denies, and identity-registry
//! section 5.2 ("Fail-closed scope") notes that it does not name operator
//! writes and leaves the check to T14 "where an operator write needs it".
//! The rule here is the lead decision, 2026-11-24: in a disabled tenant
//! every write that is not disable-only is
//! [`AdminWriteError::TenantDisabled`] and writes nothing. A write is
//! disable-only when its new `status` is `disabled` and every other
//! mutable column keeps the stored value (the effect, as for the
//! disable-only trust source update of ADR-008's OQ-ADR008-3, Q2), a
//! repeated disable included. The writes in a tenant:
//!
//! | Write | Its tenant | In a disabled tenant |
//! | ----- | ---------- | -------------------- |
//! | [`workload::update_tenant`] | the tenant itself | only a status-only change (an enable or a disable; the name kept) |
//! | [`workload::disable_tenant`] | the tenant itself | allowed |
//! | [`workload::create_workload_principal`] | the principal's | refused |
//! | [`workload::update_principal`] | the principal's | only disable-only |
//! | [`workload::disable_principal`] | the principal's | allowed |
//! | [`workload::create_audience_tenant_assignment`] | the assignment's `tenant_id` | refused, a disabled assignment too |
//! | [`workload::update_audience_tenant_assignment`] | the assignment's `tenant_id` | only disable-only |
//! | [`workload::disable_audience_tenant_assignment`] | the assignment's `tenant_id` | allowed |
//! | [`workload::add_resource_server_checker_tenant`] | the tenant added | refused: adding it widens the checker |
//! | [`workload::remove_resource_server_checker_tenant`] | the tenant removed | allowed: removing it narrows |
//! | [`workload::create_service_principal`] | the service's | refused |
//! | [`workload::update_service_identity`] | the identity's | only disable-only |
//! | [`workload::disable_service_identity`] | the identity's | allowed |
//! | [`workload::add_service_identity_resource_server`] | the identity's | refused: adding an audience widens it |
//! | [`workload::remove_service_identity_resource_server`] | the identity's | allowed: removing one narrows |
//! | [`workload::create_service_grant`] | the grant's | refused, a dormant impersonation grant too |
//! | [`workload::update_service_grant`] | the grant's | only disable-only |
//! | [`workload::disable_service_grant`] | the grant's | allowed |
//! | [`workload::delete_service_grant`] | the grant's | refused: a delete is not disable-only |
//! | [`workload::add_service_grant_binding`], [`workload::add_service_grant_resource_server`] | the grant's | refused: adding a binding or an audience widens the grant |
//! | [`workload::remove_service_grant_binding`], [`workload::remove_service_grant_resource_server`] | the grant's | allowed: removing one narrows |
//! | [`workload::create_principal_binding`] | the binding's | refused, a disabled binding too |
//! | [`workload::update_principal_binding`] | the binding's | only disable-only |
//! | [`workload::disable_principal_binding`] | the binding's | allowed |
//! | [`workload::delete_principal_binding`] | the binding's | refused: a delete is not disable-only |
//! | [`operator::create_role_binding`] of a tenant role or a tenant `auditor` | the binding's | refused (the lead, 2026-12-04, R5) |
//! | [`operator::enable_role_binding`] of a tenant binding | the binding's | refused (R5) |
//! | [`operator::disable_role_binding`] of a tenant binding | the binding's | allowed: it checks no tenant |
//!
//! The resource server, checker (create, update, disable), action and
//! egress entry writes, and the operator writes but those two, are in no
//! tenant and do not check one. The tenant
//! itself is enabled again only by a status-only update, which stays
//! allowed. The check comes after the authorization, so it tells nothing
//! to an operator the write refuses: a principal write's `trust_admin` holds
//! that very tenant, and an instance `security_admin` reads every tenant
//! anyway. For a write in a tenant other than the tenant itself (every
//! write of the table but the first two, the removal from a checker
//! included, which is allowed in either status), the tenant row is locked
//! `FOR SHARE` in the write's savepoint, so once the write succeeds a
//! tenant disable waits for its commit, and the write for the disable's;
//! for the tenant itself, its compare-and-set holds the status it read. The
//! check also needs the tenant to exist: for every write of the table, a
//! tenant that does not exist is [`RegistryError::NotFound`], before any ID
//! is generated.
//!
//! An assignment update is disable-only when its `status` is `disabled`
//! and its profiles, scopes and constraint versions equal the stored ones
//! under PostgreSQL's `jsonb` equality, the stored columns' own, so a
//! constraint version `1` submitted for a stored `1.0` is the same value;
//! the event's action uses the same comparison. A service identity update
//! compares its scopes and constraint ceiling the same way, and its name
//! as text; a grant update its scopes, default scopes and constraints the
//! same way, and its name, `max_ttl`, `valid_until` (to the microsecond the
//! registry stores) and `activation_state` as values. A binding update
//! compares its name, profile and claim match policy as values: the policy
//! is a map of strings, whose `jsonb` equality is the map's.
//!
//! # Audit events
//!
//! One event per write, last, with outcome `success` (a widening egress,
//! grant or binding write's is the gate's, see "Egress allowlist" and "D3
//! and the grant and binding writes"), the authorized
//! operator as actor (`{"type": "operator", "id": <admin_id>}`) and the
//! written object's ID as `object_id`, with no previous revision and the
//! new row's revision for a create, the expected revision and no new one
//! for a grant or binding delete, and the expected and the new revision for
//! every other write. A service principal create appends two events, the
//! principal's and then the service identity's, with the one ID as
//! `object_id`. The action is the table's verb of
//! [`AUDIT_ACTIONS`] (identity-registry IR-059): `<resource>.create` for a
//! create; for an update, `<resource>.enable` or `<resource>.disable` when
//! the write changes the stored row's `status` and nothing else (an
//! assignment's columns compared as under "Disabled tenants", and a
//! resource server's name, profiles, scopes and constraint versions the
//! same way, so the two classify the same constraint versions alike), and
//! `<resource>.update` otherwise, a write that changes nothing included;
//! `<resource>.disable` for every `disable_*` write, also of a row already
//! disabled; `resource_server_checker.update` for a change of a checker's
//! tenant set, which advances the checker's revision (inferred: the
//! classification, the verb of a no-op write and of a repeated disable);
//! `service_identity.update` for a change of an identity's audiences.
//! Principal, service identity, grant and binding events carry their tenant
//! as `tenant_id`; the events
//! of the instance-owned objects (tenants, resource servers, assignments,
//! checkers, actions, egress entries) are instance events, with no tenant
//! (lead decision, 2026-11-24: they are writes of instance
//! `security_admin`, whose events a tenant `auditor` does not read, tasks
//! section 2, `/admin/v1/tenants/{tenant}/audit`). The event has no member for the
//! changed values (no `audit_event` detail column), so it records none.
//!
//! The actions these writes append, all of [`AUDIT_ACTIONS`], for the
//! audit event catalogue ("status-only" is a write whose only changed
//! column is `status`; a write that changes nothing is `update`):
//!
//! | Write | Action | Event `tenant_id` |
//! | ----- | ------ | ----------------- |
//! | [`workload::create_tenant`] | `tenant.create` | none |
//! | [`workload::update_tenant`] | `tenant.enable` or `tenant.disable` when status-only, else `tenant.update` | none |
//! | [`workload::disable_tenant`] | `tenant.disable`, also when already disabled | none |
//! | [`workload::create_workload_principal`] | `principal.create` | the principal's |
//! | [`workload::update_principal`] | `principal.enable` or `principal.disable` when status-only, else `principal.update` | the principal's |
//! | [`workload::disable_principal`] | `principal.disable`, also when already disabled | the principal's |
//! | [`workload::create_resource_server`] | `resource_server.create` | none |
//! | [`workload::update_resource_server`] | `resource_server.enable` or `resource_server.disable` when status-only, else `resource_server.update` | none |
//! | [`workload::disable_resource_server`] | `resource_server.disable`, also when already disabled | none |
//! | [`workload::create_audience_tenant_assignment`] | `audience_tenant_assignment.create` | none |
//! | [`workload::update_audience_tenant_assignment`] | `audience_tenant_assignment.enable` or `audience_tenant_assignment.disable` when status-only, else `audience_tenant_assignment.update` | none |
//! | [`workload::disable_audience_tenant_assignment`] | `audience_tenant_assignment.disable`, also when already disabled | none |
//! | [`workload::create_resource_server_checker`] | `resource_server_checker.create` | none |
//! | [`workload::update_resource_server_checker`] | `resource_server_checker.enable` or `resource_server_checker.disable` when status-only, else `resource_server_checker.update` | none |
//! | [`workload::disable_resource_server_checker`] | `resource_server_checker.disable`, also when already disabled | none |
//! | [`workload::add_resource_server_checker_tenant`] | `resource_server_checker.update` | none |
//! | [`workload::remove_resource_server_checker_tenant`] | `resource_server_checker.update` | none |
//! | [`workload::create_resource_action`] | `resource_action.create` | none |
//! | [`workload::update_resource_action`] | `resource_action.enable` or `resource_action.disable` when status-only, else `resource_action.update` | none |
//! | [`workload::disable_resource_action`] | `resource_action.disable`, also when already disabled | none |
//! | [`egress::create_egress_entry`] | `egress_allowlist_entry.create`, enabled or disabled | none |
//! | [`egress::enable_egress_entry`] | `egress_allowlist_entry.enable`, also when already enabled | none |
//! | [`egress::disable_egress_entry`] | `egress_allowlist_entry.disable`, also when already disabled | none |
//! | [`workload::create_service_principal`] | `principal.create`, then `service_identity.create` | the service's |
//! | [`workload::update_service_identity`] | `service_identity.enable` or `service_identity.disable` when status-only, else `service_identity.update` | the identity's |
//! | [`workload::disable_service_identity`] | `service_identity.disable`, also when already disabled | the identity's |
//! | [`workload::add_service_identity_resource_server`] | `service_identity.update` | the identity's |
//! | [`workload::remove_service_identity_resource_server`] | `service_identity.update` | the identity's |
//! | [`workload::create_service_grant`] | `service_grant.create`, enabled or disabled | the grant's |
//! | [`workload::update_service_grant`] | `service_grant.enable` or `service_grant.disable` when status-only, else `service_grant.update` | the grant's |
//! | [`workload::disable_service_grant`] | `service_grant.disable`, also when already disabled | the grant's |
//! | [`workload::delete_service_grant`] | `service_grant.delete` | the grant's |
//! | [`workload::add_service_grant_binding`] | `service_grant.update` | the grant's |
//! | [`workload::remove_service_grant_binding`] | `service_grant.update` | the grant's |
//! | [`workload::add_service_grant_resource_server`] | `service_grant.update` | the grant's |
//! | [`workload::remove_service_grant_resource_server`] | `service_grant.update` | the grant's |
//! | [`workload::create_principal_binding`] | `principal_binding.create`, enabled or disabled | the binding's |
//! | [`workload::update_principal_binding`] | `principal_binding.enable` or `principal_binding.disable` when status-only, else `principal_binding.update` | the binding's |
//! | [`workload::disable_principal_binding`] | `principal_binding.disable`, also when already disabled | the binding's |
//! | [`workload::delete_principal_binding`] | `principal_binding.delete` | the binding's |
//! | [`operator::enroll_operator`] | `admin_identity.create`, then `admin_credential.create` | none |
//! | [`operator::add_operator_credential`] | `admin_credential.create` | none |
//! | [`operator::disable_operator`] | `admin_identity.disable` | none |
//! | [`operator::revoke_operator_credential`] | `admin_credential.disable` | none |
//! | [`operator::create_role_binding`] | `admin_role_binding.create` | none, a tenant binding's too |
//! | [`operator::enable_role_binding`] | `admin_role_binding.enable`, also when already enabled | none |
//! | [`operator::disable_role_binding`] | `admin_role_binding.disable`, also when already disabled | none |
//!
//! An operator identity or credential has no revision (OQ-IR-16), so the
//! events of [`operator`]'s identity and credential writes carry none, and
//! a repeated identity disable or credential revocation is refused
//! ([`RegistryError::StaleRevision`]) rather than recorded again (see
//! [`operator`], "Identities and credentials").
//!
//! # Egress allowlist
//!
//! An `EgressAllowlistEntry` (IR-152) is an instance-global exact
//! destination of one purpose (`oidc_discovery`, `jwks`, `token_review`):
//! `(purpose, exact_destination)` is unique and both are immutable, a
//! PATCH changes only `status`, and entries are not deleted. So
//! [`egress::create_egress_entry`] inserts one, and
//! [`egress::enable_egress_entry`] and [`egress::disable_egress_entry`] set
//! its `status`, nothing else; there is no update and no delete. A taken
//! pair, whatever the other entry's status, is
//! [`RegistryError::AlreadyExists`] naming
//! `egress_allowlist_entry_purpose_exact_destination_key`, a typed error
//! whose text names the constraint only.
//!
//! **The destination rule.** IR-152 calls `exact_destination` "an exact
//! URL (scheme, host, port and path)" and states no syntax; the `0002`
//! comment leaves the URL rule to the service (inferred there), and the
//! user ruled canonical-form destinations the convention: "an egress entry
//! writer must enforce this same rule on `exact_destination`" (2026-11-22,
//! relayed by the lead; [`crate::trust::source`], "Syntax"). So
//! [`egress::is_valid_destination`] is that rule, the one function a trust
//! source's destination passes too, plus two bounds of the writer's own. In
//! full, a destination:
//!
//! - has no ASCII whitespace, no control character (NUL included) and no
//!   backslash;
//! - is the text the URL parser serializes it to, byte for byte, with no
//!   incomplete or non-hex escape and no escape of an unreserved
//!   character (so the host is lowercase, an IPv4 address is dotted
//!   decimal, a default port is left out and the path is at least `/`);
//! - has the scheme `https`, a non-empty host, no userinfo and no fragment,
//!   not even an empty `@` or `#`, for every purpose, `token_review`
//!   included: the design asks for a "fixed HTTPS API endpoint" for a
//!   TokenReview source (design section 5.4) and T11.2 for "approved HTTPS
//!   egress", and no source allows `http`;
//! - may have a query, as a source's destination may (the shared rule
//!   allows it; inferred: no source names a query, and refusing it here
//!   would leave a source with one, which the source rule takes, with no
//!   entry to match);
//! - is at most [`egress::MAX_DESTINATION_BYTES`] (2048) bytes, the `0002`
//!   column bound, checked here so that a longer one is this error, not a
//!   database check (inferred: the bound is the lead's, the place of the
//!   check this module's);
//! - has no `*` in its host (lead decision, 2026-11-25, replacing the
//!   earlier inferred "no `*` anywhere"): the URL parser takes
//!   `https://*.example/` as a host, and an entry whose host reads like a
//!   pattern while it matches one exact text is refused rather than
//!   misread. A literal `*` in the path or the query is allowed, as the
//!   source rule allows it: matching is byte equality, so it is never a
//!   wildcard there, and refusing it would leave a source that has one with
//!   no entry to match.
//!
//! The rule is about spelling, not about where an address points, as for a
//! source: a canonical loopback, private or link-local address passes. A
//! policy on such addresses belongs to the fetcher (T11.2, T11.8), not to
//! this writer or the source writes. A refused destination is
//! [`AdminWriteError::InvalidDestination`], fixed text that never quotes it,
//! after the authorization and the gate and before any ID is generated, so a
//! refusal uses up no ID.
//!
//! **An enable checks the stored destination again** (lead decision,
//! 2026-11-25). An entry written another way (raw SQL, a fixture, the tests'
//! bare registry writer) may fail the rule, a pathless URL say, which no
//! source destination can match. After the authorization and the gate,
//! [`egress::enable_egress_entry`] checks the immutable destination of the
//! row its revision-checked update returns, before the event: one that
//! fails is [`AdminWriteError::InvalidStoredDestination`] (a refusal by
//! the stored state, not by a value of the request), and the savepoint
//! takes the update back, so nothing is written, no event appended and no
//! ID taken, and a refused operator learns nothing of the destination. A
//! disable checks no destination, so such an entry can always be disabled.
//!
//! **Disabling fails closed.** A trust source write that sets
//! `discovery_url` or `token_review_endpoint` to a disabled entry's
//! destination is refused, at the write and at the approval of a pending
//! one, by the source path's entry check under `FOR SHARE` and by the
//! `0011` guard; the disable's `UPDATE` takes the entry `FOR NO KEY
//! UPDATE`, which waits for those `FOR SHARE` locks and they for it (see
//! [`crate::trust::source`], "Order and locks"). These writers lock no
//! `trust_source` row, so they add no deadlock with a source update. A
//! write that leaves both members unchanged is still accepted (IR-152), and
//! sources that already use the entry are not changed: IR-152 makes them
//! degraded, a derived signal of the fetcher, which does not exist yet.
//!
//! **Widening writes are gated.** A create, enabled or disabled, and an
//! enable or re-enable are widening-class: IR-052 lists "adding or
//! re-enabling an `EgressAllowlistEntry`" with the gated trust writes, and
//! IR-152 and OQ-IR-12 repeat it; a disabled create is widening as a
//! disabled keyset or source create is (the user's ruling Q3 of the
//! second-approver proposal; ADR-008; [`crate::trust::source`] and
//! [`crate::trust::keyset`] gate theirs). IR-052 decides this, so D3 does
//! not (lead decision, 2026-11-25). The two writes take the gate's request
//! steps 3 and 4 after the authorization, as a gated trust write does
//! ([`crate::trust`]):
//!
//! - without `acknowledge_widening`,
//!   [`AdminWriteError::WideningNotAcknowledged`];
//! - the `instance_security_policy` row `FOR SHARE`, after the operator
//!   rows (the source path's order); none is
//!   [`AdminWriteError::PolicyUnavailable`];
//! - the mode table: `widening_second_approver` off applies the write with
//!   outcome `success_widening` (D23); on, under `single_actor_mode`,
//!   with `success_single_actor`, since the requester always holds instance
//!   `security_admin` (Q4; IR-052: "or one actor when `single_actor_mode`
//!   is on"); otherwise the write goes pending
//!   (`docs/proposals/egress-gated-operation-kinds.md`): an instance
//!   operation of kind `egress_allowlist_entry_create` or
//!   `egress_allowlist_entry_enable` ([`Gated::Pending`]), which a distinct
//!   instance `security_admin` approves (IR-054), and nothing else written.
//!
//! A pending create checks the destination rule first, as the direct write
//! does, then takes the entry's ID, the operation's and its event's from
//! the generator, in that order, and stores the plan
//! (`crate::operation::egress_plan`): the entry's ID, `purpose`,
//! `exact_destination` and `status`. It reads no unique key: a
//! `(purpose, exact_destination)` pair that exists already, or is created
//! before the approval, is the approval's `AlreadyExists`, and the
//! operation stays pending. A pending enable reads the stored entry without
//! a lock and runs every check the direct write runs: a missing entry is
//! [`RegistryError::NotFound`], another revision
//! [`RegistryError::StaleRevision`], a stored destination that fails the
//! rule [`AdminWriteError::InvalidStoredDestination`]; its plan is the
//! stored entry's, at the request's expected revision. The request writes
//! no `egress_allowlist_entry` row and locks none (and no `trust_source`
//! row): the operator rows `FOR SHARE`, the policy row `FOR SHARE`, then
//! the audit head. The approval
//! ([`crate::operation::approve_operation`]) runs the same post-authorization
//! steps as the direct write applied at once (the crate-private
//! `apply_entry_create` and `apply_entry_status`), from the plan, and
//! returns a refusal in [`crate::operation::ApprovalError::Egress`].
//!
//! The expected revision IR-052 asks for is the entry's, which an enable
//! carries; a create has none, and neither carries the policy row's
//! revision, as no gated trust write does (inferred). A disable is not
//! widening (IR-152) and passes no gate step: no acknowledgement, no policy
//! row, outcome `success`, never pending.
//!
//! # Order and locks
//!
//! In a savepoint of the caller's transaction: the isolation check, the
//! operator rows `FOR SHARE` (`0005` order), the stored row without a lock
//! (an update), the tenant row `FOR SHARE` (a write in a tenant other than
//! the tenant itself, "Disabled tenants"; it is taken before the domain
//! rows and the head stays last, so the order of the audit append
//! holds: the migrations README declares this step under "append audit
//! events in this order"), the write with its own locks (the target row's
//! compare-and-set; a create's or a tenant set addition's foreign-key
//! checks take `FOR KEY SHARE` on the rows they reference), then the audit
//! append, which locks a principal's tenant row `FOR KEY SHARE` and then
//! the chain head, last (migrations README, "append audit events in this
//! order"; for an assignment update, "What 0010 adds", "Lock order"). The
//! stored row an update reads first is read without a lock: the
//! compare-and-set then succeeds only on the row at the revision read, and
//! every change advances the revision, so the event's classification holds
//! for the row it replaced. A resource action create or update and a
//! resource server update, unless status-only to `disabled`, lock the
//! resource server row `FOR NO KEY UPDATE` after the stored row (and, for a
//! server, the form check) and before their write ("Constraint schemas"),
//! so the server row is the first domain row they lock; the action's
//! insert or compare-and-set and the server's compare-and-set come after
//! it. An egress entry write takes, after the operator
//! rows, the policy row `FOR SHARE` (a create or an enable, "Egress
//! allowlist"), then only its own: the insert's unique index entry, or the
//! entry row `FOR NO KEY UPDATE` by its compare-and-set, then the audit
//! head; a pending create or enable takes none of its own, only the audit
//! head. A widening grant or binding write takes the policy row `FOR SHARE`
//! after the operator rows and the stored row and before the tenant row; a
//! grant delete locks the grant `FOR UPDATE` at the expected revision and
//! then deletes its binding and audience rows and the grant, in one
//! statement; a binding delete locks the binding `FOR UPDATE` at the
//! expected revision after the tenant row, reads its references in a
//! statement of its own, then deletes it; a grant list-set change takes,
//! after the tenant row, the grant row by its compare-and-set and then, for
//! an addition, the foreign-key checks' `FOR KEY SHARE` on the binding or
//! the assignment and, for an audience, the `0010` guard's assignment
//! `FOR SHARE`, in one statement, as the service identity audience
//! addition does. A pending grant create takes, after the tenant row, its
//! audiences' assignments `FOR SHARE`, then its bindings `FOR SHARE`, and
//! reads its actor, its target's service principal and its resource
//! servers without a lock; a pending binding addition takes, after the
//! tenant row, the binding `FOR SHARE`, and a pending audience addition
//! the assignment `FOR SHARE`, each reading the grant without a lock; a
//! pending binding create reads, after the
//! tenant row, its workload principal and its trust source without a
//! lock; a pending grant or binding update or delete takes no domain row
//! after the tenant (a binding delete reads its references without a
//! lock);
//! each then appends the operation's event (the tenant
//! `FOR KEY SHARE`, the audit head) and inserts the operation. The approve
//! of each takes its locks in the same order ("Pending grant writes"). The
//! tenant row stays the first domain row each takes, as
//! the lock order of the gated tenant writes asks
//! (`docs/proposals/workload-admin-routes.md`, "Locks (S3c-0)").
//! An operator write's order is in [`operator`], "Order and locks".
//!
//! # Errors and rollback
//!
//! Every function runs its steps in a savepoint, releases it on `Ok` and
//! rolls it back on every `Err`, so an `Err` leaves no row and no event
//! behind and the caller's transaction usable; the caller still rolls back
//! on `Err`, since a failed savepoint rollback leaves the rows in place. A
//! generated ID is used up even when the write then fails. A generator that
//! gives no ID, for the new object (before the registry write) or for the
//! event (after it, inside the savepoint), is [`AdminWriteError::Id`], and
//! the savepoint's rollback takes back the row written before it (a server
//! error: "Generators" in [`crate::ids`]; lead decision, 2026-11-24).
//! Refusals are not audited. A `40001` or `40P01` is [`RegistryError::Retry`] inside
//! [`AdminWriteError::Registry`]: retry the whole transaction. The locks a
//! write takes in its savepoint (the operator rows, the tenant row, the
//! target row) are released by that rollback on `Err`, and held until the
//! caller's transaction ends on `Ok`.
//! `Display` and `Debug` of an [`AdminWriteError`] never contain an ID, a
//! public identity, a name or another value of the request.
//!
//! # D3 and the grant and binding writes
//!
//! D3 of the M1a plan is the widening rule (the user, 2026-11-27, relayed
//! by the lead; tasks section 13, "D3 widening rule"): a write is widening
//! if it can make some request succeed that failed before, and of the
//! writes it classifies only those IR-052 names wait for a second
//! approver. Of this module's writes, IR-052 names the grant and binding
//! writes:
//!
//! - **Gated** while `widening_second_approver` is on: a grant create
//!   ([`workload::create_service_grant`]), enabled or disabled, but a
//!   dormant impersonation one; a grant update that is not disable-only,
//!   an enable and a write that changes nothing included
//!   ([`workload::update_service_grant`]); the addition of a binding or an
//!   audience to a grant ([`workload::add_service_grant_binding`],
//!   [`workload::add_service_grant_resource_server`]; a grant update,
//!   ruled 2026-12-04, IR-052; D3 and R1 of
//!   `docs/proposals/workload-admin-routes.md`); the delete of a disabled grant
//!   that is not an impersonation grant ([`workload::delete_service_grant`];
//!   D3: "DELETE of a disabled, unreferenced binding or grant"; nothing in
//!   the schema references a grant but its own binding and audience rows
//!   and the `0017` policy snapshots, inferred; a grant or binding that a
//!   snapshot names has issued and is disable-only: each delete's reference
//!   check, after the acknowledgement and tenant checks and before anything
//!   is queued or written, refuses it with 409, as the snapshot's foreign key
//!   does when the `DELETE` runs); a binding create
//!   ([`workload::create_principal_binding`]), enabled or disabled (inferred:
//!   as a grant create; D3 names "binding create" with no exception); a
//!   binding update that is not disable-only, an enable and a write that
//!   changes nothing included ([`workload::update_principal_binding`];
//!   removing an optional predicate widens a binding, ADR-016 item 2); and
//!   the delete of a disabled, unreferenced binding
//!   ([`workload::delete_principal_binding`]). They take the gate's
//!   request steps 3 and 4 after the authorization and the stored row's
//!   revision check, as the egress create and enable do ("Egress
//!   allowlist"): without `acknowledge_widening`,
//!   [`AdminWriteError::WideningNotAcknowledged`]; the policy row
//!   `FOR SHARE`, none being [`AdminWriteError::PolicyUnavailable`]; then
//!   the mode table: the toggle off applies the write with outcome
//!   `success_widening` (D23); on, under `single_actor_mode` and for a
//!   `trust_admin` that also holds instance `security_admin` (Q4), with
//!   `success_single_actor`; otherwise the write is a pending operation.
//!   A grant create, update or delete goes pending, as
//!   `service_grant_create`, `service_grant_update` or
//!   `service_grant_delete`, and the addition of a binding or an audience
//!   to a grant as `service_grant_binding_add` or
//!   `service_grant_audience_add` (S3c-3a; see "Pending grant writes"); a
//!   binding create, update or delete as `principal_binding_create`,
//!   `principal_binding_update` or `principal_binding_delete` (S3c-3b; see
//!   "Pending binding writes"). The admin HTTP layer serves the four
//!   binding writes (S10a-8; [`crate::admin_http`], "Principal bindings").
//! - **Applied directly**, with outcome `success` and no gate step: a
//!   disable-only grant or binding update, [`workload::disable_service_grant`]
//!   and [`workload::disable_principal_binding`] (a soft disable is
//!   fail-safe and not widening, ADR-008 item 3); the removal of a binding
//!   or an audience from a grant ([`workload::remove_service_grant_binding`],
//!   [`workload::remove_service_grant_resource_server`]; it narrows); the
//!   create of a dormant impersonation grant (mode `impersonation`,
//!   `disabled` and `requires_reapproval`, the only form `0004` stores one
//!   in; any other impersonation input is gated and then refused by the
//!   database).
//! - **Open group**, not gated in M1a (IR-052's closed list is kept): the
//!   service identity writes ([`workload::create_service_principal`] and
//!   the other `*_service_identity*` writes), a principal or tenant enable,
//!   an audience or ceiling raise (an assignment create, enable or update),
//!   a resource server re-enable, and the checker and action writes. The
//!   residual D3 records: while the toggle is on, a write of the open group
//!   takes effect without a second approver; revisit before M1b. The other
//!   creates here (a tenant, a workload principal, a resource server) are
//!   not in IR-052's list either and are not gated.
//!
//! A grant update or delete of an impersonation grant (never updated,
//! `0009`; never deleted, `0006`), and the delete of an enabled grant or
//! binding (`0006`), are
//! [`RegistryError::Guard`], checked on the stored row before the gate, so
//! they write nothing whatever the mode; so is every change of an
//! impersonation grant's binding or audience set (`0009` freezes both),
//! an addition and a removal alike.
//!
//! A grant list-set change reads the stored grant and checks its revision
//! and mode as an update does (a removal reads it, and its answer, with
//! `resource_constraints` rendered, an addition strictly: see step 5 of
//! the overview); an addition then checks the list-set bound
//! (see "List sets") and passes the gate; then the tenant row
//! `FOR SHARE`, the registry's list statement and a read of the written
//! grant for the event. The removal of a grant's last binding is refused
//! by the deferred trigger of `0004` at the caller's commit, not by the
//! write ([`RegistryError::Guard`] once mapped with
//! [`RegistryError::from`]; the proposal's "409 conflict at commit"), so
//! a removal and an addition of another binding in one transaction may
//! replace the last binding.
//!
//! **The binding delete's references**
//! (`docs/proposals/workload-admin-routes.md`, "The binding delete"). A
//! binding is deleted only when disabled and unreferenced (ADR-008 item 3;
//! public-api section 7.1: "no grant, approval or audit-required record
//! references it"). The database checks the status (`0006`), a grant's
//! binding row and a `0017` policy snapshot (their foreign keys); the rest
//! is the service's. After the gate and the tenant row,
//! [`workload::delete_principal_binding`] locks the binding `FOR UPDATE` at
//! the expected revision and then reads, in a statement of its own, a
//! grant's binding row or a policy snapshot naming it and an open
//! operation of the tenant (neither consumed nor revoked, an expired one
//! included) of kind `service_grant_create` whose plan's
//! `allowed_binding_ids` holds it or `service_grant_binding_add` whose
//! plan's `binding_id` is it. The delete's own operation is never a
//! reference (its kind names no binding in a referencing member). A
//! reference is
//! [`RegistryError::Guard`] (inferred: the stored state's refusal, as the
//! `0006` guard's of an enabled binding). The binding's own audit events
//! name it as their object and are no reference (inferred: its create
//! event would otherwise forbid every delete). A pending delete reads the
//! same references after the tenant row without locking the binding, and
//! a reference refuses the request (nothing queued); its approve locks the
//! binding `FOR UPDATE` at the plan's revision and reads them again, a
//! reference that appeared since being not approvable (S3c-3b). A pending
//! update or delete of the same binding names it in no referencing member
//! and is never a reference.
//!
//! **Pending grant writes** (S3c-3a of
//! `docs/proposals/workload-admin-routes.md`, "The pending path"). A
//! pending grant create, update, delete or list addition runs the direct
//! write's steps up to the gate (the authorization, the stored row and its
//! guards, the list-set bound, the acknowledgement, the policy row and the
//! mode), then the tenant row `FOR SHARE`, enabled; a create then checks as
//! reads what its insert would leave to the database (each audience's
//! assignment and each named binding `FOR SHARE`, the actor and the target
//! without a lock), and a binding or audience addition what its list
//! statement would (a member already listed; then the binding of the
//! grant's actor, or the enabled assignment, `FOR SHARE`). It writes no
//! grant row: its `administrative_operation` of the
//! tenant, requested by the `trust_admin`, holds a plan that shows the
//! approver what it approves (the crate-private `grant_plan` module of
//! [`crate::operation`]), and its one event is
//! `administrative_operation.create` (the requester as actor, the
//! operation as `object_id`, revisions none and 1, outcome `success`, in
//! the tenant). Another instance `security_admin` approves it on the
//! tenant path ([`crate::operation::approve_operation`]), which reads the
//! tenant and every stored object of the plan again under its lock and
//! applies the plan with the direct write's registry write and event (the
//! crate-private `apply_grant_create`, `apply_grant_update`,
//! `apply_grant_delete`, `apply_grant_binding_add` and
//! `apply_grant_audience_add`, shared by both paths). A dormant impersonation
//! create and a disable-only update stay direct. The delete reads the
//! stored grant strictly, applied or pending (see
//! [`workload::delete_service_grant`]).
//!
//! **Pending binding writes** (S3c-3b of
//! `docs/proposals/workload-admin-routes.md`). A pending binding create,
//! update or delete runs the direct write's steps up to the gate, then the
//! tenant row `FOR SHARE`, enabled; a create then reads its workload
//! principal and its trust source without a lock (the foreign-key checks
//! its insert would leave to the database, as values: a missing or
//! non-workload principal or a missing source is the foreign key's
//! refusal) and checks its claim-match policy; an update checks the new
//! policy; a delete reads the binding's references (see "The binding
//! delete's references"). Its plan (the crate-private `binding_plan`
//! module of [`crate::operation`]) carries what an instance
//! `security_admin`, who reads no source, principal or binding, approves:
//! a create's members with the stored workload principal and trust source
//! (each at its revision), an update's new mutable members with `changed`
//! and `prior`, a delete's stored binding. The approve takes the tenant
//! row, then a create's principal and source `FOR SHARE`, an update's
//! binding `FOR NO KEY UPDATE`, a delete's binding `FOR UPDATE` at the
//! plan's revision before its references. A create, and an update that is
//! not disable-only, also locks the binding's source `FOR KEY SHARE` for
//! the profile's fit (ADR-016 item 4), a direct one before its insert or
//! compare-and-set, an update's approve after its binding's lock; a source
//! update's `FOR UPDATE` waits for that lock and it for the update, the
//! short disable's `FOR NO KEY UPDATE` neither. A stored object at another
//! revision is not approvable, one equal in revision and unequal in
//! content is a plan integrity failure. It applies the plan with the
//! direct write's registry write and event (the crate-private
//! `apply_principal_binding_create`, `apply_principal_binding_update` and
//! `apply_principal_binding_delete`, shared by both paths). A disable-only
//! update stays direct; an enable, and every other update, is gated.
//!
//! A pending grant or binding write creates an
//! `administrative_operation` (a binding write from S3c-3b). It
//! keeps the tenant step of this module (see "Order and locks") in its
//! place and mode: the tenant row `FOR SHARE`, once, after the operator
//! rows, the policy row and, at an approve, the operation row, and before
//! every `0002` to `0004` domain row, never later in a stronger mode
//! (S3c-0 of `docs/proposals/workload-admin-routes.md`). That is the
//! amended, documented exception to step 1 of "What 0005 adds" in the
//! migrations README, which orders the `0002` to `0004` tables by name
//! (`tenant` after `principal_binding` and `service_grant`) and locks
//! `FOR NO KEY UPDATE`; the README states the whole order of the gated
//! tenant writes there ("The order of the gated tenant writes"), every
//! table with its row mode, its other exceptions (the policy row
//! `FOR SHARE` before the domain rows; a trust source's egress entries
//! after its source row) and its two-connection tests: what they pin is
//! that the tenant row is taken `FOR SHARE` once and never upgraded, since
//! an upgrade deadlocks (`40P01`). `FOR SHARE`, not
//! `FOR NO KEY UPDATE`: neither conflicts with the `FOR KEY SHARE` of a
//! foreign-key check or of the audit append, and two gated writes in one
//! tenant hold it together; a tenant status write waits for them, or they
//! for it, before they hold a domain row. The domain rows then keep that
//! section's order and modes: the assignments and the bindings the write
//! checks `FOR SHARE`, by table name and key, then its target row as the
//! direct write takes it (a delete `FOR UPDATE`), then the audit head and
//! the operation. An egress entry write that
//! creates an operation must also lock no `trust_source` row (the `0011`
//! README notes and [`crate::trust::source`], "Order and locks": a source
//! update holds its row and then takes the entry `FOR SHARE`); it may list
//! the affected sources without a lock after its entry `UPDATE`.
//!
//! # List sets
//!
//! Every list set (a grant's bindings, a grant's audiences, a service
//! identity's audiences, a checker's tenants) holds at most
//! [`MAX_LIST_SET_MEMBERS`] (1,024) members
//! (`docs/proposals/workload-admin-routes.md`, "Conventions every new route
//! keeps"). A create whose input set is larger
//! ([`workload::create_service_grant`], [`workload::create_service_principal`])
//! is [`AdminWriteError::ListSetTooLarge`], checked after the authorization
//! and before the gate, the tenant check and the ID; an addition to a set
//! that already holds the bound
//! ([`workload::add_service_grant_binding`],
//! [`workload::add_service_grant_resource_server`],
//! [`workload::add_service_identity_resource_server`],
//! [`workload::add_resource_server_checker_tenant`]) is
//! [`AdminWriteError::ListSetFull`], checked after the stored row's checks
//! and before the gate and the tenant check. Both write nothing and take
//! no ID. An addition counts the set only at the revision it writes from:
//! it reads the owner's revision and the count in one statement (a grant's
//! from the stored grant), and a missing owner or one at another revision
//! is `NotFound` or `StaleRevision` (for an identity or a checker after the
//! tenant check, where the compare-and-set reported them), never a write
//! at a revision the count did not see; a set that grows after the count
//! advances the owner's revision, so the addition's compare-and-set is
//! `StaleRevision`. A removal is never refused by the bound. The bound is not
//! enforced by the schema: the registry writers and the database accept a
//! larger set, and a set the registry writers grew past it stays readable
//! and can shrink.
//!
//! # Constraint schemas
//!
//! The lead's decision of 2026-12-29 (`docs/proposals/m2-decision-record.md`,
//! "For the lead", item 1; identity-registry IR-141) gives
//! `constraint_versions` a form, which these writers check and the registry
//! writers, the database and the request layer do not:
//!
//! - a resource server's is a nonempty list of schemas, each exactly
//!   `{"version":<positive integer>,"dimensions":{<name>:{"required":<bool>}}}`,
//!   the versions strictly increasing and including `1`; `dimensions` may
//!   be empty, and a dimension name is nonempty, at most 255 bytes, and
//!   neither `version` nor `authorization`;
//! - an assignment's lists the versions it admits: positive integers,
//!   strictly increasing, including `1`. Whether its server defines them
//!   is not checked.
//!
//! A value not in its form is [`AdminWriteError::InvalidConstraintSchema`]:
//! for a create ([`workload::create_resource_server`],
//! [`workload::create_audience_tenant_assignment`]) after the authorization
//! (and the assignment's tenant check) and before the ID is generated; for
//! an update ([`workload::update_resource_server`],
//! [`workload::update_audience_tenant_assignment`]) after the authorization,
//! the stored row and its revision (and the assignment's tenant check).
//!
//! Every enabled action's `required_resource_dimensions` stays within the
//! dimension names version 1 of its server's schema defines; a stored
//! schema not in its form defines none. An action create or update
//! ([`workload::create_resource_action`],
//! [`workload::update_resource_action`], an enable included) locks the
//! resource server row `FOR NO KEY UPDATE` (before the ID, for a create)
//! and then reads its schema, unless the action requires no dimension, and
//! refuses a name it does not define with
//! [`AdminWriteError::UnknownResourceDimension`]; a server that does not
//! exist is left to the action's foreign key (a create looks again after
//! the ID and before the insert, so it locks and checks a server committed
//! meanwhile, or gives that refusal itself), and a list holding an empty
//! name, which no schema defines, to the column's domain. A resource server update
//! takes the same lock after the form check, checks the revision again
//! under it, and then refuses a schema whose
//! version 1 leaves out a name an enabled action of the server requires
//! with [`AdminWriteError::RequiredDimensionInUse`]; disabled actions do not
//! count. Each reads the other's rows in a statement after the lock, so
//! neither passes its check against the state the other is changing: an
//! action enable and a server update that race are applied one after the
//! other, and the second is checked against the first.
//!
//! Disabling is never blocked by either check, so an incident is never
//! held up by a schema, even one stored in an old, malformed form: the
//! short disables ([`workload::disable_resource_server`],
//! [`workload::disable_audience_tenant_assignment`],
//! [`workload::disable_resource_action`]) and an update that changes only
//! the status, to `disabled` (compared as the update's event compares it:
//! a server's and an assignment's `jsonb` columns under `jsonb` equality, an
//! action's columns as values), check neither the form nor the dimensions
//! and take no lock of the server. Each refusal writes nothing and appends
//! no event.
//!
//! # Constraint values
//!
//! Every member of a grant's `resource_constraints` and of a service
//! identity's `max_resource_constraints` is a list of strings, the empty
//! list included: the exchange's authority read refuses a row with another
//! member. These writers check it; the registry writers, the database and
//! the request layer do not. Member names are not checked against a schema.
//!
//! The refusal is [`RegistryError::Invariant`] with
//! [`InvariantKind::Check`](crate::persistence::registry::InvariantKind::Check)
//! and no constraint, 400 `invalid_request`, and
//! writes nothing: for a create ([`workload::create_service_principal`],
//! [`workload::create_service_grant`]) and an update
//! ([`workload::update_service_identity`],
//! [`workload::update_service_grant`]), applied or pending; the approve of a
//! grant create or update and the pilot's approval check it again before
//! the write, for an operation queued before the check: the approve is
//! refused (409 `not_approvable`), nothing is written, and the operation
//! stays pending until it is cancelled or rejected, or expires.
//! An update that changes only the status, to `disabled`, does
//! not check, and neither do the short disables
//! ([`workload::disable_service_identity`],
//! [`workload::disable_service_grant`]): a row stored before this check can
//! always be disabled. Any other full update (`PATCH`) of such a row, an
//! enable included, is refused until the same update gives lists of
//! strings. The list additions and removals and the delete skip the check.
//! A full update reads the stored row first, so one whose column nests too
//! deep to decode cannot be repaired by it: disable the row, then repair the
//! column out of band (`service/migrations/README.md`, "Stored constraint
//! values").
//!
//! # A tenant's `secret_namespace`
//!
//! - IR-034 requires a server-generated
//!   opaque value, and [`crate::ids`] generates it, as the kind
//!   [`IdKind::TenantSecretNamespace`] (`tns-` and 26 lowercase Crockford
//!   characters of 128 random bits, a DNS-1123 label; lead ruling,
//!   2026-12-19, OQ-WR-2, which ends the interim of 2026-11-24 that kept
//!   [`workload::create_tenant`] off every HTTP surface).
//!   [`workload::create_tenant`] takes it from the request's generator
//!   through [`workload::GeneratedNamespace`], the only
//!   [`workload::SecretNamespace`] of a normal build, so no request or route
//!   can choose it; a library caller supplies the generator. With the
//!   `test-support` feature a test may name one (a `&str`).
//!   The admin HTTP layer serves the tenant's create (S10a-6), update and
//!   disable (S10a-5; [`crate::admin_http`], "Tenants").
//!
//! # Not done here
//!
//! - No request parsing: the request layer ([`crate::admin_http`]) rejects a
//!   NUL character and an unknown or read-only field (a tenant's
//!   `secret_namespace`, every ID) and checks that a path's parent (a
//!   resource server's ID in `/resource-servers/{id}/actions`, say) matches
//!   the row; this module reads an instance object by its own ID.
//! - The checker's key form: [`workload::create_resource_server_checker`]
//!   and a rotation through [`workload::update_resource_server_checker`]
//!   take the key's DER `SubjectPublicKeyInfo` and derive
//!   `public_mtls_identity` with
//!   [`crate::identity::canonical_public_identity`] (bytes it refuses are
//!   [`AdminWriteError::PublicKey`]; a status-only write keeps the stored
//!   identity), never taking an identity string from their caller (lead
//!   decision, 2026-11-25). That function accepts only Ed25519 and
//!   ECDSA P-256 keys, each in its one `SubjectPublicKeyInfo` form
//!   ([`crate::identity`], "One form per accepted algorithm"; the user,
//!   2026-11-27), and only a valid key ("Key validity": canonical,
//!   decodable, on the curve, not of small order), so one key has one
//!   identity. The admin HTTP layer serves the create, the update and the
//!   tenant set writes (S10a-4; [`crate::admin_http`], "Checkers"); no
//!   route serves [`workload::disable_resource_server_checker`], the
//!   update's full body disabling without naming a stored value.
//! - A service principal's credential: [`workload::create_service_principal`]
//!   creates the principal and its service identity together
//!   (identity-registry section 5.1; lead decision, 2026-11-24), and a
//!   service identity has no key column (IR-044), so no public identity is
//!   derived for it. A service principal is disabled through
//!   [`workload::disable_principal`], its identity through
//!   [`workload::disable_service_identity`]; neither cascades. The admin
//!   HTTP layer serves the workload principal's create, the principal
//!   update and disable, the service create, the service identity update
//!   and disable and its audience add and remove (S10a-7;
//!   [`crate::admin_http`], "Principals and service identities").
//! - An operator identity without a credential: the user's gate ruling
//!   (2026-12-04) names it, but an enrollment ([`operator::enroll_operator`])
//!   creates the identity and its first credential together (R3), so no
//!   write creates one alone. The routes of the operator writes and of
//!   their pending operations are S5d ([`crate::admin_http`], "Operators and
//!   role bindings"); the operations themselves are S5c ([`operator`],
//!   "Pending operations").
//! - The scope and profile vocabulary of a resource server, an assignment
//!   or an action, beyond the constraint schema form and the action's
//!   dimensions (see "Constraint schemas"), and a lease ceiling above 15 seconds (IR-101,
//!   waiting on OQ-IR-8); leaving a disabled assignment's tenant out of a checker's
//!   effective set (OQ-ADR018-1).
//! - The affected source IDs in an egress entry write's event: decided, not
//!   implemented. IR-152 and OQ-IR-12 (decided, 2026-11-20) say "the audit
//!   event of the entry write lists the affected source IDs", but an event
//!   has no detail member (no `audit_event` column for it), and an envelope
//!   member is an ADR-level change to the IR-056 hash input (as ruled for
//!   the fingerprint, Q6 of the second-approver proposal), so the event
//!   records only the entry until that change lands. The degraded health
//!   signal of dependent sources and the fail-closed fetch are the
//!   fetcher's (T11.2, T11.8).
//! - A deployment-policy mirror of the egress allowlist. S8's startup
//!   mirror (`persistence::registry::mirror`) writes only the policy row's
//!   `single_actor_mode` and sink columns; no egress mirror has landed,
//!   and none would be these writers. Nothing here bumps a revision for
//!   one.
//!
//! [`authorize_operator_locked`]: crate::persistence::registry::authorize_operator_locked
//! [`AUDIT_ACTIONS`]: crate::persistence::registry::AUDIT_ACTIONS
//! [`Gated::Pending`]: crate::operation::Gated::Pending
//! [`RegistryError::AlreadyExists`]: crate::persistence::registry::RegistryError::AlreadyExists
//! [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
//! [`RegistryError::Retry`]: crate::persistence::registry::RegistryError::Retry
//! [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision

pub(crate) mod constraint_schema;
pub mod egress;
pub mod issuer_key;
pub mod operator;
pub mod workload;

use std::{fmt, time::SystemTime};

use sqlx::{Postgres, Transaction};

use crate::algorithm_enforcement::{Refused, check_new_use};
use crate::identity::IdentityError;
use crate::ids::{IdError, IdGenerator, IdKind};
use crate::operation::UnstampedEvent;
use crate::persistence::registry::{AuditEvent, KeyAlgorithm, RegistryError, append_audit_event};
use crate::trust::write::{
    GatedWriteError, Mode, WriteError, lock_policy_shared, policy_mode, read_algorithm_policy,
};

pub use egress::{
    EgressEntryCreate, MAX_DESTINATION_BYTES, create_egress_entry, disable_egress_entry,
    enable_egress_entry, is_valid_destination,
};
pub use issuer_key::{
    DisabledIssuerKey, IssuerKeyEnrollment, PUBLICATION_WAIT, PromotedIssuerKey,
    disable_issuer_key, enroll_issuer_key, promote_issuer_key, retire_issuer_key,
};
pub use operator::{
    Enrolled, OperatorKey, RoleBindingCreate, add_operator_credential, create_role_binding,
    disable_operator, disable_role_binding, enable_role_binding, enroll_operator,
    revoke_operator_credential,
};
pub use workload::{
    ActionCreate, AssignmentCreate, BindingCreate, CheckerChanges, CheckerCreate,
    GeneratedNamespace, GrantCreate, MAX_LIST_SET_MEMBERS, PrincipalCreate, ResourceServerCreate,
    SecretNamespace, ServiceCreate, ServiceCreated, TenantCreate,
    add_resource_server_checker_tenant, add_service_grant_binding,
    add_service_grant_resource_server, add_service_identity_resource_server,
    create_audience_tenant_assignment, create_principal_binding, create_resource_action,
    create_resource_server, create_resource_server_checker, create_service_grant,
    create_service_principal, create_tenant, create_workload_principal, delete_principal_binding,
    delete_service_grant, disable_audience_tenant_assignment, disable_principal,
    disable_principal_binding, disable_resource_action, disable_resource_server,
    disable_resource_server_checker, disable_service_grant, disable_service_identity,
    disable_tenant, remove_resource_server_checker_tenant, remove_service_grant_binding,
    remove_service_grant_resource_server, remove_service_identity_resource_server,
    update_audience_tenant_assignment, update_principal, update_principal_binding,
    update_resource_action, update_resource_server, update_resource_server_checker,
    update_service_grant, update_service_identity, update_tenant,
};

/// What every write takes from its caller besides the target: the
/// presented credential, the ID generator and the time of its audit event.
#[derive(Clone, Copy)]
pub struct AdminRequest<'a> {
    /// The canonical public identity of the presented mTLS credential,
    /// compared byte-wise with `admin_credential.public_identity`.
    pub public_identity: &'a str,
    /// The generator of the new object's ID and of the audit event's ID.
    pub ids: &'a dyn IdGenerator,
    /// The audit event's time, truncated to a whole microsecond; the
    /// caller's, never the database's.
    pub now: SystemTime,
}

impl fmt::Debug for AdminRequest<'_> {
    /// Leaves out the public identity and the generator.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminRequest")
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// A written row and the audit event appended with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audited<T> {
    /// The row as the write left it: a create's generated ID, every row's
    /// new revision.
    pub row: T,
    /// The stored event, with its generated ID, its sequence and its hash.
    pub event: AuditEvent,
}

/// Why a write of this module did not write. On every variant its
/// savepoint is rolled back: no row, no event.
///
/// `Display` is fixed text per variant and `Debug` names the variant; the
/// [`IdError`] inside [`Self::Id`] and the [`IdentityError`] inside
/// [`Self::PublicKey`] are only their variant's name, and their text is left
/// out of `Display`; the [`RegistryError`] inside [`Self::Registry`] prints
/// only constraint, table and column names and a SQLSTATE. None holds an
/// ID, a public identity, a key byte, a name or another value of the
/// request. `source()` returns the inner [`IdError`], [`IdentityError`] or
/// [`RegistryError`] only; a registry error's own source may quote values,
/// so logging must not walk the chain. `#[non_exhaustive]`: a later write may
/// add a variant.
#[derive(Debug)]
#[non_exhaustive]
pub enum AdminWriteError {
    /// The presented credential does not authorize the write: every cause
    /// is this one value (see the module docs, "Who").
    Unauthorized,
    /// The caller's transaction does not run at `READ COMMITTED`. Not
    /// retryable as is: retry in a `READ COMMITTED` transaction.
    UnsupportedIsolation,
    /// A principal update or disable names a principal of a kind this path
    /// does not change: a human principal (IR-043; the lead ruling of
    /// 2026-11-21 that only workload and service principals change here).
    PrincipalKindNotAllowed,
    /// The write's tenant is disabled and the write is not disable-only
    /// (see the module docs, "Disabled tenants"; lead decision,
    /// 2026-11-24). Checked after the authorization.
    TenantDisabled,
    /// A checker create or key rotation, or an operator enrollment or
    /// credential rotation, gave bytes that are not one well-formed DER
    /// `SubjectPublicKeyInfo` of a valid Ed25519 or P-256 key in its one
    /// accepted form, so no canonical public identity
    /// ([`crate::identity::canonical_public_identity`]); checked after the
    /// authorization (and an operator write's gate) and before any ID is
    /// generated.
    PublicKey(IdentityError),
    /// An operator enrollment or credential rotation gave a
    /// `trust_anchor_ref` that fails
    /// [`crate::persistence::registry::is_valid_trust_anchor_ref`] (its
    /// format only; it is resolved nowhere). Checked after the key, before
    /// any ID is generated. The text never quotes the reference.
    InvalidTrustAnchorRef,
    /// The key of an identity write (an operator enrollment or credential
    /// add, a checker create, rotation or re-enable) is on an algorithm the
    /// deployment's signature algorithm policy refuses
    /// (`docs/proposals/signature-algorithm-policy.md`, section 5; slice
    /// 2): checked against the instance security policy row after every
    /// check of the key itself, before any ID is generated, writing
    /// nothing. The text names neither the key nor the algorithm; the
    /// server's WARN `signature_algorithm.refused` names the algorithm.
    AlgorithmRefused,
    /// A narrowing operator write (an identity disable, a credential
    /// revocation, a role binding disable) would leave no active instance
    /// `security_admin` (see [`operator`], "The last instance
    /// `security_admin`"; the user, 2026-12-04): refused, writing nothing.
    /// Not retryable as is; another write must first make some other
    /// operator an active instance `security_admin`.
    LastSecurityAdmin,
    /// An egress entry create gave an `exact_destination` that is not an
    /// exact `https` URL in canonical form within the writer's bounds
    /// ([`egress::is_valid_destination`]; see the module docs, "Egress
    /// allowlist"); checked after the authorization and the gate and before
    /// any ID is generated. The text never quotes the destination.
    InvalidDestination,
    /// An enable found a stored `exact_destination` that fails the same
    /// rule, which only an entry written another way can have (see the
    /// module docs, "Egress allowlist"): a refusal by the stored state,
    /// with nothing written. The text never quotes the destination.
    InvalidStoredDestination,
    /// A widening egress write (a create, enabled or disabled, or an enable;
    /// IR-052, IR-152) or a widening grant or binding write (D3: a create
    /// but a dormant impersonation grant's, an update that is not
    /// disable-only, a delete) was
    /// submitted without `acknowledge_widening`, as a gated trust write's
    /// `WideningNotAcknowledged` (see the module docs, "Egress allowlist"
    /// and "D3 and the grant and binding writes"). Checked after the
    /// authorization.
    WideningNotAcknowledged,
    /// A widening egress, grant or binding write found no
    /// `instance_security_policy` row (before bootstrap; D18), as a gated
    /// trust write's `PolicyUnavailable`.
    PolicyUnavailable,
    /// A gated write that must wait for a second approver and has no
    /// pending operation to wait in: refused, writing nothing (fails
    /// closed; IR-052 and D3). No write of this module returns it any more:
    /// every gated write has its operation kind and goes pending instead
    /// (the egress kinds, "Egress allowlist"; the grant kinds, the list
    /// additions included, "Pending grant writes"; the binding kinds,
    /// "Pending binding writes"). The variant stays, with its wire mapping,
    /// for the enum's callers.
    SecondApproverRequired,
    /// A create's input list set (a grant's bindings or audiences, a
    /// service identity's audiences) has more members than the list-set
    /// bound, [`workload::MAX_LIST_SET_MEMBERS`]
    /// (`docs/proposals/workload-admin-routes.md`, "Conventions every new
    /// route keeps"): a refusal of the request's value, after the
    /// authorization and before the gate, writing nothing.
    ListSetTooLarge,
    /// An addition to a list set (a grant's bindings or audiences, a
    /// service identity's audiences, a checker's tenants) whose stored set
    /// already holds [`workload::MAX_LIST_SET_MEMBERS`] members: a refusal
    /// by the stored state, after the authorization and the stored row's
    /// checks and before the gate, writing nothing. A removal makes room.
    ListSetFull,
    /// A resource server or assignment create, or an update of one that is
    /// not a status-only change to `disabled`, gave a `constraint_versions`
    /// that is not in its form (see "Constraint schemas"): a refusal of the
    /// request's value, after the authorization (and an assignment's tenant
    /// check) and before any ID is generated, writing nothing.
    InvalidConstraintSchema,
    /// A resource action create, or an update of one that is not a
    /// status-only change to `disabled`, requires a resource dimension that
    /// version 1 of its resource server's schema does not define (a stored
    /// schema not in its form defines none; see "Constraint schemas"): a
    /// refusal by the stored state, under the resource server's lock,
    /// writing nothing.
    UnknownResourceDimension,
    /// A resource server update that is not a status-only change to
    /// `disabled` would leave out of version 1 of its schema a dimension an
    /// enabled action of the server requires (see "Constraint schemas"): a
    /// refusal by the stored state, under the resource server's lock,
    /// writing nothing. Disabling the action, or changing what it requires,
    /// first lets it apply.
    RequiredDimensionInUse,
    /// An issuer key enrollment gave a `signing_key_reference` that is not
    /// a plain file name ([`issuer_key::enroll_issuer_key`]); checked after
    /// the authorization and before any ID is generated. The text never
    /// quotes the reference.
    InvalidKeyReference,
    /// An issuer key enrollment gave a `valid_until` that is not after the
    /// key's `activate_after`: a refusal of the request's value.
    InvalidKeyValidity,
    /// An issuer key enrollment, which publishes the key, while no audit
    /// sink is set and validated (identity-registry IR-053): writes nothing.
    AuditSinkRequired,
    /// A promotion of an issuer key that is not an enabled standby inside
    /// its window ([`issuer_key::promote_issuer_key`]): a refusal by the
    /// stored state and the time.
    IssuerKeyNotPromotable,
    /// A retirement of an issuer key that is not a standby: an active key is
    /// retired by a promotion only.
    IssuerKeyNotRetirable,
    /// The generator gave no ID, for the new object or for the audit
    /// event: a server error, not retried with another source (see
    /// "Generators" in [`crate::ids`]; lead decision, 2026-11-24).
    Id(IdError),
    /// A registry error: the target's outcome
    /// ([`RegistryError::NotFound`], [`RegistryError::StaleRevision`],
    /// [`RegistryError::AlreadyExists`], a constraint), a store failure, or
    /// [`RegistryError::Retry`] (retry the whole transaction).
    Registry(RegistryError),
}

impl fmt::Display for AdminWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("the operator may not perform this write"),
            Self::UnsupportedIsolation => f.write_str("operator writes run only at READ COMMITTED"),
            Self::PrincipalKindNotAllowed => {
                f.write_str("this write may not change a principal of this kind")
            }
            Self::TenantDisabled => {
                f.write_str("this write is refused while its tenant is disabled")
            }
            Self::PublicKey(_) => {
                f.write_str("the public key is not an accepted DER SubjectPublicKeyInfo")
            }
            Self::InvalidTrustAnchorRef => {
                f.write_str("the trust anchor reference is not in the accepted format")
            }
            Self::AlgorithmRefused => f.write_str(
                "the public key's algorithm is refused by the signature algorithm policy",
            ),
            Self::LastSecurityAdmin => {
                f.write_str("the operator write would leave no active instance security_admin")
            }
            Self::InvalidDestination => {
                f.write_str("the egress destination is not an exact https URL in canonical form")
            }
            Self::InvalidStoredDestination => f.write_str(
                "the stored egress destination is not an exact https URL in canonical form",
            ),
            Self::WideningNotAcknowledged => {
                f.write_str("the operator write is widening and was not acknowledged")
            }
            Self::PolicyUnavailable => f.write_str("the instance security policy is unavailable"),
            Self::SecondApproverRequired => f.write_str(
                "the operator write is widening and needs a second approver, \
                 which this write cannot request yet",
            ),
            Self::ListSetTooLarge => {
                f.write_str("a list set of the write has more members than the list-set bound")
            }
            Self::ListSetFull => {
                f.write_str("the list set already holds as many members as the list-set bound")
            }
            Self::InvalidConstraintSchema => {
                f.write_str("the constraint versions are not in the constraint schema form")
            }
            Self::UnknownResourceDimension => f.write_str(
                "the action requires a resource dimension its resource server's schema \
                 does not define",
            ),
            Self::RequiredDimensionInUse => f.write_str(
                "the resource server's schema would leave out a dimension an enabled \
                 action requires",
            ),
            Self::InvalidKeyReference => {
                f.write_str("the signing key reference is not a plain file name")
            }
            Self::InvalidKeyValidity => {
                f.write_str("the issuer key's validity does not end after it may be promoted")
            }
            Self::AuditSinkRequired => f.write_str(
                "an issuer key is published only with a configured and validated audit sink",
            ),
            Self::IssuerKeyNotPromotable => f.write_str(
                "the issuer key is not an enabled standby that may be promoted at this time",
            ),
            Self::IssuerKeyNotRetirable => f.write_str("only a standby issuer key is retired"),
            Self::Id(_) => f.write_str("operator write could not generate an ID"),
            Self::Registry(err) => write!(f, "operator write failed: {err}"),
        }
    }
}

impl std::error::Error for AdminWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Id(err) => Some(err),
            Self::PublicKey(err) => Some(err),
            Self::Registry(err) => Some(err),
            Self::Unauthorized
            | Self::UnsupportedIsolation
            | Self::PrincipalKindNotAllowed
            | Self::TenantDisabled
            | Self::InvalidTrustAnchorRef
            | Self::AlgorithmRefused
            | Self::LastSecurityAdmin
            | Self::InvalidDestination
            | Self::InvalidStoredDestination
            | Self::WideningNotAcknowledged
            | Self::PolicyUnavailable
            | Self::SecondApproverRequired
            | Self::ListSetTooLarge
            | Self::ListSetFull
            | Self::InvalidConstraintSchema
            | Self::UnknownResourceDimension
            | Self::RequiredDimensionInUse
            | Self::InvalidKeyReference
            | Self::InvalidKeyValidity
            | Self::AuditSinkRequired
            | Self::IssuerKeyNotPromotable
            | Self::IssuerKeyNotRetirable => None,
        }
    }
}

impl From<RegistryError> for AdminWriteError {
    fn from(err: RegistryError) -> Self {
        Self::Registry(err)
    }
}

impl From<IdError> for AdminWriteError {
    fn from(err: IdError) -> Self {
        Self::Id(err)
    }
}

impl From<IdentityError> for AdminWriteError {
    fn from(err: IdentityError) -> Self {
        Self::PublicKey(err)
    }
}

impl From<sqlx::Error> for AdminWriteError {
    fn from(err: sqlx::Error) -> Self {
        Self::Registry(err.into())
    }
}

impl WriteError for AdminWriteError {
    const UNSUPPORTED_ISOLATION: Self = Self::UnsupportedIsolation;
    const UNAUTHORIZED: Self = Self::Unauthorized;
}

impl GatedWriteError for AdminWriteError {
    const WIDENING_NOT_ACKNOWLEDGED: Self = Self::WideningNotAcknowledged;
    const POLICY_UNAVAILABLE: Self = Self::PolicyUnavailable;
}

/// The signature algorithm policy's check of an identity write's key
/// algorithm, `algorithm` (`docs/proposals/signature-algorithm-policy.md`,
/// sections 2 and 5; slice 2): the policy read from the row, `FOR SHARE`,
/// after the operator rows (and after the gate's own read of the row, when
/// the write is gated); then a `refused` algorithm is
/// [`AdminWriteError::AlgorithmRefused`] after a WARN on `surface`, and the
/// answer is whether it is `flagged`. A missing row is
/// [`AdminWriteError::PolicyUnavailable`] (D18). The caller checks the key
/// itself first, and generates no ID before this check.
pub(crate) async fn check_identity_algorithm(
    transaction: &mut Transaction<'_, Postgres>,
    algorithm: KeyAlgorithm,
    surface: &'static str,
) -> Result<bool, AdminWriteError> {
    let policy = read_algorithm_policy::<AdminWriteError>(transaction).await?;
    check_new_use(&policy, surface, algorithm.policy_key())
        .map_err(|Refused| AdminWriteError::AlgorithmRefused)
}

/// The gate's request steps 3 and 4 for a gated write of this module (every
/// one has an operation kind: the four gated operator writes, S5c, the
/// egress create and enable, and the grant and binding writes, S3c-3a and
/// S3c-3b), after the authorization: without `acknowledge_widening`,
/// [`AdminWriteError::WideningNotAcknowledged`]; then the
/// `instance_security_policy` row `FOR SHARE` (D10), whose absence is
/// [`AdminWriteError::PolicyUnavailable`] (D18), and the mode of the
/// proposal's mode table for a requester who holds instance
/// `security_admin` or not (`security_admin`): applied at once with its
/// outcome, `success_widening` with `widening_second_approver` off (D23) or
/// `success_single_actor` with it and `single_actor_mode` on and a
/// requester who holds instance `security_admin` (Q4), or
/// [`Mode::Pending`], which the caller turns into a pending operation.
async fn widening_mode(
    transaction: &mut Transaction<'_, Postgres>,
    acknowledge_widening: bool,
    security_admin: bool,
) -> Result<Mode, AdminWriteError> {
    if !acknowledge_widening {
        return Err(AdminWriteError::WideningNotAcknowledged);
    }
    let policy = lock_policy_shared::<AdminWriteError>(transaction).await?;
    policy_mode::<AdminWriteError>(security_admin, policy.as_ref())
}

/// The last step of a write of this module applied at once (the operator,
/// egress and workload writes alike): `event` with a generated ID, at the
/// request's `now`, with `outcome` (`success`, or for a gated write the
/// gate's outcome).
async fn append_applied_event(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    event: UnstampedEvent,
    outcome: &str,
) -> Result<AuditEvent, AdminWriteError> {
    let id = request.ids.new_id(IdKind::AuditEvent)?;
    Ok(append_audit_event(transaction, &event.stamp(&id, request.now, outcome)).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Display` and `Debug` are fixed text, with no value.
    #[test]
    fn errors_print_fixed_text() {
        let cases = [
            (
                AdminWriteError::Unauthorized,
                "Unauthorized",
                "the operator may not perform this write",
            ),
            (
                AdminWriteError::UnsupportedIsolation,
                "UnsupportedIsolation",
                "operator writes run only at READ COMMITTED",
            ),
            (
                AdminWriteError::PrincipalKindNotAllowed,
                "PrincipalKindNotAllowed",
                "this write may not change a principal of this kind",
            ),
            (
                AdminWriteError::TenantDisabled,
                "TenantDisabled",
                "this write is refused while its tenant is disabled",
            ),
            (
                AdminWriteError::InvalidDestination,
                "InvalidDestination",
                "the egress destination is not an exact https URL in canonical form",
            ),
            (
                AdminWriteError::InvalidStoredDestination,
                "InvalidStoredDestination",
                "the stored egress destination is not an exact https URL in canonical form",
            ),
            (
                AdminWriteError::WideningNotAcknowledged,
                "WideningNotAcknowledged",
                "the operator write is widening and was not acknowledged",
            ),
            (
                AdminWriteError::PolicyUnavailable,
                "PolicyUnavailable",
                "the instance security policy is unavailable",
            ),
            (
                AdminWriteError::SecondApproverRequired,
                "SecondApproverRequired",
                "the operator write is widening and needs a second approver, which this \
                 write cannot request yet",
            ),
            (
                AdminWriteError::InvalidTrustAnchorRef,
                "InvalidTrustAnchorRef",
                "the trust anchor reference is not in the accepted format",
            ),
            (
                AdminWriteError::LastSecurityAdmin,
                "LastSecurityAdmin",
                "the operator write would leave no active instance security_admin",
            ),
            (
                AdminWriteError::AlgorithmRefused,
                "AlgorithmRefused",
                "the public key's algorithm is refused by the signature algorithm policy",
            ),
            (
                AdminWriteError::ListSetTooLarge,
                "ListSetTooLarge",
                "a list set of the write has more members than the list-set bound",
            ),
            (
                AdminWriteError::ListSetFull,
                "ListSetFull",
                "the list set already holds as many members as the list-set bound",
            ),
            (
                AdminWriteError::InvalidConstraintSchema,
                "InvalidConstraintSchema",
                "the constraint versions are not in the constraint schema form",
            ),
            (
                AdminWriteError::UnknownResourceDimension,
                "UnknownResourceDimension",
                "the action requires a resource dimension its resource server's schema does \
                 not define",
            ),
            (
                AdminWriteError::RequiredDimensionInUse,
                "RequiredDimensionInUse",
                "the resource server's schema would leave out a dimension an enabled action \
                 requires",
            ),
            (
                AdminWriteError::InvalidKeyReference,
                "InvalidKeyReference",
                "the signing key reference is not a plain file name",
            ),
            (
                AdminWriteError::InvalidKeyValidity,
                "InvalidKeyValidity",
                "the issuer key's validity does not end after it may be promoted",
            ),
            (
                AdminWriteError::AuditSinkRequired,
                "AuditSinkRequired",
                "an issuer key is published only with a configured and validated audit sink",
            ),
            (
                AdminWriteError::IssuerKeyNotPromotable,
                "IssuerKeyNotPromotable",
                "the issuer key is not an enabled standby that may be promoted at this time",
            ),
            (
                AdminWriteError::IssuerKeyNotRetirable,
                "IssuerKeyNotRetirable",
                "only a standby issuer key is retired",
            ),
        ];
        for (err, debug, display) in cases {
            assert_eq!(format!("{err:?}"), debug);
            assert_eq!(err.to_string(), display);
            assert!(std::error::Error::source(&err).is_none());
        }
        for (id, debug) in [
            (IdError::SourceFailed, "Id(SourceFailed)"),
            (IdError::Exhausted, "Id(Exhausted)"),
        ] {
            let err = AdminWriteError::from(id);
            assert_eq!(format!("{err:?}"), debug);
            assert_eq!(err.to_string(), "operator write could not generate an ID");
            let source = std::error::Error::source(&err).map(ToString::to_string);
            assert_eq!(source, Some(id.to_string()));
        }
        for (key, debug) in [
            (IdentityError::Empty, "PublicKey(Empty)"),
            (IdentityError::NotDer, "PublicKey(NotDer)"),
            (IdentityError::NotSpki, "PublicKey(NotSpki)"),
            (IdentityError::UnsupportedKey, "PublicKey(UnsupportedKey)"),
        ] {
            let err = AdminWriteError::from(key);
            assert_eq!(format!("{err:?}"), debug);
            assert_eq!(
                err.to_string(),
                "the public key is not an accepted DER SubjectPublicKeyInfo"
            );
            let source = std::error::Error::source(&err).map(ToString::to_string);
            assert_eq!(source, Some(key.to_string()));
        }
        let err = AdminWriteError::from(RegistryError::StaleRevision);
        assert_eq!(format!("{err:?}"), "Registry(StaleRevision)");
        assert!(err.to_string().starts_with("operator write failed: "));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn a_request_prints_no_public_identity() {
        struct NoIds;
        impl IdGenerator for NoIds {
            fn new_id(&self, _: crate::ids::IdKind) -> Result<String, IdError> {
                Err(IdError::SourceFailed)
            }
        }
        let request = AdminRequest {
            public_identity: "spki-sha256:secret-marker",
            ids: &NoIds,
            now: SystemTime::UNIX_EPOCH,
        };
        let text = format!("{request:?}");
        assert!(!text.contains("secret-marker"), "{text}");
        assert!(text.starts_with("AdminRequest { now: "), "{text}");
    }
}
