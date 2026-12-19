# Proposal: the served admin routes of the workload chain (T13.8, S3c and S10)

Status: proposal, drafted 2026-12-19 for the lead's review. No code,
contract, migration or test change in this PR; no task box is ticked by
it. It plans the served routes of the workload provisioning objects
(tenants, workload and service principals, service identities, principal
bindings, service grants, resource servers, audience tenant assignments,
checkers and resource actions), the library writes those routes still
need, the gated operation kinds of the grant and binding writes, and the
`skyoauth-operator remote` families that follow. It names the slices S3c,
S10a and S10b, which the tasks name (tasks §13, "Plan splits") but no
document defines (see [Slice names](#slice-names)). Labels, as in
[the open rulings](open-rulings.md): **(pick)** a choice this text makes
that no source fixes; **(inferred)** a reading no text states; **(not
verified)** a claim not checked against the code or by running anything.
Line numbers refer to `main` at `c89c8dd`.

It follows the conventions of [the remote client proposal](operator-cli-remote.md)
(S9) for the client side, [the egress kinds proposal](egress-gated-operation-kinds.md)
for the shape of a new gated kind, and
[the second-approver flow](second-approver-gated-writes.md) for the gate.

## Who decides what

- **Ruled already, applied here.** D3, the widening rule (the user,
  2026-11-27; tasks §13, "D3 widening rule", `docs/skyoauth-tasks.md`:1092).
  R1, an audience addition to a grant is gated (the user, 2026-12-04;
  [open rulings](open-rulings.md#r1-s3c-an-audience-addition-to-a-grant)).
  The IR-034 interim: `create_tenant` stays off every HTTP surface until
  a `secret_namespace` generator is ruled (lead, 2026-11-24;
  `service/src/admin/mod.rs`:536-542). The tenant re-read at the approve
  of every tenant-scoped kind (lead, 2026-12-11; tasks:1082, item (b)).
  Pre-beta migrations are amended in place (the user, 2026-11-23;
  [second-approver flow](second-approver-gated-writes.md), Status).
- **For the lead:** every **(pick)** below and OQ-WR-1 to OQ-WR-12 marked
  "lead" under [Open questions](#open-questions).
- **For the user:** OQ-WR-10 (the residual of the user's D3) and
  OQ-WR-11 (the pending exit code, still a lead interim).

## Scope

In scope: the M1a part of T13.8 ("security_admin
tenant/audience/checker/actions/explicit roles, trust_admin
workload/service/source/binding/grant", tasks:533) for the objects that
have no served route yet. The explicit roles, the trust sources and the
keyset versions are served already (S4-2, S4-3, S5d) and are not
replanned. Out of scope: the M1b part of T13.8, the keyset parent's create
and update (no writer, no kind; `service/src/admin_http/mod.rs`:88-100),
the tenant-scope egress read (it needs the tenant read class of OQ-WR-6,
and is then a small follow-up), import and export (T10.5), and S9c.

## What exists today

### The library writers (`service/src/admin/workload.rs`)

Each is audited, authorized and revision-checked, in a savepoint of the
caller's transaction (`service/src/admin/mod.rs`:15-56). None is called
by a route: the router's table says "No other write is exposed"
(`service/src/admin_http/mod.rs`:88-100).

| Object | Create | Update | Disable | Other | Who | Gate (D3) |
| --- | --- | --- | --- | --- | --- | --- |
| Tenant | `create_tenant` :649 (takes `secret_namespace` from its caller) | `update_tenant` :675 | `disable_tenant` :705 | none | instance `security_admin` | not gated |
| Workload principal | `create_workload_principal` :744 | `update_principal` :792 (workload or service; a human one is `PrincipalKindNotAllowed`) | `disable_principal` :827 | none | the tenant's `trust_admin` | not gated |
| Resource server | `create_resource_server` :869 | `update_resource_server` :916 | `disable_resource_server` :944 | none | instance `security_admin` | open group |
| Audience tenant assignment | `create_audience_tenant_assignment` :984 | `update_audience_tenant_assignment` :1039 | `disable_audience_tenant_assignment` :1070 | none | instance `security_admin` | open group |
| Checker | `create_resource_server_checker` :1112 (DER key) | `update_resource_server_checker` :1213 (rotation or status) | `disable_resource_server_checker` :1255 | `add_resource_server_checker_tenant` :1282, `remove_resource_server_checker_tenant` :1313 | instance `security_admin` | open group |
| Service principal and identity | `create_service_principal` :1357 (both rows, one ID) | `update_service_identity` :1420 | `disable_service_identity` :1463 | `add_service_identity_resource_server` :1502, `remove_service_identity_resource_server` :1540 | the tenant's `trust_admin` | open group |
| Service grant | `create_service_grant` :1596 | `update_service_grant` :1655 | `disable_service_grant` :1708 | `delete_service_grant` :1756 | the tenant's `trust_admin` | gated, see below |
| Resource action | `create_resource_action` :1793 | `update_resource_action` :1852 | `disable_resource_action` :1871 | none | instance `security_admin` | open group |

Twenty-nine writers. The grant writes take the gate's steps
(`acknowledge_widening`, the policy row, the mode) and, where the mode
table says pending, return `AdminWriteError::SecondApproverRequired`,
writing nothing: no grant operation kind exists
(`service/src/admin/mod.rs`:459-501; the 409 `conflict` row of
`service/src/admin_http/mod.rs`:979).

### What is missing

1. **The audited principal binding writer.** The registry has
   `create_principal_binding` and `update_principal_binding`
   (`service/src/persistence/registry/grant.rs`:166, :235), `pub(super)`
   under `expect(dead_code)`, reached only by tests through
   `test_support` (`registry/mod.rs`:398-407). No registry delete of a
   binding exists (the only `DELETE`s are the checker tenant, grant and
   service identity list rows and the grant itself; `grant.rs`:119, :589,
   :788, `audience.rs`:341). The audit actions exist
   (`principal_binding.create` to `.update`,
   `registry/event_actions.rs`:122-126), and so does the `0006` guard
   that a binding is deleted only when disabled
   (`service/migrations/0006_registry_guards.sql`:210-213).
2. **The grant's list-set writes** (S3c): the registry writers
   `add_service_grant_binding`, `remove_service_grant_binding`,
   `add_service_grant_resource_server` and
   `remove_service_grant_resource_server` (`grant.rs`:618, :655, :696,
   :728) have no audited caller ("Not done here",
   `service/src/admin/mod.rs`:508-511).
3. **The gated kinds of the grant and binding writes.** `OperationKind`
   has eleven kinds, none of a grant or a binding
   (`service/src/operation/mod.rs`:430-458).
4. **The served routes** of every object above, and the reads by
   resource server: the assignment, checker and action lists of the
   registry are instance-wide (`list_audience_tenant_assignments`,
   `audience.rs`:162; likewise :248, :398), while the contract's paths are
   per resource server (public-api §7.1 rows `/admin/v1/resource-servers/{id}/tenant-assignments`,
   `/checker-identities`, `/actions`).
5. **The `secret_namespace` generator** (IR-034): `crate::ids` has no
   kind for it (`service/src/ids.rs`:97-104).

## Slice names

The tasks split S3 into S3a, S3b and S3c, S9 into three and S10 into
S10a and S10b (tasks §13, "Plan splits", :1038), and the demo proposal
recorded that S3b to S10b were named nowhere beyond those splits
([demo walk-throughs](demo-walkthroughs.md), "Not verified"; it now
points here). This
proposal keeps every name already used for merged work, as the git
history and the documents use it, and defines the three still open
(**pick**):

| Slice | Meaning | State | Where used |
| --- | --- | --- | --- |
| S2a | the egress allowlist writer | merged (#161) | tasks:1038 |
| S3a | the audited workload writes of `crate::admin` | merged (#154) | `admin_http/mod.rs`:88 |
| S3b | service identity and grant writes, library level | merged (#235) | `admin/mod.rs`; demo :82 |
| **S3c** | **defined here:** the audited principal binding writes, the grant's binding and audience set writes, and the grant and binding operation kinds (library) | not started | tasks:1038; open rulings R1; demo :82, :584 |
| S4 | the admin read router (#162) and write router S4-0 to S4-3 (#283, #322, #288) | merged | tasks:1039 |
| S5 | operators: S5b writes, S5c kinds (#305), S5d routes (#313) | merged | tasks:187 |
| S6 | folded into S7b (lead, 2026-12-12) | n/a | tasks:1033 |
| S7 | the admin listener: S7a, S7b-1 to S7b-4 (#393, #398, #399) | merged | tasks:1033 |
| S8 | the policy mirror (#259 and the writer) | merged | tasks:1034 |
| S9 | the remote client: S9a (#403, #406), S9b (#412 to #432, hardening #435 to #443), S9c not built | S9a, S9b merged | [remote client](operator-cli-remote.md) |
| **S10a** | **defined here:** the served routes of the workload objects (service) | not started | tasks:1038; demo :82 |
| **S10b** | **defined here:** the `remote` families of those routes (operator CLI) | not started | tasks:1038; demo :82 |

S10 is "the T13.8 chain", as the demo proposal guessed (demo :82): S10a
serves the workload provisioning routes, S10b drives them. A slice's PRs
are numbered S3c-1, S10a-1 and so on, as S9b's were.

## Conventions every new route keeps

Copied from the served routes, not redesigned
(`service/src/admin_http/mod.rs`:176-300, :882-1073; public-api API-157
to API-162):

- **One extractor.** Every write handler takes `AdminWrite<T>` as its last
  argument (`admin_http/write.rs`:237): the peer first (401 before a body
  byte is read), no query, exactly one `Content-Type` of media type
  `application/json`, the body bounded on its raw bytes at
  `WRITE_BODY_LIMIT`, 64 KiB (`write.rs`:43), then `serde_json` into a
  type with `deny_unknown_fields` at every level, then `is_strict_json`
  (`write.rs`:344: no NUL in a string or a member name, no member twice)
  and an object at the top. Nesting follows `serde_json`'s recursion
  limit: 127 levels parse, 128 do not (`trust/source.rs`:1613-1615; the
  client's `MAX_BODY_DEPTH` is 128, `operator/src/remote/body.rs`:59,
  #440). Every nullable member is required (`required`, `write.rs`:334);
  `acknowledge_widening` alone is optional. Paths are taken as
  `Result<Path<_>, PathRejection>` and mapped by `parameter` and `no_nul`
  after the peer (`write.rs`:306, :317).
- **One transaction.** `run_write` (`write.rs`:506): `READ COMMITTED`, the
  lock and statement timeouts, the anchored check, `authenticate_operator`,
  the generator's IDs, one library call, `COMMIT`. A route adds no check
  the library makes. Reads use `bounded_read`, `read_as` or
  `read_as_any_binding` (`admin_http/operations.rs`:236, :264, :295):
  `REPEATABLE READ`, `READ ONLY`, the anchored check, the binding, then
  the rows.
- **Answers.** 201 applied create, 200 applied update or delete (a delete
  answers the removed object at the expected revision), 202 pending with
  the operation as the operation reads return it, never 204 or 304
  (API-158, API-159). An update names every mutable member and
  `expected_revision` (API-157, API-160). Errors are the eleven codes of
  the wire catalogue (`admin_http/mod.rs`:1075-1090): no new code is
  needed (**inferred** from the families below).
- **The parent in the path.** The library reads an instance object by its
  own ID; the route checks that a path's parent matches the row
  (`admin/mod.rs`:531-534): a mismatch is 404 `not_found`, after the
  library call authorized the caller, rolling back, as for a keyset
  version on another keyset (`admin_http/mod.rs`:950).
- **Operations.** A pending write's digest is the canonical request digest
  of OQ-API-14 over the kind, the tenant, the expected revision, the
  expiry and the plan's canonical text (`service/src/operation/digest.rs`);
  a new kind changes only the plan. Tenant kinds are read, approved,
  cancelled and rejected on the tenant paths already served
  (`/admin/v1/tenants/{tenant}/operations/...`).

Objects are built member by member from the row (`admin_http/objects.rs`),
times as integer microseconds, enums by their stored names, `jsonb`
members as stored (**pick**: a row that cannot be rendered follows the
trust sources' rule, that member `null`, never a 500; public-api
API-157).

## Routes

Paths follow OQ-API-11's sibling reading (public-api §7.1). Single-object
paths (`/{id}`) and the list-set paths are not yet contract rows: the
contract PR S10-0 adds them (see [Slice plan](#slice-plan)). "Gate"
says: **direct** (never pending), **gated** (422 without
`acknowledge_widening`; 201 or 200 applied with the toggle off or under
single-actor mode; 202 pending otherwise), **open** (D3's open group:
direct while the toggle is on, the recorded residual). Every write's
refusals are its library errors through the mapping of
`admin_http/mod.rs`:932-1020; the "Errors" column names only what is
specific.

### Instance objects (instance `security_admin`)

| Method | Path | Body | Success | Gate | Errors |
| --- | --- | --- | --- | --- | --- |
| GET | `/admin/v1/tenants` | (query `limit`, `after`) | 200 page `tenants` | read | |
| POST | `/admin/v1/tenants` | `name`, `status` | 201 | not gated | **not served until OQ-WR-2 is ruled** |
| GET | `/admin/v1/tenants/{tenant}` | | 200 tenant | read: instance `security_admin` or any tenant role of `{tenant}` (OQ-WR-6) | 404 |
| PATCH | `/admin/v1/tenants/{tenant}` | `name`, `status`, `expected_revision` | 200 | not gated | 409 `tenant_disabled` for a renaming write to a disabled tenant |
| GET, POST | `/admin/v1/resource-servers` | create: `audience`, `name`, `allowed_profiles`, `scopes`, `constraint_versions`, `status` | 200 page; 201 | open | 409 `conflict` for a taken audience |
| GET, PATCH | `/admin/v1/resource-servers/{rs}` | `name`, `allowed_profiles`, `scopes`, `constraint_versions`, `status`, `expected_revision` (`audience` immutable) | 200 | open | |
| GET, POST | `/admin/v1/resource-servers/{rs}/tenant-assignments` | create: `tenant_id`, `allowed_profiles`, `allowed_scopes`, `constraint_versions`, `status` | 200 page; 201 | open | 409 `tenant_disabled` (the assignment's tenant) |
| GET, PATCH | `.../tenant-assignments/{assignment}` | `allowed_profiles`, `allowed_scopes`, `constraint_versions`, `status`, `expected_revision` | 200 | open | 404 another server's assignment |
| GET, POST | `/admin/v1/resource-servers/{rs}/checker-identities` | create: `public_key_der` (canonical unpadded base64url of the DER SPKI, as an enrollment's), `status` | 200 page; 201 | open | 400 a key `canonical_public_identity` refuses, or whose algorithm the policy refuses |
| GET, PATCH | `.../checker-identities/{checker}` | `public_key_der` (`null` keeps the key; a value rotates it), `status`, `expected_revision` | 200 | open | as above |
| POST | `.../checker-identities/{checker}/tenants` | `tenant_id`, `expected_revision` | 200 checker | open | 409 `tenant_disabled` |
| DELETE | `.../checker-identities/{checker}/tenants/{tenant}` | `expected_revision` | 200 checker | direct (narrows) | 404 a tenant not in the set |
| GET, POST | `/admin/v1/resource-servers/{rs}/actions` | create: `action_name`, `required_scopes`, `accepted_profiles`, `required_resource_dimensions`, `live_check_required`, `status` | 200 page; 201 | open | |
| GET, PATCH | `.../actions/{action}` | the five mutable members and `expected_revision` | 200 | open | |

The tenant object is `{"id","name","secret_namespace","status",
"created_at","revision","single_actor_mode","widening_second_approver"}`:
the two booleans are the read-only mirrors public-api asks of the tenant
read model (the `/admin/v1/tenants` and `/{tenant}` rows), read from the
policy row in the same snapshot (**pick**: every answer of a tenant
carries them, the writes' too). `secret_namespace` is read-only and never
a member of a write body.

### Tenant objects (the tenant's `trust_admin`)

| Method | Path | Body | Success | Gate | Errors |
| --- | --- | --- | --- | --- | --- |
| GET, POST | `/admin/v1/tenants/{tenant}/principals` | create (a workload principal only): `name`, `status` | 200 page; 201 | not gated | 409 `conflict` a taken name; 409 `tenant_disabled` |
| GET, PATCH | `.../principals/{principal}` | `name`, `status`, `expected_revision` | 200 | not gated (an enable is open) | 403 a human principal (`PrincipalKindNotAllowed`) |
| GET, POST | `/admin/v1/tenants/{tenant}/services` | `name`, `max_scopes`, `max_resource_constraints`, `resource_server_ids`, `status` | 200 page; 201 the service identity | open | 409 `conflict` (an audience not assigned by an enabled assignment: `Invariant`) |
| GET, PATCH | `.../services/{service}` | `name`, `max_scopes`, `max_resource_constraints`, `status`, `expected_revision` | 200 | open | |
| POST | `.../services/{service}/audiences` | `resource_server_id`, `expected_revision` | 200 identity | open | 409 `tenant_disabled` |
| DELETE | `.../services/{service}/audiences/{rs}` | `expected_revision` | 200 identity | direct | 404 not listed |
| GET, POST | `/admin/v1/tenants/{tenant}/bindings` | `name`, `trust_source_id`, `profile`, `claim_match_policy`, `workload_principal_id`, `status` | 200 page; 201 or 202 | gated (`principal_binding_create`) | 400 a missing required predicate (`RequiredPredicate`) |
| GET, PATCH | `.../bindings/{binding}` | `name`, `profile`, `claim_match_policy`, `status`, `expected_revision` | 200 or 202 | disable-only: direct; any other: gated (`principal_binding_update`) | as create |
| DELETE | `.../bindings/{binding}` | `expected_revision` | 200 (the removed binding) or 202 | gated (`principal_binding_delete`) | 409 `conflict` an enabled binding (`0006`) or one a grant lists (foreign key) |
| GET, POST | `/admin/v1/tenants/{tenant}/grants` | the `GrantCreate` members (`workload.rs`:241-257), `valid_until` as microseconds or `null` | 200 page; 201 or 202 | gated (`service_grant_create`), but a dormant impersonation create: direct | 409 an empty binding set (`Guard`) |
| GET, PATCH | `.../grants/{grant}` | `name`, `scopes`, `default_scopes`, `resource_constraints`, `max_ttl`, `valid_until`, `status`, `activation_state`, `expected_revision` | 200 or 202 | disable-only: direct; any other: gated (`service_grant_update`) | 409 `conflict` an impersonation grant (`0009`) |
| DELETE | `.../grants/{grant}` | `expected_revision` | 200 or 202 | gated (`service_grant_delete`) | 409 `conflict` an enabled or impersonation grant |
| POST | `.../grants/{grant}/bindings` | `binding_id`, `expected_revision` | 200 grant or 202 | gated (`service_grant_binding_add`) | 409 `conflict` another actor's binding (foreign key) or one listed |
| DELETE | `.../grants/{grant}/bindings/{binding}` | `expected_revision` | 200 grant | direct (a list removal) | 409 `conflict` at commit for the last binding (`SK001`) |
| POST | `.../grants/{grant}/audiences` | `resource_server_id`, `expected_revision` | 200 grant or 202 | gated (`service_grant_audience_add`, R1) | 409 `conflict` an audience not assigned or by a disabled assignment (`0010`) |
| DELETE | `.../grants/{grant}/audiences/{rs}` | `expected_revision` | 200 grant | direct | 404 not listed |

Every gated route also takes the optional `acknowledge_widening`; a direct
one refuses it as an unknown member (**pick**: unlike the egress status
body, which takes the member and ignores it on a disable, a route that
only narrows has no such member, so a client cannot send a flag that
means nothing). A `PATCH` that may be either takes it, and a
disable-only one ignores it. A list-set
answer is the parent object at its new revision (one more than
`expected_revision`). The service create answers the service identity
(its ID is the principal's); the principal is read at
`.../principals/{id}` (**pick**). A principals list lists workload and
service principals; a human principal is 404 to a `trust_admin`'s read
(**pick**: outside the role's reach, as an out-of-scope ID).

The list-set routes and the `DELETE` bodies are this proposal's reading of
the contract rows (OQ-WR-7, OQ-WR-8).

## What is gated, and why

The rule is D3 (tasks:1092): a write is widening if it can make some
request succeed that failed before; of the writes it classifies, only
those IR-052 names wait for a second approver: "a trust-source, keyset,
binding or grant write that the server detects as widening"
(`docs/contracts/identity-registry.md`:537-543). R1 settled the one open
case: "Adding an audience to an existing grant is a grant update, gated
as D3 gates every grant update that is not disable-only, and IR-052 names
grant writes; with `widening_second_approver` on it waits for a second
approver" ([open rulings](open-rulings.md#r1-s3c-an-audience-addition-to-a-grant)).

| Write | D3 class | Here |
| --- | --- | --- |
| binding create, enable, update not disable-only (removing an optional predicate widens) | gated | kinds `principal_binding_create`, `principal_binding_update` |
| binding delete (disabled, unreferenced) | gated ("DELETE of a disabled, unreferenced binding or grant") | kind `principal_binding_delete` |
| binding disable (disable-only update) | applied directly | direct |
| grant create (not dormant), enable, update not disable-only | gated | kinds `service_grant_create`, `service_grant_update` |
| grant delete | gated | kind `service_grant_delete` |
| adding an allowed binding to a grant | gated | kind `service_grant_binding_add` |
| adding an audience to a grant | gated (R1) | kind `service_grant_audience_add` |
| grant disable, list removals, dormant impersonation create | applied directly | direct |
| service identity writes, principal and tenant enable, assignment create, enable and raise, resource server re-enable, checker and action writes | open group (residual recorded, revisit before M1b) | direct while the toggle is on (OQ-WR-10) |
| tenant, workload principal and resource server creates; their disables | not in IR-052 | direct |

**Widening semantics, as for the egress and role binding kinds.** The
classification is the library's, on the stored row compared in the
database (`jsonb` equality, as `update_service_grant` does today,
`workload.rs`:1655-1707); a route never classifies. A write that changes
nothing but is not disable-only (an enable of an enabled grant) is
widening, as for every gated family. Every gated request still runs
every check the direct write runs before it goes pending (the egress
precedent, `admin/mod.rs`:385-398), and the approve runs them again from
the plan.

**The second approver.** A pending kind here is a tenant operation, so
its requester is the tenant's `trust_admin` (the kind's `requester_role`,
`operation/mod.rs`, as for `trust_source_create`), and its approver a
distinct instance `security_admin` (IR-054), at
`POST /admin/v1/tenants/{tenant}/operations/{operation}/approve`. Under
`single_actor_mode` a `trust_admin` that also holds instance
`security_admin` applies at once (`success_single_actor`; Q4). The
approve re-reads the tenant `FOR SHARE` after the operator rows and the
operation row and before the write's own checks, 409 `tenant_disabled`
for a disabled tenant with the operation left pending; cancel and reject
read none (tasks:1082, item (b)). A plan the stored state now refuses (a
grant or binding moved, a name or ID taken, a binding of another actor,
an assignment disabled since the request, a grant enabled since a
delete's request) is 409 `not_approvable`, as for every kind since the
lead's ruling of 2026-12-12.

**Plans (pick, as the egress plans, `operation/egress_plan.rs`:1-20).**
Each holds `requester_credential_id` and exactly its members, bounded as
the request body is: a create's generated ID and the create's members
(`principal_binding_create`: the binding; `service_grant_create`: the
grant with `allowed_binding_ids` and `resource_server_ids`); an update's
object ID and the full new mutable members; a delete's object ID; an
add's parent ID and member ID. The expected revision is the envelope's
(`expected_revision`, 0 for a create). The approver reads the plan as
canonical text in the operation read.

**Locks.** A pending grant or binding write creates an
`administrative_operation`, so it takes the `0005` order ("What 0005
adds", `service/migrations/README.md`), which the tenant step of
`crate::admin` does not follow: it locks the tenant `FOR SHARE` before
the domain rows (`admin/mod.rs`:513-527). S3c-3a reconciles the two
(take the tenant row once, in its `0005` place) and amends the README's
lock order; it is text, not a migration (**inferred**).

## Reads and paging

Every list takes `limit` (default 100, clamped to 1 to 500) and `after`,
answers `{"<plural>":[...],"next":...}` by ID byte-wise, disabled rows
included, and refuses another or a repeated parameter with 400. Two
`next` rules exist on the router: "the last ID when the page is full"
(operators, egress; `admin_http/operations.rs`:334-338) and "the last ID
only when a row follows", with a 1 MiB page budget (operations, trust
sources, keyset versions; #411). **Pick:** the second for every
workload list (OQ-WR-9), since services, grants, bindings, assignments
and actions carry unbounded `jsonb` or arrays; it needs a budgeted page
reader per table, as `list_trust_source_page` (`registry/trust.rs`:974).
The lists by resource server need registry readers filtered by
`resource_server_id` (missing item 4). A single read answers the bare
object; a query is ignored there, as on the served single reads.

## Slice plan

One subject per PR; service and CLI apart. Sizes are non-test added
lines (doc comments and inline unit tests in `src` counted, as the
calibration counts them), **(pick)**, likely within ±40%.

**Calibration** (added lines per PR, from the PRs' file lists):

| PR | What | Non-test | Test |
| --- | --- | --- | --- |
| #154 | S3a, the audited workload writes | 1998 | 3105 |
| #235 | S3b, service identity and grant writes | 1041 | 2010 |
| #374 | egress kinds (library) | 831 | 2466 |
| #305 | S5c, four operator kinds | 1395 | 2202 |
| #378 | egress routes (list, create, read, status) | 401 | 1257 |
| #313 | S5d, operator routes and objects | 1201 | 1505 |
| #322, #331 | S4-2 source writes; source reads | 762; 533 | 1793; 1552 |
| #427, #429 | S9b PR 4a and 5a, reads (one and three families) | 276; 737 | 893; 1698 |
| #428, #430, #431 | S9b PR 4b, 5b, 5c, writes | 1294; 1129; 696 | 2251; 2259; 1505 |
| #432 | S9b PR 5d, enroll and credential add (key input) | 1222 | 2276 |

**Service side.**

| PR | Subject | Non-test | Depends on |
| --- | --- | --- | --- |
| S10-0 | contract and tasks edits: public-api rows for every path above, the list-set and single-object paths, the eight kinds in IR-052's and the approve rows, the tenant read class; docs only | (docs) | this proposal ruled |
| S3c-1 | the audited principal binding writes: create, update, disable, delete, and the registry's `delete_principal_binding`; the gate's steps with `SecondApproverRequired` as the grants have today | 800 | none |
| S3c-2 | the grant's list-set writes: binding and audience add (gated as S3c-1), removals (direct) | 450 | none |
| S3c-3a | the five grant kinds, their plans and approval arms; the lock order reconciled; the tenant re-read at the approve | 1400 | S3c-2 |
| S3c-3b | the three binding kinds | 800 | S3c-1, S3c-3a |
| S10a-1 | resource servers: routes, objects, budgeted list | 450 | S10-0 |
| S10a-2 | audience tenant assignments, list by server | 450 | S10a-1 |
| S10a-3 | resource actions, list by server | 400 | S10a-1 |
| S10a-4 | checkers, their key and tenant set routes | 600 | S10a-1 |
| S10a-5 | tenants: list, read (the tenant read class), update | 600 | S10-0 |
| S10a-6 | tenant create, with the IR-034 generator | 250 | OQ-WR-2 ruled |
| S10a-7 | principals and services, the service audience routes | 900 | S10-0 |
| S10a-8 | bindings | 600 | S3c-3b |
| S10a-9 | grants, their list-set routes | 900 | S3c-3a, S10a-8 |

Service total about 8,500 non-test lines (library 3,450, routes 5,150).
S3c-1 and S3c-2 can merge in either order and before the kinds: with the
toggle off (or single-actor) they apply, which the M1a-1 journey and the
A37 scenario need; S3c-3a and S3c-3b replace their `SecondApproverRequired`
with a pending operation. S10a-1 to S10a-5 and S10a-7 depend on no
library change.

**Operator CLI side** (`skyoauth-operator remote`, one family per PR as
S9b; each adds its routes to `operator/src/remote/route.rs`, its shape
checks to `reads.rs` and a `*_write.rs` module):

| PR | Family | Non-test | Depends on |
| --- | --- | --- | --- |
| S10b-1 | `remote resource-servers` list, get, create, update, disable | 900 | S10a-1 |
| S10b-2 | `remote tenant-assignments` | 900 | S10a-2 |
| S10b-3 | `remote actions` | 800 | S10a-3 |
| S10b-4 | `remote checkers`, with the key file input of 5d and `tenants add`, `remove` | 1000 | S10a-4 |
| S10b-5 | `remote tenants` list, get, update, disable (create after S10a-6) | 700 | S10a-5 |
| S10b-6 | `remote principals` | 700 | S10a-7 |
| S10b-7 | `remote services`, with `audiences add`, `remove` | 1000 | S10a-7 |
| S10b-8 | `remote bindings`, the gated create, update, delete | 1100 | S10a-8 |
| S10b-9 | `remote grants` reads | 500 | S10a-9 |
| S10b-10 | `remote grants` writes, the list-set subcommands, and the approve's answer check for the eight kinds (`decide.rs`) | 1300 | S10b-9 |

CLI total about 8,900 non-test lines. Until S10b-10, an approve of a new
kind already works: the client accepts any object as the approve's answer
of a kind it does not know (`operator/src/remote/decide.rs`:118-133).

**Migrations.** None expected (**inferred**): operation kinds are free
text (`0005_operator.sql`:270-274), as the egress kinds needed none
(`service/migrations/README.md`:3614-3624); the audit actions exist; the
binding delete guard exists (`0006`:210-213) and a grant's binding row
references the binding (`0004_trust_binding_grant.sql`:479), so a listed
binding cannot be deleted; `tenant.secret_namespace` is already `UNIQUE`,
non-empty and at most 255 bytes (`0002`:76, `0003`:71-72). If the IR-034
ruling adds a form check, or a slice finds a schema need, it is amended
in place in its pre-beta migration (`0002` to `0012`), not a `0013`
(the user's ruling of 2026-11-23); a new table would be `0013`.

## The remote families: what changes in the exit matrix

The S9b matrix holds unchanged ([remote client](operator-cli-remote.md#exit-codes)):
0 applied, pending (the lead's interim, OQ-WR-11) or a read answered; 1
refused; 2 usage; 3 a credential, `--body`, key or output file problem; 5
outcome unknown after a sent write; 6 nothing sent or a read's answer of
the wrong shape. The no-leak rule holds too: an error prints only the
catalogue code, a message names a flag and the kind of a failure, never a
value, a path, a name or a body ([Output and redaction](operator-cli-remote.md#output-and-redaction)).
Only these differ by family:

| Family | 0 | 1 | 2 | 3 | 5 | 6 |
| --- | --- | --- | --- | --- | --- | --- |
| resource-servers, tenant-assignments, actions, principals, services | applied only | as S9b | as S9b; a list-set member value outside the path-value allowlist | `--body` as S9b | also any 202: these writes are never pending (`ReadFailure::NeverPending`, `source_write.rs`:58-60) | as S9b |
| tenants | applied only | as S9b | `create` refused as a usage error until S10a-6 (**pick**: the command is absent, so the parser's 2) | as S9b | any 202 | as S9b |
| checkers | applied only | also a key refused locally (algorithm, form), as enroll | as 5d | the key file, as enroll's | any 202 | as S9b |
| bindings, grants | applied or pending | also `not_approvable` after an approve of their kinds | `--expected-revision` 0 on an update, delete or list-set write, as `ExpectedRevision::is_stored` | as S9b | a 202 to a direct write (a disable, a list removal); any 2xx to an unacknowledged gated write | as S9b |

A delete's answer is the object at `--expected-revision`, not its
successor; a list-set answer is the parent at the successor. The hint
texts of S9b apply (`stale_revision`, `conflict` after a create,
`widening_not_acknowledged`).

## Test plan

Per slice the coding session writes the unit and integration tests of
its own code; the scenarios and the protected paths are the TEST
session's. No conformance stage changes status in any slice but where
said; each adds partial tests.

| Slice | Unit and integration (coding session) | Scenario (TEST) |
| --- | --- | --- |
| S3c-1 | `service/tests/admin_principal_binding.rs` (new): every writer's authorization, tenant rule, revision, audit event, gate modes, delete guard and foreign key | A37 (a predicate removal through the audited write), A29 (crossed references), A48 |
| S3c-2 | `service/tests/admin_service_grant.rs`: add and remove, the last binding at commit, the `0010` assignment rule, the gate modes | A25, A43, A48 |
| S3c-3a, S3c-3b | `operation/mod.rs` unit (kinds, `ALL`, `requester_role`); each plan module's shape tests; `service/tests/grant_approval.rs` and `binding_approval.rs` (new): pending, approve, stale plans, tenant disabled at approve, self-approval, cancel, reject, `PlanIntegrity` | A48 |
| S10a-* | `service/tests/admin_http_<family>.rs` (new, one per family, as `admin_http_egress.rs`): every status of the tables above, the parent check, the page rule; `admin_http/error.rs` unit for new `ApprovalError` arms; `service/tests/admin_http_write_timeouts.rs` and `admin_http_writes.rs`, whose route lists are checked against `ADMIN_WRITE_ROUTES` | A22 (the refusals of every new route), A49 (cross-tenant reads), A48 (the chain over the wire) |
| S10b-* | `operator/src/remote/*/tests.rs`, `operator/tests/remote/*` and `operator/tests/cli/remote_<family>*.rs`, as S9b | A22, A48 with the built binary |

**Protected paths the TEST session changes** (the coding side never
edits them):

| Path | Slices | Change |
| --- | --- | --- |
| `service/tests/ungated_writes_private.rs` | S3c-1, S3c-2, S3c-3a, S3c-3b | the caller inventory: `create_principal_binding`, `update_principal_binding`, the new `delete_principal_binding` and the four grant list writers gain `crate::admin::workload` callers (:212-247), and the apply functions the approval shares |
| `tests/security/grant_fixture.rs`, `selection_fixture.rs`, `a37.rs`, `a29.rs` | S3c-1, S3c-3a | fixtures that use the bare binding writers may move to the audited ones; any that expect `SecondApproverRequired` move to a pending result (the egress fixture's precedent) |
| `tests/security/a22_tls_write_refusals.rs` | every S10a PR with a write | a `case_of` arm per new route (:395-440) and the class count (:866), since it iterates `ADMIN_WRITE_ROUTES` and panics on a route it has no write for |
| `tests/security/a22_wire.rs`, `a49_wire.rs` | every S10a PR | the route tables they iterate (:1540-1544 in A22) and the new read tables |
| `tests/security/a48.rs`, `a48_tls.rs` | S3c-3a, S10a-9, S10b-10 | the gated grant and binding chain, library and wire |
| `tests/conformance/fixtures/_wire/errors.v1.json` | S3c-3a | the `not_approvable` text names the new kinds (as #313 and #378 did for theirs) |
| `tests/conformance/scenarios.toml` | each slice with scenario tests | the stages' `tests` lists (A22, A25, A29, A37, A43, A48, A49); then `node scripts/ci/gen-conformance-registry.mjs --check` |
| `docs/testing/conformance-layout.md` | S10a-1, S10a-9 | the A22 and A48 stage text for the served workload routes |
| `tests/harness/admin_tls.rs` | S10b-* | only if a family needs a seeded object kind the harness lacks (**not verified**) |
| `scripts/ci/*.mjs` | none | no new scan is needed (**inferred**) |

## Open questions

Each: the question, the options, the recommendation, who rules.

- **OQ-WR-1. R1's kind shape.** R1 is decided (the user, 2026-12-04,
  option 1, quoted above): the audience add is gated. Open: (a) a kind
  of its own, `service_grant_audience_add`, and likewise
  `service_grant_binding_add`; (b) both as `service_grant_update` with a
  plan variant. **Recommendation: (a)**: a kind names one effect and one
  plan shape, the approver sees what is added, and the operator CLI
  checks the approve's answer per kind. **Lead.**
- **OQ-WR-2. IR-034, the `secret_namespace` generator.** Blocked:
  `POST /admin/v1/tenants` (S10a-6), `remote tenants create`, and so the
  M1a-1 journey with no bare writer; the interim keeps `create_tenant`
  off every HTTP surface (`admin/mod.rs`:536-542), and `crate::ids` adds a
  kind only "with its own ruling on the character set, since such a
  value may have to fit another syntax than an ID's" (`ids.rs`:97-104).
  Options: (a) an `IdKind` with an ID's syntax, `<prefix>_` and 26
  Crockford characters, as `TrustSourceCluster` was made one; (b) the
  same generator and 128 random bits, but a DNS-1123 label form, a
  lowercase prefix, `-` and the 26 characters (30 characters,
  `[a-z0-9-]`), so the value can name a Kubernetes namespace or Secret
  prefix, which `_` cannot; (c) a hyphenated UUID (v4), also a valid
  label; (d) the tenant's ID itself, which ties the namespace to the ID
  and has `_`. **Recommendation: (b)**, since the resolver contract
  resolves `resolve(tenant.secret_namespace, reference)` (tasks:1039)
  and its first backends (TokenReview CA and reviewer references, T11.8)
  are likely Kubernetes names (**inferred**: no resolver backend is
  chosen); opaque, never parsed, unique by the column. **Lead** (the
  interim and the character-set rule are lead decisions of 2026-11-24).
- **OQ-WR-3. OQ-API-15: does the second approver use the tenant approve
  endpoint?** OQ-API-15 asks it of API-148 and API-155 (M1b provider plan
  commits and links) only; it does not cover the workload kinds. Options:
  (a) the grant and binding kinds use the served
  `POST /admin/v1/tenants/{tenant}/operations/{operation}/approve`, with
  an instance `security_admin` approver (IR-054), as the trust source and
  keyset kinds do; (b) a route of their own. **Recommendation: (a)**, and
  OQ-API-15 stays open for T13.9, not blocking this chain. **Lead**
  (OQ-API-15 itself stays with its owners before M1b).
- **OQ-WR-4. Is the audited binding writer built in slice 1?**
  Options: (a) yes, S3c-1 first; (b) after the open-group routes; (c)
  with the binding kinds in one PR. **Recommendation: (a)**: a grant
  create needs a binding (`workload.rs`:253-256), the M1a-1 and M1a-2
  journeys and A37 use the bare writer today
  ([demo walk-throughs](demo-walkthroughs.md), M1a-1 row), and it
  depends on nothing; the instance routes S10a-1 to S10a-5 proceed in
  parallel. **Lead.**
- **OQ-WR-5. Slice names.** The tasks name S3c, S10a and S10b and
  define none. Options: (a) keep every merged slice's name and define the
  three as above; (b) renumber the whole workload chain. **Recommendation:
  (a)**: S3a, S3b, S4, S5, S7, S8 and S9 name merged work in PR titles and
  documents. **Lead.**
- **OQ-WR-6. The tenant read class.** `GET /admin/v1/tenants/{tenant}`
  is for "every tenant role that can read the tenant, and instance
  `security_admin`" (public-api); no such class exists (the tenant-scope
  egress read waits for the same, tasks:1085). Options: (a) a class of
  any enabled binding of `{tenant}` on an enabled tenant, or an instance
  `security_admin`, a binding on a disabled tenant not counting (the
  instance-identity rule, tasks:1037); (b) the same, a disabled tenant's
  roles counting. **Recommendation: (a)**, in S10a-5, reused for the
  tenant egress read. **Lead.**
- **OQ-WR-7. List sets as sub-resources.** Options: (a) `POST` and
  `DELETE` of one member under the parent (the tables above), each one
  library call and one revision; (b) the members in the parent's full
  `PATCH`, the server applying the difference (several revisions, or a
  new writer). **Recommendation: (a)**, as the library writes one member
  per call. **Lead** (a contract edit, S10-0).
- **OQ-WR-8. A `DELETE` with a body.** The contract lists `DELETE` for
  bindings and grants, and API-160 puts `expected_revision` in the body.
  Options: (a) `DELETE` with a JSON body through `AdminWrite`; (b) `POST
  .../{id}/delete`. **Recommendation: (a)**, as the rows name the method.
  **Lead.**
- **OQ-WR-9. The `next` rule of the workload lists.** Options: (a) a row
  follows, 1 MiB budget, for all; (b) full page for all; (c) by table.
  **Recommendation: (a)**, one rule the client already handles. **Lead.**
- **OQ-WR-10. The open group's residual.** While the toggle is on, a
  service identity, assignment, checker or action write and a principal,
  tenant or resource server enable take effect without a second approver
  (D3, "revisit before M1b"). Serving them makes the residual reachable
  over the wire. Options: (a) serve them as ruled; (b) gate them first.
  **Recommendation: (a)**, recorded in the S10a PRs. **User** (D3 is the
  user's).
- **OQ-WR-11. The exit code of a pending write.** Still the lead's
  interim, 0 with `result: pending, not applied` (remote client, open
  question 4); the grant and binding families add pending writes.
  **Recommendation:** keep it. **User.**
- **OQ-WR-12. A short disable for the workload objects.** API-157 allows
  one short `PATCH`, the trust source's
  `{"status":"disabled","expected_revision":n}` (incident response, lead
  ruling 2026-12-11); "No other `PATCH` has a short form". Every workload
  object has a status-only `disable_*` writer. Options: (a) extend the
  exception to each; (b) full replace only. **Recommendation: (a)** for
  grants, bindings, services, principals and checkers (the narrowings an
  incident needs), never gated and not tenant-checked, as the writers
  already are. **Lead.**

## Not verified

- No code was run. The sizes are estimates from the calibration PRs' file
  lists, whose non-test count includes inline unit tests and doc
  comments.
- That no migration is needed is inferred from the schema and the egress
  precedent; the lock order reconciliation of S3c-3a may show otherwise.
- That every refusal maps to one of the eleven existing codes is inferred
  from the library's error variants; a new `ApprovalError` arm per family
  is expected and maps by the classes of `admin_http/mod.rs`:1022-1040.
- The protected-path line numbers are those of `c89c8dd` and move with
  the files.
- PRs #444 and #445 (remote client hardening) were open, not merged, when
  this was written.
