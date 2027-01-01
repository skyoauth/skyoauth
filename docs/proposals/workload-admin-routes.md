# Proposal: the served admin routes of the workload chain (T13.8, S3c and S10)

Status: proposal, drafted 2026-12-19 for the lead's review, revised the
same day after it: the lead's rulings on OQ-WR-1 to OQ-WR-9 and OQ-WR-12
are recorded under [Open questions](#open-questions), and OQ-WR-10 and
OQ-WR-11 were put to the user (decided 2026-12-27, below). No code,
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
  `service/src/admin/mod.rs`:536-542); ruled by OQ-WR-2 and ended by
  S10a-6, which serves the create with the generator. The tenant re-read
  at the approve of every tenant-scoped kind (lead, 2026-12-11; tasks:1082, item (b)).
  Pre-beta migrations are amended in place (the user, 2026-11-23;
  [second-approver flow](second-approver-gated-writes.md), Status).
- **Ruled by the lead (2026-12-19):** OQ-WR-1 to OQ-WR-9 and OQ-WR-12
  (see [Open questions](#open-questions)). Every **(pick)** below that no
  ruling names stays for the lead's review of the slice that builds it.
- **Put to the user, through the lead:** OQ-WR-10 (the residual of the
  user's D3; the lead's position confirms D3) and OQ-WR-11 (the pending
  exit code, still a lead interim). **Decided** (the owner, 2026-12-27,
  relayed by the lead): no second approver for the open group; exit 0 for
  a pending write, for now.

## Scope

In scope: the M1a part of T13.8 ("security_admin
tenant/audience/checker/actions/explicit roles, trust_admin
workload/service/source/binding/grant", tasks:533) for the objects that
have no served route yet. The explicit roles, the trust sources and the
keyset versions are served already (S4-2, S4-3, S5d) and are not
replanned. Out of scope: the M1b part of T13.8, the keyset parent's create
and update (then with no writer and no kind; since served apart from this
plan, `/admin/v1/tenants/{tenant}/keysets`, T11.9, and sent by the
operator's `remote keysets` commands), the tenant-scope egress read (a small follow-up, built since in T11.2: it keeps its own class,
the tenant's `trust_admin` or `auditor`, public-api §7.1, and reuses the
lookup helper S10a-5 adds for the tenant read, OQ-WR-6), import and
export (T10.5), and S9c.

## What exists today

### The library writers (`service/src/admin/workload.rs`)

Each is audited, authorized and revision-checked, in a savepoint of the
caller's transaction (`service/src/admin/mod.rs`:15-56). None is called
by a route: the router's table says "No other write is exposed"
(`service/src/admin_http/mod.rs`:88-100).

| Object | Create | Update | Disable | Other | Who | Gate (D3) |
| --- | --- | --- | --- | --- | --- | --- |
| Tenant | `create_tenant` :649 (takes `secret_namespace` from its caller; since S10a-6 from the generator, `GeneratedNamespace`) | `update_tenant` :675 | `disable_tenant` :705 | none | instance `security_admin` | not gated |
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
   binding exists (the only `DELETE`s are the list row removal of the
   `list_remove!` macro, `grant.rs`:119, used for the grant's binding and
   audience rows and the service identity's audiences; the grant delete,
   :589-593; and the checker tenant row, `audience.rs`:341; the `DELETE`
   at `grant.rs`:788 is the macro's expected text in a unit test). The
   audit actions exist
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
   kind for it (`service/src/ids.rs`:97-104). Its form is ruled
   (OQ-WR-2); S10a-6 adds it. **Built (S10a-6):** the kind
   `IdKind::TenantSecretNamespace` (see OQ-WR-2).

## Slice names

The tasks split S3 into S3a, S3b and S3c, S9 into three and S10 into
S10a and S10b (tasks §13, "Plan splits", :1038), and the demo proposal
recorded that S3b to S10b were named nowhere beyond those splits
([demo walk-throughs](demo-walkthroughs.md), "Not verified"; it now
points here). This
proposal keeps every name already used for merged work, as the git
history and the documents use it, and defines the three still open
(OQ-WR-5, ruled by the lead, 2026-12-19; the tasks call them proposed
until this proposal merges):

| Slice | Meaning | State | Where used |
| --- | --- | --- | --- |
| S2a | the egress allowlist writer | merged (#161) | tasks:1038 |
| S3a | the audited workload writes of `crate::admin` | merged (#154) | `admin_http/mod.rs`:88 |
| S3b | service identity and grant writes, library level | merged (#235) | `admin/mod.rs`; demo :82 |
| **S3c** | **defined here:** the lock order of the gated tenant writes, the audited principal binding writes, the grant's binding and audience set writes, and the grant and binding operation kinds (library) | S3c-0 to S3c-3b merged | tasks:1038; open rulings R1; demo :82, :584 |
| S4 | the admin read router (#162); the write router's request layer S4-0 (`admin_http/mod.rs`:3, :178; its PR number not verified) and S4-1 to S4-3 (#283, #322, #288) | merged | tasks:1039 |
| S5 | operators: S5b writes, S5c kinds (#305), S5d routes (#313) | merged | tasks:187 |
| S6 | folded into S7b (lead, 2026-12-12) | n/a | tasks:1033 |
| S7 | the admin listener: S7a, S7b-1 to S7b-4 (#393, #398, #399) | merged | tasks:1033 |
| S8 | the policy mirror (#259 and the writer) | merged | tasks:1034 |
| S9 | the remote client: S9a (#403, #406), S9b (#412 to #432, hardening #435 to #443), S9c not built | S9a, S9b merged | [remote client](operator-cli-remote.md) |
| **S10a** | **defined here:** the served routes of the workload objects (service) | S10a-1 to S10a-9 merged | tasks:1038; demo :82 |
| **S10b** | **defined here:** the `remote` families of those routes (operator CLI) | S10b-1 (`remote resource-servers`), S10b-2 (`remote tenant-assignments`), S10b-3 (`remote actions`), S10b-4 (`remote checkers`), S10b-5 (`remote tenants`, with its create), S10b-6 (`remote principals`), S10b-7 (`remote services`, with `audiences add` and `remove`), S10b-8 (`remote bindings`, with the approve's answer check of its three kinds), S10b-9 (`remote grants` list and get) and S10b-10 (`remote grants` writes, with `bindings add` and `remove`, `audiences add` and `remove`, and the approve's answer check of its five kinds) built | tasks:1038; demo :82 |

S10 is "the T13.8 chain", as the demo proposal guessed (demo :82): S10a
serves the workload provisioning routes, S10b drives them. A slice's PRs
are numbered S3c-1, S10a-1 and so on, as S9b's were; S3c-0 and S10-0 come
before their slice's first.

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
  version on another keyset (`admin_http/mod.rs`:950). A value the path
  gives is never a body member (**pick**): a `tenant_id` in a body on a
  `/tenants/{tenant}/...` path, or a `resource_server_id` in an action,
  assignment or checker create under `/resource-servers/{rs}`, is an
  unknown member, 400 `invalid_request` in the extractor, before any row
  is read; the library input takes the path's value. A `tenant_id` that
  names another object's tenant (an assignment's, a checker set member) is
  a body member, as the tables say.
- **List sets are bounded (pick).** A grant's binding and audience sets, a
  service identity's audiences and a checker's tenants hold at most 1,024
  members each: a create body over it is 400 `invalid_request`, an
  addition to a full set 409 `conflict` (the stored state's), checked by
  the library (S3c-2; after the authorization and the stored row and
  before the gate, for a gated write, so that a full set is 409 whether
  or not the write is acknowledged; the bound is in the library only, not
  in the schema, and a set made larger through the registry stays
  readable and can shrink). The last binding of a grant is refused at
  commit, by the deferred `0004` trigger (a `Guard`, 409 `conflict`), not
  by a check before the write; replacing it in one transaction is
  allowed. A disabled binding can be listed (no status check on an add;
  S3c-2). A list removal is allowed in a disabled tenant, as the
  identity and checker removals are, and still takes the tenant row
  `FOR SHARE`. So an object, its write answer and a plan
  that carries it ([What is gated](#what-is-gated-and-why), "Plans") stay
  well under the client's 1 MiB caps with generated IDs. A row written
  outside the service (SQL, a restore) can still hold more: its answer
  over 1 MiB is the client's failure of its phase, exit 6 after a read and
  exit 5 after a sent write, whose outcome is then unknown
  ([remote client](operator-cli-remote.md), "Caps per route").
- **Operations.** A pending write's digest is the canonical request digest
  of OQ-API-14 over the kind, the tenant, the expected revision, the
  expiry and the plan's canonical text (`service/src/operation/digest.rs`);
  a new kind changes only the plan. Tenant kinds are read, approved,
  cancelled and rejected on the tenant paths already served
  (`/admin/v1/tenants/{tenant}/operations/...`). An operation whose
  rendered form would leave less than the answer margin of the 1 MiB
  caps is refused before it is queued, for every kind (S3c-3b; "Plans"
  under [What is gated](#what-is-gated-and-why)): the registry's check
  refusal (`Invariant { kind: Check, constraint: None }`), 400
  `invalid_request`, nothing written, as a plan the approve could not
  read back.

Objects are built member by member from the row (`admin_http/objects.rs`),
times as integer microseconds, enums by their stored names, `jsonb`
members as stored (**pick**: a row that cannot be rendered follows the
trust sources' rule, that member `null`, never a 500; public-api
API-157). A principal binding's `claim_match_policy` is the exception: one
the service cannot read is a 500 (S10a-8, below).

## Routes

Paths follow OQ-API-11's sibling reading (public-api §7.1). Single-object
paths (`/{id}`) and the list-set paths are contract rows since the
contract PR S10-0 (public-api §7.1 and API-163; see
[Slice plan](#slice-plan)). "Gate"
says: **direct** (never pending), **gated** (422 without
`acknowledge_widening`; 201 or 200 applied with the toggle off, or with
it on under `single_actor_mode` when the tenant's `trust_admin` who
requests also holds instance `security_admin` (`success_single_actor`);
202 pending otherwise, a single-actor request by a `trust_admin` without
instance `security_admin` included, which the library refuses with
`SecondApproverRequired` until S3c-3a or S3c-3b adds its kind, before
these routes exist; `workload.rs`:1584-1589), **open** (D3's open group: direct while the
toggle is on, the recorded residual). Every write's
refusals are its library errors through the mapping of
`admin_http/mod.rs`:932-1020; the "Errors" column names only what is
specific.

### Instance objects (instance `security_admin`)

| Method | Path | Body | Success | Gate | Errors |
| --- | --- | --- | --- | --- | --- |
| GET | `/admin/v1/tenants` | (query `limit`, `after`) | 200 page `tenants` | read | |
| POST | `/admin/v1/tenants` | `name`, `status` | 201 | not gated | served from S10a-6, with the generator OQ-WR-2 rules (`secret_namespace` generated, `tns-` and 26 Crockford characters, never a body member) |
| GET | `/admin/v1/tenants/{tenant}` | | 200 tenant | read: instance `security_admin` or any tenant role of `{tenant}`, whatever the tenant's status (OQ-WR-6) | 404 |
| PATCH | `/admin/v1/tenants/{tenant}` | `name`, `status`, `expected_revision` | 200 | not gated (an enable is open) | 409 `tenant_disabled` for a renaming write to a disabled tenant |
| GET, POST | `/admin/v1/resource-servers` | create: `audience`, `name`, `allowed_profiles`, `scopes`, `constraint_versions`, `status` | 200 page; 201 | open | 409 `conflict` for a taken audience |
| GET, PATCH | `/admin/v1/resource-servers/{rs}` | `name`, `allowed_profiles`, `scopes`, `constraint_versions`, `status`, `expected_revision` (`audience` immutable) | 200 | open | |
| GET, POST | `/admin/v1/resource-servers/{rs}/tenant-assignments` | create: `tenant_id`, `allowed_profiles`, `allowed_scopes`, `constraint_versions`, `status` | 200 page; 201 | open | 409 `tenant_disabled` (the assignment's tenant) |
| GET, PATCH | `.../tenant-assignments/{assignment}` | `allowed_profiles`, `allowed_scopes`, `constraint_versions`, `status`, `expected_revision` | 200 | open | 404 another server's assignment |
| GET, POST | `/admin/v1/resource-servers/{rs}/checker-identities` | create: `public_key_der` (canonical unpadded base64url of the DER SPKI, as an enrollment's), `status` | 200 page; 201 | open | 400 a key `canonical_public_identity` refuses, or whose algorithm the policy refuses (both after the authorization) |
| GET, PATCH | `.../checker-identities/{checker}` | `public_key_der` (`null` keeps the key; a value rotates it), `status`, `expected_revision` | 200 | open | as above |
| POST | `.../checker-identities/{checker}/tenants` | `tenant_id`, `expected_revision` | 200 checker | open | 409 `tenant_disabled` |
| DELETE | `.../checker-identities/{checker}/tenants/{tenant}` | `expected_revision` | 200 checker | direct (narrows) | 404 a tenant not in the set |
| GET, POST | `/admin/v1/resource-servers/{rs}/actions` | create: `action_name`, `required_scopes`, `accepted_profiles`, `required_resource_dimensions`, `live_check_required`, `stream_capable`, `max_stream_duration_seconds`, `max_session_lease_seconds`, `status` | 200 page; 201 | open | |
| GET, PATCH | `.../actions/{action}` | the eight mutable members and `expected_revision` | 200 | open | |

A `{rs}` that does not exist is 404 `not_found` on every route under it,
never a 409 or an empty page (**pick**): a list reads the server in its
snapshot after the role check and before the page; a write reads the
server in its own transaction, after the role check and before it calls
the library, so the 404 wins over the library's refusals (lead ruling,
2026-12-23: mapping the foreign-key refusal is not enough, because the
assignment create and the checker tenant add check the body's tenant
first, and a disabled one is 409); a child of another server is the parent
rule's 404 above.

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
| GET, PATCH | `.../principals/{principal}` | `name`, `status`, `expected_revision` | 200 | not gated (an enable is open) | 404 a human principal, to the `GET` and the `PATCH` alike (the `PATCH`'s `PrincipalKindNotAllowed`, which the library returns after it authorized the caller and before the revision check, mapped to 404 by the route; **pick**) |
| GET, POST | `/admin/v1/tenants/{tenant}/services` | `name`, `max_scopes`, `max_resource_constraints`, `resource_server_ids`, `status` | 200 page; 201 the service identity | open | 409 `conflict` (an audience not assigned by an enabled assignment: `Invariant`) |
| GET, PATCH | `.../services/{service}` | `name`, `max_scopes`, `max_resource_constraints`, `status`, `expected_revision` | 200 | open | |
| POST | `.../services/{service}/audiences` | `resource_server_id`, `expected_revision` | 200 identity | open | 409 `tenant_disabled` |
| DELETE | `.../services/{service}/audiences/{rs}` | `expected_revision` | 200 identity | direct | 404 not listed |
| GET, POST | `/admin/v1/tenants/{tenant}/bindings` | `name`, `trust_source_id`, `profile`, `claim_match_policy`, `workload_principal_id`, `status` | 200 page; 201 or 202 | gated (`principal_binding_create`) | 400 a missing required predicate (`RequiredPredicate`) |
| GET, PATCH | `.../bindings/{binding}` | `name`, `profile`, `claim_match_policy`, `status`, `expected_revision` | 200 or 202 | disable-only: direct; any other: gated (`principal_binding_update`) | as create |
| DELETE | `.../bindings/{binding}` | `expected_revision` | 200 (the removed binding) or 202 | gated (`principal_binding_delete`) | 409 `conflict` an enabled binding (`0006`) or a referenced one (see [The binding delete](#the-binding-delete)); at the approve, 409 `not_approvable` for either |
| GET, POST | `/admin/v1/tenants/{tenant}/grants` | the `GrantCreate` members (`workload.rs`:241-257), `valid_until` as microseconds or `null` | 200 page; 201 or 202 | gated (`service_grant_create`), but a dormant impersonation create: direct | 409 an empty binding set (`Guard`) |
| GET, PATCH | `.../grants/{grant}` | `name`, `scopes`, `default_scopes`, `resource_constraints`, `max_ttl`, `valid_until`, `status`, `activation_state`, `expected_revision` | 200 or 202 | disable-only: direct; any other: gated (`service_grant_update`) | 409 `conflict` an impersonation grant (`0009`) |
| DELETE | `.../grants/{grant}` | `expected_revision` | 200 or 202 | gated (`service_grant_delete`) | 409 `conflict` an enabled or impersonation grant, or one a policy snapshot (`0017`) names; at the approve, 409 `not_approvable` |
| POST | `.../grants/{grant}/bindings` | `binding_id`, `expected_revision` | 200 grant or 202 | gated (`service_grant_binding_add`) | 409 `conflict` another actor's binding (foreign key), one listed, a full set, or an impersonation grant (`0009`: `Guard` on the stored row, before the gate) |
| DELETE | `.../grants/{grant}/bindings/{binding}` | `expected_revision` | 200 grant | direct (a list removal) | 409 `conflict` at commit for the last binding (`SK001`), or an impersonation grant (`Guard`, as above) |
| POST | `.../grants/{grant}/audiences` | `resource_server_id`, `expected_revision` | 200 grant or 202 | gated (`service_grant_audience_add`, R1) | 409 `conflict` an audience not assigned or by a disabled assignment (`0010`), a full set, or an impersonation grant (`Guard`, as above) |
| DELETE | `.../grants/{grant}/audiences/{rs}` | `expected_revision` | 200 grant | direct | 404 not listed; 409 `conflict` an impersonation grant (`Guard`, as above) |

Every gated route also takes the optional `acknowledge_widening`; a direct
one refuses it as an unknown member (**pick**: unlike the egress status
body, which takes the member and ignores it on a disable, a route that
only narrows has no such member, so a client cannot send a flag that
means nothing). A `PATCH` that may be either takes it, and a
disable-only one ignores it. An applied
list-set write answers the parent object at its new revision (one more
than `expected_revision`); a pending one is as API-163 says. The service create answers the service identity
(its ID is the principal's); the principal is read at
`.../principals/{id}` (**pick**). A principals list lists workload and
service principals; a human principal is 404 to a `trust_admin`'s read
and to its `PATCH`, the same bytes as an ID no row holds (**pick**:
outside the role's reach, as an out-of-scope ID, so neither route tells
a human principal's ID from a missing one). A list-set write appends
`service_grant.update` with the gate's outcome (`success` for a removal),
as the service identity's and the checker's set writes append their
`.update` (`workload.rs`:1523, :1300); the action table has no `.add` or
`.remove` action (`registry/event_actions.rs`:142-146), and none is added.

The list-set routes and the `DELETE` bodies are this proposal's reading of
the contract rows (OQ-WR-7, OQ-WR-8).

**Built (S10a-7): principals and services.** The tenant's path is the
parent of every route under it, by the `{rs}` rule above: after the role
check (403 first, so a tenant that no binding can name is 403 whether it
exists or not), in the write's transaction and before the library call,
a create checks that the tenant row exists, and every other write that
the principal or identity exists with that tenant and the tenant row
exists, joined in one statement rather than trusted to the foreign keys
(a row whose tenant was removed past them is 404 too, and so is a service
identity with no service principal of its tenant and ID, which the
services' list also leaves out); a list checks the tenant row and a single
read the child, in the read's snapshot. Each is
404, writing nothing, before every refusal of the library (a disabled
tenant's 409 included). A human principal is that 404 too, on the read
and the `PATCH` alike (the route also maps a `PrincipalKindNotAllowed`
to 404, should the library return one). Picks of the slice, after the
earlier slices: the lists are `{"principals":[...],"next":...}` (workload
and service principals, never human ones) and
`{"services":[...],"next":...}`, under the 1 MiB budget of OQ-WR-9; the
principal object is `{"id","tenant_id","kind","name","status",
"created_at","revision"}` (`created_at` in microseconds, as a tenant's);
the service object is the identity with its audiences,
`resource_server_ids`, sorted byte-wise; both `PATCH` routes take the
short disable (OQ-WR-12); the service full replace renames the identity
alone, its principal keeping its name (no library write renames both);
`max_resource_constraints` is `null` where a read, the short disable or
an audience removal cannot render it (S3c-2b), while the full replace
and an audience addition read it strictly, a stored value that cannot
be rendered being 500 there (the library's strict reads; an addition
widens, lead ruling on S3c-2b). Both creates have a natural key, the
name: a workload principal's is unique among the tenant's workload
principals (`principal_tenant_id_kind_name_key`) and a service
identity's among its service identities (and its service principal's
among the tenant's service principals); a repeated create of a taken
name is 409 `conflict`. But a `PATCH` can change a name (the service's
two names each through its own), so a name is only a hint for a lost
create answer: a create renamed before the search is replayed as a
second object, and the outcome stays unknown, with no automatic retry
and an operator's reconciliation before any new create, as for the
tenant create (API-162; lead, 2026-12-24, on the review of S10a-7, which
applied the same rule to every create whose key an update can change: a
checker's key and a trust source's name too). The refusal order is
qualified where two refusals meet: an audience addition refuses a full
set only at its expected revision (a stale one is `stale_revision`
after the tenant's status, so `tenant_disabled` in a disabled tenant),
and the full replace's strict read comes before its revision check (an
unrenderable stored value at a stale revision is 500 there, 409
`stale_revision` on the short disable). No migration.

**Built (S10a-8): principal bindings.** The parent rule of S10a-7, with a
binding's two other parents: after the role check, a create checks the
tenant row, and every other write that the binding exists with that
tenant, that the tenant row exists, and that the binding's trust source
and its workload principal (of kind `workload`) exist in the same tenant,
in one joined statement rather than trusted to the foreign keys; the
single read checks the same in its snapshot, and the list applies the
same condition to each row, so a binding whose source or principal was
removed past the foreign keys is 404 on its paths and left out of the
list. Each is 404, writing nothing, before every refusal of the library.
The create's body names its trust source and workload principal, which
are the library's references: another tenant's, a missing one, or a
service or human principal is 409 `conflict`, read at the request whether
the create applies or is pending, so nothing is queued. Picks of the
slice: the list is `{"bindings":[...],"next":...}` under the 1 MiB budget
of OQ-WR-9; the object is the library's binding, `claim_match_policy` the
stored object of strings; the `PATCH` takes the short disable (OQ-WR-12)
through `disable_principal_binding`, and the full replace classes a
replace whose status is `"disabled"` and whose other members equal the
stored ones as disable-only (applied directly, in a disabled tenant too); a delete answers the
binding as it was at the expected revision. Every write reads the stored
binding strictly before its revision check, so a stored
`claim_match_policy` the service cannot read (only SQL past the
database's check writes one) is 500 on every route of that binding, at a
stale revision and on the short disable too, and fails a list page whose
fetch budget selects it, one the response would then trim included. The refusal order where two meet (pinned by
`service/tests/admin_http_bindings.rs`): create, a name the `0004` checks
refuse (400, so it is never queued), then the acknowledgement
(422), then the tenant's status (409 `tenant_disabled`), then the
profile's predicates (400), then a `trust_source_id` or
`workload_principal_id` over 255 bytes (400, applied or pending, so never
queued), then the references (409 `conflict`); update,
the revision (409 `stale_revision`) before all of them, the disable-only
class next (it applies), then the name's checks, the acknowledgement, the tenant's status
and the predicates; delete, the revision, then an enabled binding (409
`conflict`, before the acknowledgement), the acknowledgement, the
tenant's status, then the references (409 `conflict`). The name is unique
per tenant but a full replace can change it and a delete free it, and the
create is gated (a replay under the gate is another pending operation,
whose approve is 409 `not_approvable` once the name is taken), so a name
is only a hint for a lost create answer: the requester reads its open
operations on the tenant path first, then the list, and the outcome stays
unknown (API-162). With the toggle on, only the disable (the short form
or a disable-only full replace) applies directly; the create, every other
update and the delete apply at once only under `single_actor_mode` for a
requester who also holds instance `security_admin` (no binding write is in
OQ-WR-10's open group). No migration.

**Built (S10a-9): service grants and their list sets.** The parent rule
of S10a-8, with a grant's parents: after the role check, a create and the
list check the tenant row, and every other route that the grant exists
with that tenant, that the tenant row exists, that its actor is a
workload principal of that tenant and, when it names one, that its target
is a service identity of that tenant with its service principal, in one
joined statement rather than trusted to the foreign keys; the list applies
the same condition to each row, its probe included, so a grant without
its actor or target (written past the foreign keys) is 404 on its paths
and left out of the list, a page of one included. Each is 404, writing
nothing, before every refusal of the library. A create holds what it
writes to the same: one whose target identity lacks its service principal
is 409 `conflict`, and so is one naming an assigned resource server that
is not there, gate on or off, nothing written. Picks of the slice: the list
is `{"grants":[...],"next":...}` by ID byte-wise under the 1 MiB budget of
OQ-WR-9; the object is `{"id","tenant_id","name","actor_principal_id",
"target_service_id","mode","scopes","default_scopes",
"resource_constraints","max_ttl","valid_until","status",
"activation_state","allowed_binding_ids","resource_server_ids",
"revision"}`, `max_ttl` in seconds, `valid_until` in integer microseconds
or `null`, the two lists sorted byte-wise; the `PATCH` takes the short
disable (OQ-WR-12) through `disable_service_grant`. **Disable-only** is a
full replace whose `status` is `"disabled"` and whose seven other members
equal the stored ones (`jsonb` equality for the `jsonb` members,
`valid_until` to the microsecond); it applies directly, without the
acknowledgement, in a disabled tenant too, and writes the body's members
(a `1.0` for a stored `1` is stored as sent). **Events:** a create is
`service_grant.create` (outcome `success` for a dormant impersonation
create, else the gate's); a disable-only replace `service_grant.disable`,
or `service_grant.update` when the grant was already disabled; the short
disable `service_grant.disable` always; another update
`service_grant.enable` when only the status changes from disabled, else
`service_grant.update`; a list-set write `service_grant.update` (`success`
for a removal); a delete `service_grant.delete` with no new revision. **The
refusal order** where two meet (pinned by
`service/tests/admin_http_grants.rs`): create, more than 1,024 bindings
or audiences (400), the checks a `0004` constraint applies to the values
alone (400; a binding or an audience named twice 409 `conflict`), the
acknowledgement (422), the tenant's status (409 `tenant_disabled`), no
binding (409 `conflict`), then the references (409 `conflict`, read at
the request when pending, the insert's when applied), then the size
bound (400); update, the stored grant read strictly, the revision (409
`stale_revision`), an impersonation grant (409 `conflict`), the
disable-only class (it applies), then the value checks (400), the
acknowledgement, the tenant's status, a taken name (409 `conflict`,
applied only) and the size bound; delete, the revision, an enabled or
impersonation grant (409 `conflict`, before the acknowledgement), the
acknowledgement, the tenant's status; addition, the revision, an
impersonation grant, a full set (409 `conflict`), the acknowledgement,
the tenant's status, an ID over 255 bytes (400), a listed member or a
reference (409 `conflict`), the size bound; removal, the revision, an
impersonation grant, a member not listed (404), the last binding (409
`conflict` at the commit). **The size bound** (tasks checklist item
(14), lead ruling): a create, a widening update and a list addition
whose answered grant would pass the operation size bound are 400
`invalid_request`, nothing written, applied or pending alike (applied,
the write is taken back); a read answers a stored grant of any size; a
disable-only replace, the short disable and the removals are never
refused for it, nor is an applied delete. A delete queued under the gate
carries the whole grant in its plan, so the operation's own bound
refuses it (400) for a grant near the bound: the short disable is the
incident path, and the delete applies with the toggle off or for a
single actor (reported to the lead as an open question). **The stored
values:** the list, the single read, the short disable and the removals
answer a `resource_constraints` they cannot render as `null`; a full
replace, an addition and a delete read it strictly (500). A
`valid_until` no read decodes (written past the range check) is 500 on
every route of that grant and fails a list page whose fetch selects it
(a page that ends before it is answered, though its probe reads one row
more). **A lost answer** (API-162): a create's name is only a hint (a
`PATCH` renames, a delete frees, a replay under the gate queues another
operation, whose approve is 409 `not_approvable` once the name is
taken), so the requester reads its open operations, then the list, and
the outcome stays unknown, with no automatic retry; a gated `PATCH`,
`DELETE` or addition leaves the revision unchanged while pending, so
after a lost answer the requester reads its open operations of that
grant and kind at the same expected revision first, both reads repeated
after a further wait, and does not run the write again without
independent confirmation; only the short disable, a removal and a full
replace sent without `acknowledge_widening` are retried at the same
expected revision (409 `stale_revision` if it applied; a full replace
sent with it may be classed widening and queued, so it is reconciled as a
gated `PATCH`). No migration.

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
widening, as for every gated family. A pending request runs exactly the
checks and takes exactly the locks of [The pending path](#the-pending-path),
and the approve runs the direct write's checks again from the plan.

**The second approver.** A pending kind here is a tenant operation, so
its requester is the tenant's `trust_admin` (the kind's `requester_role`,
`operation/mod.rs`, as for `trust_source_create`), and its approver a
distinct instance `security_admin` (IR-054), at
`POST /admin/v1/tenants/{tenant}/operations/{operation}/approve`. Under
`single_actor_mode` a `trust_admin` that also holds instance
`security_admin` applies at once (`success_single_actor`; Q4); one that
does not goes pending, as without `single_actor_mode`
(`trust/write.rs`:268-280). The
approve re-reads the tenant `FOR SHARE` after the operator rows and the
operation row and before the write's own checks, 409 `tenant_disabled`
for a disabled tenant with the operation left pending; cancel and reject
read none (tasks:1082, item (b)). A plan the stored state now refuses (a
grant or binding moved, a name or ID taken, a binding of another actor,
an assignment disabled since the request, a grant enabled since a
delete's request, a binding referenced since a delete's request) is 409
`not_approvable`, as for every kind since the lead's ruling of
2026-12-12.

**Plans (pick, as the egress and trust source plans,
`operation/egress_plan.rs`:1-20, `operation/source_plan.rs`:1-19).**
Each holds `requester_credential_id` and exactly its members: a create's
generated ID and the create's members (`principal_binding_create`: the
binding; `service_grant_create`: the grant with `allowed_binding_ids` and
`resource_server_ids`); an update's object ID, the full new mutable
members, `changed` (the members that differ from the stored row, sorted
byte-wise, as a `trust_source_update` plan's, `source_plan.rs`:144-155)
and `prior` (the stored values of the members `changed` names); a
delete's object ID and the stored object (**pick**, for the reason
below); an add's parent ID and member ID, with the parent grant's stored
object and, for `service_grant_binding_add`, the binding's stored object
and its revision (`binding_id`, `PLAN_BINDING_ID`, the member the binding
delete's reference check reads), for `service_grant_audience_add`
(`resource_server_id`), the stored assignment of that resource server to
the tenant and its revision (as built: `operation/grant_plan.rs`,
`BindingAddPlan` and `AudienceAddPlan`; read strictly, never as a
rendered row); and a create's referenced objects, which the approver
cannot read either: `principal_binding_create` carries the stored trust
source and the stored workload principal it names, and
`service_grant_create` the stored bindings of `allowed_binding_ids`, the
resource servers of `resource_server_ids` and the service principal it
names, each with its revision (the lead, 2026-12-19: part of the same
P1-1, not new scope). The expected revision is the envelope's
(`expected_revision`: 0 for a create, the grant's for an add). The
approver reads the plan as canonical text in the operation read.

The approver sees what it approves in the plan alone (the lead,
2026-12-19, with OQ-WR-1): an instance `security_admin` cannot read a
grant or a binding, which public-api §7.1 gives to the tenant's
`trust_admin` only (the `/bindings` and `/grants` rows), and no read
class is added for it. A stored object in a plan is the object as its
read renders it ([Reads and paging](#reads-and-paging)), but for its
free-form JSON. That JSON, a grant's `resource_constraints` in the new
members, in `prior` or in a stored grant, is stored as its JSON text (a
JSON string, `serde_json`'s compact form), as a source plan stores
`proof_bounds` (`source_plan.rs`:8-17): the plan's canonical digest
accepts no number but an `i64` (`operation/digest.rs`:16-17, :179), and
a stored constraint, one written before the service required lists of
strings, may hold any JSON number. A binding's `claim_match_policy`
is a map of strings (`registry/model.rs`:1074) and stays an object;
`valid_until` is integer microseconds or `null`. At the approve, each
stored object the plan carries is read again under its lock
([The pending path](#the-pending-path)): another revision than the
plan's is 409 `not_approvable` (it moved since the request; the
operation stays pending); the plan's revision with other content, or a
`prior` or `changed` that is not the locked row's, is `PlanIntegrity`
(500), as a keyset enable's keyset or fingerprint unequal to the plan's
(`operation/mod.rs`:158-161; **inferred**: a revision has one content,
so only a plan written outside the service can differ). A plan is
bounded by its request body and the stored objects it carries, but the
list-set bound alone does not keep it under the client's 1 MiB caps
([Conventions](#conventions-every-new-route-keeps)): a grant create
embeds a whole binding for each of up to 1,024 names (tasks, "Workload
routes: per-PR checklist", item (1)). A check of the encoded operation
and of its answer against those caps before it is queued is therefore a
hard prerequisite of S3c-3b, which designs and lands it at the latest, and
of S10a-9, which queues a grant create over HTTP. Done in S3c-3b: the
shared `insert_pending` (`service/src/operation/toggle.rs`), which every
pending request of every kind goes through, measures the operation as
the operation read renders it (the envelope, and the plan's canonical
text inside a JSON string, so its escaping counts) and refuses one over
`MAX_OPERATION_BYTES` (1,048,576, the client's caps) less
`OPERATION_ANSWER_MARGIN` (2,048: the 202, a page of that operation, and
an outcome and a revision that grow) before it writes anything (no
operation, no event): 400 `invalid_request` ([Conventions](#conventions-every-new-route-keeps)).
A write applied at once, single actor included, queues no operation and
is not measured; its answer is the object, bounded as its row is.

A queued grant create or update is bounded a second time, by the grant its
approve will answer, under the same limit and refused the same way: an
update's plan holds neither of the grant's two lists, which the answer does.
`resource_constraints` is measured as `jsonb` reads it back, in which a
number may be longer than it was written. A list addition leaves the stored
constraints, so it measures them as read.

A binding create's plan carries its trust source's `proof_bounds` as the text
PostgreSQL prints, with exponents written out. A stored source whose bounds
hold many large numbers such as `1e300` can therefore exceed the bound from a
small body (25 KB compact, 1.09 MB printed), and every gated binding create on
it is refused (400 `invalid_request`). It fails closed.

### The pending path

The pending request of each new kind runs these steps in its savepoint,
in this order (**pick**, after the trust source and keyset pending paths,
`trust/source.rs`:295-379, and the egress pending enable, which locks no
domain row, `admin/mod.rs`:392-400):

1. the isolation check, `READ COMMITTED`;
2. the operator rows `FOR SHARE` in the `0005` order, with the
   requester's instance `security_admin` binding, if any, in the same
   statement (`authorize_gated_identity`, `trust/write.rs`:145);
3. an update, a delete or a list-set write: the stored grant or binding
   by tenant and ID, without a lock (the plan pins its revision; the
   approve locks it), another revision being `StaleRevision`; then,
   before the gate, the stored row's guards, which write nothing whatever
   the mode: an impersonation grant (`Guard`: never updated, `0009`,
   never deleted, `0006`, its list rows never changed, `0009`), an
   enabled grant or binding to delete (`Guard`, `0006`); and the
   classification (`jsonb` equality, `workload.rs`:549-580), a
   disable-only write applying at once;
4. the gate: `acknowledge_widening` (422), the `instance_security_policy`
   row `FOR SHARE` (503 when missing), the mode (`trust/write.rs`:268-280);
5. the tenant row `FOR SHARE`, existing and enabled (`check_tenant`, 409
   `tenant_disabled`), held until the transaction ends;
6. as reads, the checks the direct write's insert or update leaves to
   the database, since a pending request writes no domain row: the
   required predicates (`validate_claim_match_policy`,
   `registry/predicate.rs`:91; a binding create or update); the binding's
   trust source and workload principal in the tenant (a binding create);
   the grant's actor, target and each named binding in the tenant, each
   binding of the actor (the composite foreign key, `0004`:477-479; a
   grant create and a binding add); each audience assigned to the tenant
   by an enabled assignment (the `0010` rule; a grant create with
   audiences and an audience add); for a binding
   delete, the references of [The binding delete](#the-binding-delete).
   The list-set bound is not here: the library checks it after the
   authorization and the stored row and before the gate (step 4), so an
   unacknowledged add to a full set is 409 `conflict`, not 422 (S3c-2,
   ruled by the lead, 2026-12-19: the Conventions' order wins). A refusal
   is the direct write's (409 `conflict` for a foreign key, a listed
   member or a reference; 400 for a predicate). No
   unique key is read and no check constraint is evaluated here: a name or
   ID taken since is the approve's 409 `not_approvable`, as for the
   operator kinds. **Amended (S10a-8, S10a-9):** the checks a `0004`
   constraint applies to the caller's values alone run before anything is
   queued, with the same answer applied or pending, so no request is
   queued that no approve could apply. Before the gate (step 4): a
   binding's name; a grant create's name, scopes and default scopes,
   `max_ttl`, the mode's target, status and activation state, every ID's
   255 bytes and a binding or an audience named twice (409 `conflict`); a
   widening grant update's name, scopes, default scopes, `max_ttl` and
   activation state. After the tenant's status (step 5): a binding
   create's referenced IDs' 255 bytes, after the predicates, and a grant
   list addition's ID over 255 bytes. A value the stored state refuses at
   the approve (a reference removed since) is still the approve's 409
   `not_approvable`;
7. the locks of step 6, after the tenant row, one statement per table,
   the tables by name and the rows by primary key (`ORDER BY id COLLATE
   "C"`; "What 0005 adds", step 1): the assignments `FOR SHARE` (the
   mode of the `0010` trigger), then the bindings a create or an add
   names `FOR SHARE`, so that a binding delete waits for the request or
   the request for the delete. The target row of step 3, the trust
   source and the principal stay unlocked (the approve's write checks
   them again);
8. the IDs (a create's object first, then the operation's and its
   event's), the audit head, the `administrative_operation.create` event
   and the operation ("What 0005 adds", step 2).

The approve takes the operator rows and the operation row as every kind
does (`operation/mod.rs`:120-146), then the tenant row `FOR SHARE`
(tasks:1082, item (b)), then the rows of step 7 in the same order and
mode, then the target row as the direct write takes it (a delete
`FOR UPDATE` at the expected revision first, as the grant delete,
`admin/mod.rs`:435-437; an update or an add by its compare-and-set),
compares the plan's stored objects with the locked rows (above), reruns
the direct write's checks and write from the plan, samples the clock
(D28), and takes the audit head last.

**Locks (S3c-0).** A pending write creates an `administrative_operation`,
so it follows steps 1 to 3 of "What 0005 adds"
(`service/migrations/README.md`:1515-1548 as of S3c-0), which order the
`0002` to `0004` tables by name and so put `tenant` after
`principal_binding` and `service_grant`. The tenant step of `crate::admin`
(`admin/mod.rs`:513-536; README:396-418), the trust source and keyset
paths (`trust/source.rs`:347-379) and the approve's tenant re-read
(tasks:1082, item (b)) take the tenant row `FOR SHARE` before every
domain row instead. S3c-0 reconciles them before any kind lands
(**pick**): the tenant row is taken once, `FOR SHARE`, after the operator
rows, the operation row (an approve) and the policy row and before every
`0002` to `0004` domain row (the policy row only where the kind reads it:
the grant kinds' approve takes none, README item 3 takes it for the
signature-policy kinds only, and the second approver at the approve is
their gate; S3c-3a, lead 2026-12-19), and never again in a stronger mode (the
operation insert's foreign-key check and the audit append take
`FOR KEY SHARE` on it, which `FOR SHARE` covers); every other domain row
keeps the `0005` order (tables by name, rows by key), in the modes of
step 7 and of the direct write. The README's list (README:1591-1727,
"The order of the gated tenant writes") names the exceptions to the
order by name, as built: the tenant row (this pick), the
`instance_security_policy` row `FOR SHARE` before every domain row
(inferred free of deadlock: its writers, the toggle, the startup mirror
and the bootstrap, lock no tenant or domain row), and a trust source's
egress entries after its source row; and one to the `0005` tables first,
an operator kind's own `0005` rows after the tenant row (a create,
applied, takes `recovery_state` `FOR SHARE` before its insert; an
enable, applied at once or at the approve, its target binding by the
`UPDATE` and then `recovery_state` `FOR SHARE` in the same statement).
`FOR SHARE` rather than step 1's
`FOR NO KEY UPDATE`: neither conflicts with a foreign-key check's
`FOR KEY SHARE`, and with `FOR SHARE` two gated writes in one tenant do
not wait for each other (**inferred**). S3c-0 states the whole order in the README, every table the
pending and the direct paths of the gated kinds touch, each with its row
mode, in one numbered list (the lead, 2026-12-19: an amended, documented
exception, not a silent one), and amends the README (step 1
of "What 0005 adds" and the tenant step's note) and the module docs of
`crate::admin`, text and no migration, and adds a two-connection test
with the statements in the new order, as
`writers_locking_rows_in_key_order_wait_instead_of_deadlocking` does
(README:1550-1580): a writer holding the tenant `FOR SHARE` and then a
binding `FOR SHARE`, against a binding delete holding the tenant
`FOR SHARE` and then the binding `FOR UPDATE`, and against a tenant
status `UPDATE`, each in both orders: the later one waits, then proceeds
or is refused, and no `40P01` occurs. As built (README:1708-1727), the
property the tests pin is that the tenant lock is taken `FOR SHARE` once
and never upgraded, not that it comes first: step 1's order (bindings,
then the tenant `FOR NO KEY UPDATE`) against the binding delete, and two
writers that upgrade a shared tenant lock, each end in one `40P01`,
interleaved step by step, while the same interleaving in the new order
commits both. S3c-3a and S3c-3b repeat it through the real request and
approve.

### The binding delete

A binding is deleted only when it is disabled and nothing references it
(ADR-008 item 3; public-api §7.1, the `/bindings` row: "no grant,
approval or audit-required record references it"). The database checks
the status (`0006`:210-213) and a grant's binding row by its foreign key
(`0004`:477-479); the rest is the service's (migrations
README:962-967, :1717-1719). The references, checked at the request
(step 6 above, after the tenant row) and again at the approve (**pick**):

- a grant's binding row (`service_grant_binding.binding_id`, the only
  column of `0002` to `0016` that names a binding);
- a policy snapshot (`policy_revision.selected_binding_id`, added by
  `0017`, whose foreign key also refuses the `DELETE`): a binding that
  has issued is disable-only (ADR-008, Context);
- an operation of the tenant that is neither consumed nor revoked, of
  kind `service_grant_create` whose plan's `allowed_binding_ids` holds
  the binding, or `service_grant_binding_add` whose plan's `binding_id`
  is it, read in `immutable_plan` by tenant and kind. An expired one
  counts too: the approve reads no clock before its write (D28), and a
  `trust_admin` may still cancel it;
- not a reference: the delete's own operation (its kind names no binding
  in a referencing member), a pending update or
  delete of the same binding (it adds no reference; its approve then
  finds no binding, `not_approvable`), and the binding's audit events,
  which name it as their object (its own history; **inferred**: counting
  them would forbid every delete, since its create event names it).

A reference is 409 `conflict` at the request and 409 `not_approvable` at
the approve, where the operation stays pending. The approve, and a delete
applied at once, lock the binding `FOR UPDATE` at the expected revision
before they read the references (a pending request reads them without a
lock, the approve deciding), so a request that
would add one (step 7 locks the binding `FOR SHARE`) waits for the
delete and then finds no binding, or the delete waits for it and then
reads its operation; a grant's binding row insert waits on its
foreign-key check alike. S3c-1 builds the check whole, the operation
part included (the kinds' names are fixed here), so S3c-3a adds no step
to it.

## Reads and paging

Every list takes `limit` (default 100, clamped to 1 to 500) and `after`,
answers `{"<plural>":[...],"next":...}` by ID byte-wise, disabled rows
included, and refuses another or a repeated parameter with 400. Two
`next` rules exist on the router: "the last ID when the page is full"
(operators, egress; `admin_http/operations.rs`:334-338) and "the last ID
only when a row follows", with a 1 MiB page budget (operations, trust
sources, keyset versions; #411). The second for every workload list
(OQ-WR-9, ruled by the lead, 2026-12-19), since services, grants,
bindings, assignments and actions carry unbounded `jsonb` or arrays; it
needs a budgeted page reader per table, as `list_trust_source_page`
(`registry/trust.rs`:974). The lists by resource server need registry
readers filtered by `resource_server_id` (missing item 4). A single read
answers the bare object; a query is ignored there, as on the served
single reads.

A read ignores the tenant's status: a disabled tenant's objects read, to
the roles of the route, as an enabled tenant's do, as the trust source
and keyset version reads answer them (public-api §7.1, the
`/trust-sources/{source}` and `/versions/{version}` rows), and a
disabled tenant is read by its own `GET` (OQ-WR-6). A write in a
disabled tenant follows the library's tenant rule: 409 `tenant_disabled`
unless it only narrows.

**The tenant read class (S10a-5, OQ-WR-6).** One lookup helper, a
`read_as` over a set of roles (`admin_http/operations.rs`:264 reads one
role in one scope), takes the roles each route allows: the tenant read
passes every tenant role of `{tenant}` (`trust_admin`, `client_admin`,
`provider_admin`, `auditor`) and instance `security_admin`; the tenant
egress read, a later follow-up, passes only the tenant's `trust_admin`
and `auditor` (public-api §7.1, the `/egress-allowlist` row of a
tenant). A binding counts on a disabled tenant too, as the source and
version reads count it (`authorize_operator` reads no tenant row,
`registry/operator.rs`:783-800). The tests take a role eligible for the
tenant's metadata alone, a `client_admin` of `{tenant}`: 200 on the
tenant read and 403 on a `trust_admin` read of the same tenant (S10a-5),
and 403 on the tenant egress read (its follow-up). **Built (S10a-5):**
the helper is `read_as_one_of`, which `read_as` now calls with one role;
the tenant read passes instance `security_admin` first, then the four
tenant roles of `{tenant}`. **Built (T11.2):** the tenant egress read
(`egress::list_tenant`) passes the tenant's `trust_admin`, then its
`auditor`; a `client_admin` of `{tenant}` and an instance
`security_admin` are 403 on it.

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
| S10-0 | contract and tasks edits: public-api rows for every path above, the list-set and single-object paths, the eight kinds in IR-052's and the approve rows, the tenant read class, the list-set bound; docs only | (docs) | this proposal ruled |
| S3c-0 | the lock order of the gated tenant writes ([The pending path](#the-pending-path), "Locks"): the README and `crate::admin` text, stating the whole order (every table of the pending and direct paths, with modes), the two-connection test | 150 | none |
| S3c-1 | the audited principal binding writes: create, update, disable, delete with its reference check ([The binding delete](#the-binding-delete)), and the registry's `delete_principal_binding`; the gate's steps with `SecondApproverRequired` as the grants have today | 800 | none |
| S3c-2 | the grant's list-set writes: binding and audience add (gated as S3c-1), removals (direct); the list-set bound of the four sets | 500 | none |
| S3c-2b | the `null` fallback for a stored too-deep `jsonb` member on the incident paths (the four short disables, the list removals' reads; the list additions stay strict): `Rendered<T>` readers, the trust sources' rule | 300 | S3c-2 |
| S3c-3a | the five grant kinds, their plans (the stored objects, `changed` and `prior`) and approval arms; the tenant re-read at the approve | 1,700 to 2,200 | S3c-0, S3c-2, S3c-2b |
| S3c-3b | the three binding kinds; at the latest here, the size check of an encoded operation and its answer against the 1 MiB caps before queuing ([What is gated, and why](#what-is-gated-and-why), the plan bound; tasks checklist item (1), a hard prerequisite) | 800 | S3c-1, S3c-3a |
| S10a-1 | resource servers: routes, objects, budgeted list | 450 | S10-0 |
| S10a-2 | audience tenant assignments, list by server | 450 | S10a-1 |
| S10a-3 | resource actions, list by server | 400 | S10a-1 |
| S10a-4 | checkers, their key and tenant set routes | 600 | S10a-1 |
| S10a-5 | tenants: list, read (the tenant read class), update | 600 | S10-0 |
| S10a-6 | tenant create, with the IR-034 generator (OQ-WR-2, ruled) | 250 | S10a-5 |
| S10a-7 | principals and services, the service audience routes | 900 | S10-0 |
| S10a-8 | bindings | 600 | S10-0, S3c-3b |
| S10a-9 | grants, their list-set routes | 900 | S10-0, S3c-3a (its tests seed bindings through the library, not S10a-8), the operation size check of tasks checklist item (1) (a hard prerequisite: S3c-3b at the latest) |

Service total about 9,350 non-test lines (library 4,200 with S3c-3a at
1,950, routes 5,150; the first draft's "8,500" was a sum error for
8,600, before S3c-0, the list-set bound and S3c-3a's re-estimate), and
S3c-2b's 300 on top.
S3c-1 and S3c-2 can merge in either order and before the kinds: they
apply with the toggle off, or with it on under `single_actor_mode` for a
`trust_admin` who also holds instance `security_admin`, which the M1a-1
journey and the A37 scenario need. A requester who holds only the
tenant's `trust_admin` still gets `SecondApproverRequired` under
`single_actor_mode` until the kinds land (`workload.rs`:1584-1589), and a
202 pending operation after: S3c-3a and S3c-3b replace that refusal with
the operation. S10a-1 to S10a-5 and S10a-7 depend on no library change;
S10a-6 adds the generator to `crate::ids` (as built: the kind
`IdKind::TenantSecretNamespace`, and `create_tenant` takes the namespace
from the request's generator, see OQ-WR-2).

**Operator CLI side** (`skyoauth-operator remote`, one family per PR as
S9b; each adds its routes to `operator/src/remote/route.rs`, its shape
checks to `reads.rs` and a `*_write.rs` module):

| PR | Family | Non-test | Depends on |
| --- | --- | --- | --- |
| S10b-1 | `remote resource-servers` list, get, create, update, disable | 900 | S10a-1 |
| S10b-2 | `remote tenant-assignments` | 900 | S10a-2 |
| S10b-3 | `remote actions` | 800 | S10a-3 |
| S10b-4 | `remote checkers`, with the key file input of 5d and `tenants add`, `remove`; the client's `DELETE` (below) | 1050 | S10a-4 |
| S10b-5 | `remote tenants` list, get, update, disable (create after S10a-6) | 700 | S10a-5 |
| S10b-6 | `remote principals` | 700 | S10a-7 |
| S10b-7 | `remote services`, with `audiences add`, `remove` | 1000 | S10a-7 |
| S10b-8 | `remote bindings`, the gated create, update, delete, and the approve's answer check for the three binding kinds (`decide.rs`) | 1300 | S10a-8 |
| S10b-9 | `remote grants` reads (built) | 500 | S10a-9 |
| S10b-10 | `remote grants` writes, the list-set subcommands, and the approve's answer check for the five grant kinds (`decide.rs`) (built) | 1100 | S10b-9 |

CLI total about 8,950 non-test lines. S10b-10 as built: `remote grants
create`, `update`, `disable` and `delete`, and the list-set subcommands
`remote grants bindings add` and `remove` (`--binding`) and `remote
grants audiences add` and `remove` (`--resource-server`), each over one
connection (`operator/src/remote/grant_write.rs`); the service has no
short enable, so none is built. `--expected-revision` is required from 1
by every write but a create, the disable included (the service checks it
there too); `--acknowledge-widening` is taken by a create, an update, a
delete and an addition only. An approve of a grant kind checks its answer
against the operation's plan, as the binding kinds' (`GRANT_KINDS`,
`GrantPlan`), and a decision on one needs `--tenant`
(`Mismatch::TenantScope`).

**The client's `DELETE`.** The client has no `DELETE` today: its
`Method` is `Get`, `Post` and `Patch` (`operator/src/remote/http.rs`:108,
`#[non_exhaustive]`), and only `Post` and `Patch` carry a body. The
first family with a `DELETE` route (S10b-4, `checkers tenants remove`)
adds `Method::Delete` with a JSON body (OQ-WR-8), sent and answered as a
`PATCH` is (the write class, `Connection: close`, the 1 MiB 2xx cap).

**Migrations.** None expected (**inferred**): operation kinds are free
text (`0005_operator.sql`:270-274), as the egress kinds needed none
(`service/migrations/README.md`:3614-3624); the audit actions exist; the
binding delete guard exists (`0006`:210-213) and a grant's binding row
references the binding (`0004_trust_binding_grant.sql`:479), so a listed
binding cannot be deleted; `tenant.secret_namespace` is already `UNIQUE`,
non-empty and at most 255 bytes (`0002`:76, `0003`:71-72). S10a-6 added
no check of the ruled form (OQ-WR-2): the column stays opaque, as IR-034
has it. If a slice finds a schema need, it is amended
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
| resource-servers, tenant-assignments, actions | applied only | as S9b | as S9b; a list-set member value outside the path-value allowlist | `--body` as S9b | also any 202: these writes are never pending (`ReadFailure::NeverPending`, `source_write.rs`:58-60) | as S9b |
| services | applied only | as S9b | as S9b; an audience (`--resource-server`) outside the path-value allowlist | `--body` as S9b | any 202; any 2xx to a body the service or its database refuses (the library still sends one, and its lost answer asks for the body to be checked) | as S9b |
| tenants | applied only | as S9b | as S9b, an empty `--name` included, as every empty value (`create` was a usage error until S10a-6 served `POST /admin/v1/tenants`; S10b-5 builds it) | no `--body`: the body is built from `--name` and `--status`, one over 64 KiB is exit 3, nothing sent; so is a create's or a disabling update's `--name` that the widest update (`disabled`, at revision 2^63 - 1) could not carry within 64 KiB, since such a tenant could never be enabled again (the review of #505) | any 202 | as S9b |
| principals | applied only | as S9b | as S9b, and a `--name` the column never stores (empty, over 2048 bytes, or holding a control character: `principal_name_octet_length_check`, `principal_name_no_control_check`), its value never echoed | no `--body` (S10b-6, as tenants: the route rows give two scalar members): the body is built from `--name` and `--status`; every name the column stores leaves the widest update (`disabled`, at revision 2^63 - 1) within 64 KiB, so no guard of a tenant's kind is needed and the body bound is never reached from the command line | any 202; any 2xx to a name the column never stores (the library still sends one) | as S9b |
| checkers | applied only | also the service's 400 `invalid_request` for a key it refuses after the authorization (`canonical_public_identity`, or an algorithm the signature algorithm policy refuses), as enroll: the client sends it, refusing no algorithm itself | as 5d | the key file, as enroll's: a file, PEM or `SubjectPublicKeyInfo` outline problem, nothing sent | any 202 | as S9b |
| bindings (S10b-8, built) | applied or pending | also `not_approvable` after an approve of their kinds | `--expected-revision` 0 on an update, disable or delete, as `ExpectedRevision::is_stored`; `--acknowledge-widening` on a disable | `--body` as S9b | a 202 to a disable or to the short disable; any 2xx to an unacknowledged create or delete, or to an unacknowledged update to `enabled`; a 202 to any other unacknowledged update; any 2xx to a body the service or its database refuses (the library still sends one, and its lost answer asks for the body to be checked) | as S9b |
| grants (S10b-10, built) | applied or pending | also `not_approvable` after an approve of their kinds | `--expected-revision` 0 on an update, disable, delete or list-set write, as `ExpectedRevision::is_stored`; `--acknowledge-widening` on a disable or a removal | `--body` as S9b | a 202 to a direct write (a disable, a list removal, a dormant impersonation grant create); any 2xx to an unacknowledged gated write, but the 201 to a dormant impersonation grant create (mode `impersonation`, `disabled`, `requires_reapproval`, which the client reads in its own body), which the service applies at once, flag or not (`workload.rs`:1605-1606), and which is exit 0 | as S9b |

The checker row follows the enroll key rules of S9b PR 5d
([remote client](operator-cli-remote.md), "S9b PR 5d, enrollment and
credential add, as built"): the client checks the file and the DER's
outline only (exit 3), and the service's key checks, its algorithm policy
included, run after the authorization, so their refusal is an ordinary
400 (exit 1, no hint). A delete's answer is the object at
`--expected-revision`, not its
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
| S3c-0 | the two-connection test of [The pending path](#the-pending-path), "Locks", beside the README's lock tests | none |
| S3c-1 | `service/tests/admin_principal_binding.rs` (new): every writer's authorization, tenant rule, revision, audit event, gate modes (a single-actor `trust_admin` without instance `security_admin`: `SecondApproverRequired`), delete guard, foreign key and each reference of the delete | A37 (a predicate removal through the audited write), A29 (crossed references), A48 |
| S3c-2 | `service/tests/admin_grant_list_set.rs` (new): add and remove, the last binding at commit, the `0010` assignment rule, an impersonation grant's sets, the list-set bound, the gate modes | A25, A43, A48 |
| S3c-3a, S3c-3b | `operation/mod.rs` unit (kinds, `ALL`, `requester_role`); each plan module's shape tests (a `resource_constraints` holding a fraction is stored as text and digests); `service/tests/grant_approval.rs` and `binding_approval.rs` (new): pending, approve, stale plans, a plan's stored object moved (`not_approvable`) or unequal at its revision (`PlanIntegrity`), tenant disabled at approve, self-approval, cancel, reject; for the binding delete, a reference that appears between the request and the approve (a pending `service_grant_binding_add` naming the binding, requested after the delete: the approve is 409 `not_approvable` and the operation stays pending; once that addition is cancelled the approve applies), and the delete's own operation never counted; the two-connection test of S3c-0 through the real request and approve; `service/tests/grant_list_set_approval.rs` (new, with the two list-addition kinds): the same for `service_grant_binding_add` and `service_grant_audience_add`, the request's refusals in the direct write's order, the tenant-first lock order at the request and the approve, and the operation and answer size bound at the request | A48 |
| S10a-* | `service/tests/admin_http_<family>.rs` (new, one per family, as `admin_http_egress.rs`): every status of the tables above, the parent check, the page rule; `admin_http/error.rs` unit for new `ApprovalError` arms; `service/tests/admin_http_write_timeouts.rs` and `admin_http_writes.rs`, whose route lists are checked against `ADMIN_WRITE_ROUTES` | A22 (the refusals of every new route), A49 (cross-tenant reads), A48 (the chain over the wire) |
| S10b-* | `operator/src/remote/*/tests.rs`, `operator/tests/remote/*` and `operator/tests/cli/remote_<family>*.rs`, as S9b | A22, A48 with the built binary |

**Protected paths the TEST session changes** (the coding side never
edits them):

| Path | Slices | Change |
| --- | --- | --- |
| `service/tests/ungated_writes_private.rs` | S3c-1, S3c-2, S3c-3a, S3c-3b | the caller inventory: `create_principal_binding`, `update_principal_binding`, the new `delete_principal_binding` and the four grant list writers gain `crate::admin::workload` callers (:212-247), and the apply functions the approval shares |
| `tests/security/grant_fixture.rs`, `selection_fixture.rs`, `a37.rs`, `a29.rs` | S3c-1, S3c-3a | fixtures that use the bare binding writers may move to the audited ones; any that expect `SecondApproverRequired` move to a pending result (the egress fixture's precedent) |
| `tests/demo/m1a_1.rs`, `m1a_2.rs`, `m1a_3.rs` and their goldens `tests/demo/golden/m1a/m1a-1.jsonl` to `m1a-3.jsonl` | S3c-3a | S3c-3a changes `admin::create_service_grant`'s return to the gated result (`Gated`, as `create_egress_entry`'s, `admin/egress.rs`:224), which the three journeys call (`m1a_1.rs`:882); a golden changes only if a step's printed text does |
| `tests/security/a22_tls_write_refusals.rs` | every S10a PR with a write | a `case_of` arm per new route (:395-440) and the class count (:866), since it iterates `ADMIN_WRITE_ROUTES` and panics on a route it has no write for |
| `tests/security/a22_wire.rs`, `a49_wire.rs` | every S10a PR | the route tables they iterate (:1540-1544 in A22) and the new read tables |
| `tests/security/a48.rs`, `a48_tls.rs` | S3c-3a, S10a-9 (not in its PR: a TEST follow-up, tasks), S10b-10 | the gated grant and binding chain, library and wire |
| `tests/conformance/fixtures/_wire/errors.v1.json` | S3c-3a | the `not_approvable` text names the new kinds (as #313 and #378 did for theirs) |
| `tests/conformance/scenarios.toml` | each slice with scenario tests | the stages' `tests` lists (A22, A25, A29, A37, A43, A48, A49); then `node scripts/ci/gen-conformance-registry.mjs --check` |
| `docs/testing/conformance-layout.md` | S10a-1, S10a-9 (not in its PR: a TEST follow-up, tasks) | the A22 and A48 stage text for the served workload routes |
| `tests/harness/admin_tls.rs` | S10b-* | only if a family needs a seeded object kind the harness lacks (**not verified**) |
| `scripts/ci/*.mjs` | none | no new scan is needed (**inferred**) |

## Open questions

Each: the question, the options, the recommendation, who rules, and the
ruling where there is one.

- **OQ-WR-1. R1's kind shape.** R1 is decided (the user, 2026-12-04,
  option 1, quoted above): the audience add is gated. Open: (a) a kind
  of its own, `service_grant_audience_add`, and likewise
  `service_grant_binding_add`; (b) both as `service_grant_update` with a
  plan variant. **Recommendation: (a)**: a kind names one effect and one
  plan shape, the approver sees what is added, and the operator CLI
  checks the approve's answer per kind. **Lead.** **Ruled (lead,
  2026-12-19): (a)**, separate kinds, given that their plans carry the
  stored objects the approver cannot read otherwise, and an update's
  `changed` and `prior` (see "Plans" under
  [What is gated](#what-is-gated-and-why)); no read class is added for
  the approver.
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
  **Ruled (lead, 2026-12-19): (b)**, a DNS-1123 label: a lowercase
  prefix, `-`, and 26 Crockford characters. S10a-6 adds the generator
  and serves `POST /admin/v1/tenants`; the prefix is named there.
  **Prefix (lead, 2026-12-24, S10a-6): `tns`.** A value is `tns-` and
  26 lowercase Crockford base32 characters of 128 random bits, 30
  characters in all, drawn from the same random source as the IDs
  (`IdKind::TenantSecretNamespace` in `crate::ids`); IR-034 names it.
- **OQ-WR-3. OQ-API-15: does the second approver use the tenant approve
  endpoint?** OQ-API-15 asks it of API-148 and API-155 (M1b provider plan
  commits and links) only; it does not cover the workload kinds. Options:
  (a) the grant and binding kinds use the served
  `POST /admin/v1/tenants/{tenant}/operations/{operation}/approve`, with
  an instance `security_admin` approver (IR-054), as the trust source and
  keyset kinds do; (b) a route of their own. **Recommendation: (a)**, and
  OQ-API-15 stays open for T13.9, not blocking this chain. **Lead**
  (OQ-API-15 itself stays with its owners before M1b). **Ruled (lead,
  2026-12-19): (a)**; this question is closed.
- **OQ-WR-4. Is the audited binding writer built in slice 1?**
  Options: (a) yes, S3c-1 first; (b) after the open-group routes; (c)
  with the binding kinds in one PR. **Recommendation: (a)**: a grant
  create needs a binding (`workload.rs`:253-256), the M1a-1 and M1a-2
  journeys and A37 used the bare writer when this was asked
  ([demo walk-throughs](demo-walkthroughs.md), M1a-1 row), and it
  depends on nothing; the instance routes S10a-1 to S10a-5 proceed in
  parallel. **Lead.** **Ruled (lead, 2026-12-19): (a)**, yes.
- **OQ-WR-5. Slice names.** The tasks name S3c, S10a and S10b and
  define none. Options: (a) keep every merged slice's name and define the
  three as above; (b) renumber the whole workload chain. **Recommendation:
  (a)**: S3a, S3b, S4, S5, S7, S8 and S9 name merged work in PR titles and
  documents. **Lead.** **Ruled (lead, 2026-12-19): (a)**: the merged
  names stay, and S3c, S10a and S10b are defined as in
  [Slice names](#slice-names); the tasks call them proposed until this
  proposal merges.
- **OQ-WR-6. The tenant read class.** `GET /admin/v1/tenants/{tenant}`
  is for "every tenant role that can read the tenant, and instance
  `security_admin`" (public-api); no such class exists (the tenant-scope
  egress read waits for the same, tasks:1085). Options: (a) a class of
  any enabled binding of `{tenant}` on an enabled tenant, or an instance
  `security_admin`, a binding on a disabled tenant not counting (the
  instance-identity rule, tasks:1037); (b) the same, a disabled tenant's
  roles counting. **Recommendation: (a)**, in S10a-5, reused for the
  tenant egress read. **Lead.** **Ruled (lead, 2026-12-19): (b)**: every
  tenant role of `{tenant}`, whatever the tenant's status (as the trust
  source and keyset version reads count it), and instance
  `security_admin`. The tenant egress read keeps its own class, the
  tenant's `trust_admin` or `auditor` (public-api §7.1); the two share
  one lookup helper, each route passing its roles
  ([Reads and paging](#reads-and-paging)).
- **OQ-WR-7. List sets as sub-resources.** Options: (a) `POST` and
  `DELETE` of one member under the parent (the tables above), each one
  library call and one revision; (b) the members in the parent's full
  `PATCH`, the server applying the difference (several revisions, or a
  new writer). **Recommendation: (a)**, as the library writes one member
  per call. **Lead** (a contract edit, S10-0). **Ruled (lead,
  2026-12-19): (a).**
- **OQ-WR-8. A `DELETE` with a body.** The contract lists `DELETE` for
  bindings and grants, and API-160 puts `expected_revision` in the body.
  Options: (a) `DELETE` with a JSON body through `AdminWrite`; (b) `POST
  .../{id}/delete`. **Recommendation: (a)**, as the rows name the method.
  **Lead.** **Ruled (lead, 2026-12-19): (a)**, a `DELETE` with a JSON
  body (the client's `Method::Delete`, S10b-4).
- **OQ-WR-9. The `next` rule of the workload lists.** Options: (a) a row
  follows, 1 MiB budget, for all; (b) full page for all; (c) by table.
  **Recommendation: (a)**, one rule the client already handles. **Lead.**
  **Ruled (lead, 2026-12-19): (a).**
- **OQ-WR-10. The open group's residual.** While the toggle is on, a
  service identity, assignment, checker or action write and a principal,
  tenant or resource server enable take effect without a second approver
  (D3, "revisit before M1b"). Serving them makes the residual reachable
  over the wire. Options: (a) serve them as ruled; (b) gate them first.
  **Recommendation: (a)**, recorded in the S10a PRs. **User** (D3 is the
  user's). **Put to the user** (through the lead, 2026-12-19): the
  lead's position is (a), which confirms D3 as the user already decided
  it (2026-11-27; tasks:1092); the S10a PRs record the residual.
  **Decided** (the owner, 2026-12-27): (a), no second approver.
- **OQ-WR-11. The exit code of a pending write.** Still the lead's
  interim, 0 with `result: pending, not applied` (remote client, open
  question 4); the grant and binding families add pending writes.
  **Recommendation:** keep it. **User.** **Put to the user** (through
  the lead, 2026-12-19): the interim exit 0 stays for these families,
  tied to S9b's own question of the pending exit code
  ([remote client](operator-cli-remote.md#open-questions), open question
  4): one answer for every family.
  **Decided** (the owner, 2026-12-27): exit 0, for now.
- **OQ-WR-12. A short disable for the workload objects.** API-157 allows
  one short `PATCH`, the trust source's
  `{"status":"disabled","expected_revision":n}` (incident response, lead
  ruling 2026-12-11); "No other `PATCH` has a short form". Every workload
  object has a status-only `disable_*` writer. Options: (a) extend the
  exception to each; (b) full replace only. **Recommendation: (a)** for
  grants, bindings, services, principals and checkers (the narrowings an
  incident needs), never gated and not tenant-checked, as the writers
  already are. **Lead.** **Ruled (lead, 2026-12-19): (a)**, with a wider
  scope: grants, bindings, services, principals, resource servers and
  assignments; tenants and checkers optional (their slice decides). Each
  short form is the trust source's body, `status` `disabled` and
  `expected_revision` only, through the object's `disable_*` writer;
  S10-0 adds them to API-157's exception. **Decided for checkers (S10a-4,
  confirmed by the lead):** no short form; the full body with a null key is
  already minimal. **Decided for tenants (S10a-5, confirmed by the
  lead):** the short form, through
  `disable_tenant` (the full body must name the stored name, so a disable
  would otherwise need the tenant read first). **Built for principals
  and services (S10a-7):** the short form on both `PATCH` routes,
  through `disable_principal` and `disable_service_identity`. **Built for
  bindings (S10a-8):** the short form on the binding `PATCH`, through
  `disable_principal_binding`.

## Not verified

- No code was run. The sizes are estimates from the calibration PRs' file
  lists, whose non-test count includes inline unit tests and doc
  comments.
- That no migration is needed is inferred from the schema and the egress
  precedent; the lock order reconciliation of S3c-0 may show otherwise.
- That the tenant-first order of S3c-0 is free of deadlock is inferred
  from the orders the writers take today; S3c-0's two-connection test is
  the check, and a `40P01` it finds is the retryable 503, not a wrong
  answer. As built, the test runs raw statements with binding rows only:
  the keyset and source rows, the policy row's exception and the real
  request and approve (S3c-3a, S3c-3b) remain inferred.
- That every refusal maps to one of the eleven existing codes is inferred
  from the library's error variants; a new `ApprovalError` arm per family
  is expected and maps by the classes of `admin_http/mod.rs`:1022-1040.
- The protected-path line numbers are those of `c89c8dd` and move with
  the files.
- PRs #444 and #445 (remote client hardening) were open, not merged, when
  this was written.
