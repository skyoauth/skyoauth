# Proposal: egress allowlist writes as gated operation kinds

Status: Ruled (lead ruling on the owner's recommendations, 2026-12-13): an
egress allowlist entry create and enable are gated operation kinds; a
disable stays ungated, and so would a delete, which does not exist. This
document is the design note for that ruling and the contract edit that
records it; no code and no test has changed. Every other choice below is a
proposal pick for the lead's review (E1 to E9 under "Decisions"), changeable
by ordinary review; "(inferred)" marks a point where the spec is silent.
It builds on the second-approver flow
([second-approver-gated-writes.md](second-approver-gated-writes.md), "the
flow" below, with its D and Q numbers) and on the operator kinds of S5c,
whose shape it copies.

## Problem

**Today's behaviour.** The instance egress allowlist has three audited
writes in `service/src/admin/egress.rs` (S2a): `create_egress_entry`
(`:111-151`), `enable_egress_entry` (`:181-215`) and
`disable_egress_entry` (`:217-244`). A create, enabled or disabled, and an
enable are widening (IR-052, IR-152; `egress.rs:14-17`; the module docs,
`service/src/admin/mod.rs:358-387`), so they take the flow's request steps 3
and 4 after the authorization: `acknowledge_widening`, then the
`instance_security_policy` row `FOR SHARE` and the mode
(`widening_outcome`, `admin/mod.rs:863-886`). The mode `Apply` writes the
entry with outcome `success_widening` (toggle off) or `success_single_actor`
(toggle on and `single_actor_mode` on). The mode `Pending` has nowhere to
go: no operation kind exists for an egress write (`OperationKind`,
`service/src/operation/mod.rs:401-429`, has the toggle, two keyset kinds,
two trust source kinds and four operator kinds), so `widening_outcome` maps
it to `AdminWriteError::SecondApproverRequired` (`admin/mod.rs:727-733`,
`:884`): nothing written, no ID taken. The wire maps that refusal to 409
`conflict` (`service/src/admin_http/error.rs:323-327`; the table at
`admin_http/mod.rs:878`), though no egress route is served yet
(`admin_http/mod.rs:80-82`). A disable passes no gate step and applies with
outcome `success` (`egress.rs:217-223`).

So, with `widening_second_approver` on and `single_actor_mode` off, no
operator can add or re-enable an entry at all: the only ways out are
turning the toggle off (itself a gated write, IR-052) or a deployment
change to `single_actor_mode` (IR-053). This was found while building the
M1a-4 demo journey (the tasks row "Egress allowlist writes under the gate",
tasks §13), whose setup therefore creates its entries with the toggle off.

**Why it matters for A05.** A trust source write checks its
`discovery_url` and `token_review_endpoint` against an enabled entry of the
matching purpose, `FOR SHARE`, at the request (pending or not) and again at
the approval (`check_egress`, `service/src/trust/source.rs:1057-1082`; the
pending branch runs it before the operation is inserted, `:1437-1455`); a
missing or disabled entry is `SourceWriteError::EgressNotAllowed`. The
M1a-4 journey shows a pending source's approval refused that way once its
entry is disabled. Under the gate, that entry can then never be enabled
again.

**What the spec already fixes.** IR-052 lists "adding or re-enabling an
`EgressAllowlistEntry` (IR-152)" among the writes that "MUST NOT take
effect until an `approve` operation (IR-054) by a distinct `security_admin`
applies it" (`docs/contracts/identity-registry.md:537-546`); IR-152 repeats
it (`:1089-1091`), as do the public-api row of `/admin/v1/egress-allowlist`
(`docs/contracts/public-api.md:452`), the tasks §2 matrix row (tasks:152)
and the D3 widening rule ("egress entry add or re-enable", tasks §13). The
contracts name no operation kind for it, so the code fails closed instead.

**The ruling** (lead, 2026-12-13, on the owner's recommendations): egress
create and enable MUST be gated operation kinds, because an enabled entry
is what lets a pending trust source be approved, and a second approver who
approves a source while the reach it relies on was widened by one operator
alone approves that widening blind. Disable and delete stay ungated,
because they narrow.

## Proposal

### 1. Which writes are gated

| Write                                                                             | Gated while `widening_second_approver` is on | Kind                            |
| --------------------------------------------------------------------------------- | -------------------------------------------- | ------------------------------- |
| `create_egress_entry`, enabled or disabled                                        | yes                                          | `egress_allowlist_entry_create` |
| `enable_egress_entry`, a re-enable and an enable of an already enabled entry      | yes                                          | `egress_allowlist_entry_enable` |
| `disable_egress_entry`                                                            | no (IR-152: "disabling is not widening")     | none                            |
| a delete                                                                          | none exists (IR-152; `0002`'s `egress_allowlist_entry_no_delete`); were one added, it narrows and is ungated | none |

A disabled create stays gated, as today and as a disabled keyset or source
create is (Q3 of the flow; IR-052 says "adding"). The mode table of the flow
(section 1) is unchanged: toggle off, applied with `success_widening`;
toggle on and `single_actor_mode` on, applied with `success_single_actor`
(the requester always holds instance `security_admin`, Q4); otherwise,
newly, a pending operation instead of `SecondApproverRequired`.

### 2. The kinds and their names

The existing kinds are the target's resource name and the verb, as the
write's audit action spells them: `trust_keyset_version_create` for
`trust_keyset_version.create`, `trust_source_update` for
`trust_source.update`, `instance_security_policy_update` for
`instance_security_policy.update`. The egress writes' actions are
`egress_allowlist_entry.create` and `egress_allowlist_entry.enable`
(`egress.rs:38-44`; IR-059), so the kinds are (E1):

- `egress_allowlist_entry_create`, variant
  `OperationKind::EgressAllowlistEntryCreate`;
- `egress_allowlist_entry_enable`, variant
  `OperationKind::EgressAllowlistEntryEnable`.

The tasks row's shorthand, `egress_allowlist_create`, drops `_entry`; the
full form keeps the one naming rule and is the `egress_allowlist_entry_*`
that the module docs already reserve (`admin/mod.rs:381`).

### 3. The plans

A pending egress write is one `administrative_operation` row, as every
kind's (the flow, section 2): `tenant_id` `NULL` (the entry is in no
tenant), the requester as `actor_id`, the request digest, the expiry of 24
hours (D5), outcome `pending`, and the `administrative_operation.create`
event as `audit_id`. The digest is the existing envelope
(`service/src/operation/digest.rs`; the flow, section 2, "The digest") with
`tenant_id` `null`; it is a column computed over the plan, never a plan
member, and needs no change. Every plan holds `requester_credential_id`
(D21) and, besides it (E2):

| Kind                            | Plan members                                                         | `expected_revision`                                                         |
| ------------------------------- | -------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `egress_allowlist_entry_create` | `entry_id`, `purpose`, `exact_destination`, `status`                 | 0 (a create; `service/migrations/README.md:1400`)                           |
| `egress_allowlist_entry_enable` | `entry_id` and the stored `purpose`, `exact_destination` and `status` | the entry's revision, which the request checks against the stored row     |

- `entry_id` is generated at the request (`IdKind::EgressEntry`) and stored,
  as an operator kind stores the IDs of the rows it creates
  (`service/src/admin/operator.rs:66-90`): the approval writes exactly the
  plan, and the approver reads the ID the entry will have.
- `purpose` is the stored name (`oidc_discovery`, `jwks` or
  `token_review`); `exact_destination` the exact URL text, at most 2048
  bytes (`MAX_DESTINATION_BYTES`, `egress.rs:46-49`).
- A create's `status` is the requested one (`enabled` or `disabled`). An
  enable's `status` is the entry's status as the request read it, so the
  approver can tell a re-enable from an enable of an enabled entry; the
  status written is always `enabled`, which the kind says. The enable's
  `purpose` and `exact_destination` are read at the request for the same
  reason a keyset enable's plan holds the stored fingerprint: the approver
  sees which destination becomes reachable without another read.
- Every member is a bounded string, so the `jsonb` column returns the plan
  member for member and the digest recomputes exactly (the flow, section 2).
  A stored plan of another shape, or past a bound, is
  `ApprovalError::PlanIntegrity` at the approve. Whether the destination
  passes `is_valid_destination` is the approve's check, the direct write's,
  so a refusal is the same typed error (as an operator plan's key is
  checked, `service/src/operation/operator_plan.rs:47-52`).
- No member is a secret: a destination is already stored in the entry row
  and served to every tenant's `trust_admin` and `auditor` by the read-only
  tenant view (IR-152), so a plan exposes nothing new to the instance
  `security_admin` who reads it.

### 4. Who requests and who approves

- **Requester.** An instance `security_admin`, the role the direct write
  authorizes today (`security_admin(transaction, request)`, `egress.rs:133`
  and `:201`) and the one the contracts name: the egress-destination
  allowlist is instance authority (identity-registry §1, the authority
  table, and §5.2, the role table's `security_admin` row; IR-152, "owned by
  instance `security_admin`"; public-api `/admin/v1/egress-allowlist`;
  design §7.2). The operation is an instance operation, `tenant_id` `NULL`:
  `OperationKind::requester_role` (`operation/mod.rs:465-505`) returns
  `(OperatorScope::Instance, AdminRole::SecurityAdmin)` for both kinds with
  no tenant and `None` with one, as for the toggle and the operator kinds.
- **Approver.** A distinct instance `security_admin` (IR-054), never the
  requester: the generic approve refuses the requester with
  `SelfApproval`, also when one operator holds every role. A `trust_admin`
  cannot approve (`Unauthorized`), cannot read the operation (the
  operation reads find an instance operation only on the instance path,
  `service/src/operation/read.rs:65-83`) and learns of the entry only once
  it is applied, through the tenant view.
- **Paths.** The instance operation routes:
  `/admin/v1/operations/{operation}` (read),
  `/admin/v1/operations/{operation}/approve`, `/cancel` and `/reject`; on a
  tenant path the operation is `NotFound`.
- **`single_actor_mode`.** The requester always holds instance
  `security_admin`, so with the toggle on and `single_actor_mode` on the
  write applies at once with `success_single_actor` and no operation is
  created, exactly as today.

### 5. The request

Both writes keep their savepoint, their isolation check and their order;
only the `Pending` branch is new. They return `Gated<Audited<EgressAllowlistEntry>>`,
as the gated operator writes do (`operator.rs:906-911`, `:953-959`), in
place of `Audited<EgressAllowlistEntry>` (E3). A disable keeps its
signature.

**Create.** (1) The requester's operator rows `FOR SHARE`; (2)
`acknowledge_widening` (`WideningNotAcknowledged`), the policy row
`FOR SHARE` (`PolicyUnavailable`) and the mode (`widening_mode`,
`admin/mod.rs:888-902`, which the operator writes already use); (3) the
destination rule (`InvalidDestination`), before any ID; (4a) applied: as
today; (4b) pending: `entry_id` from the generator, then the operation's
ID and its event's ID, in that order (the operator writes' order,
`request_pending`, `operator.rs:404-433`), then `insert_pending`
(`service/src/operation/toggle.rs:124-192`): the audit head, the event,
the operation. No registry write. The request does not read the
`(purpose, exact_destination)` unique key (E4): a pair that exists already,
or is created before the approval, is the approval's `AlreadyExists`, as
the operator kinds leave a taken key to the approval (public-api, the
instance approve row).

**Enable.** (1) and (2) as for a create; (3) pending only: the stored entry
read without a lock (`get_egress_allowlist_entry`,
`service/src/persistence/registry/instance.rs:60`): missing is `NotFound`,
another revision `StaleRevision`, and a stored destination that fails the
rule `InvalidStoredDestination`, so the request runs every check the direct
write runs (D7) and an approver never reviews an enable the service would
refuse as it stands; (4) the plan from that row, then the IDs and
`insert_pending` as for a create, with the request's `expected_revision`.
The applied branch is today's compare-and-set.

**Locks.** The operator rows `FOR SHARE`, the policy row `FOR SHARE`, then
the audit head: the request writes no `egress_allowlist_entry` row and locks
none, and locks no `trust_source` row, as `admin/mod.rs:499-503` requires of
an egress write that creates an operation.

### 6. The approval

The generic steps are unchanged (`operation/mod.rs:113-216`;
`service/src/operation/approval.rs:586-792`): the approver's lookup, the
scope, self-approval and the kind without a lock; both operators' rows
`FOR SHARE` (the requester's submitting credential, identity and instance
`security_admin` binding still active, else `RequesterNotAuthorized`); the
operation row `FOR NO KEY UPDATE` (consumed, revoked, the echo, the
recomputed digest, the plan equal to the prepared one); then step 5, the
kind's own; the one clock sample and expiry (D28); the approve event, the
`approve` operation, the domain event (the requester as actor, outcome
`success`) and the consume. The approval reuses the existing plan parsing
(`approval.rs:450-472`) and the locked comparison of the stored plan with
the parsed one (`approval.rs:662-667`); an egress plan has no key material
or payload, so the kinds skip the key-material preparation that the keyset
kinds do.

Step 5 of the egress kinds (E5):

- **No tenant row.** The operation is in no tenant, so the ruling that a
  disabled tenant refuses an approval (tasks §13, "Tenant status at the
  approve", 2026-12-11) has nothing to read; no tenant row is locked.
- **No policy row.** As for a trust kind, the approval reads neither the
  toggle (an approval stays valid if the toggle went off meanwhile, the
  flow, section 3) nor the signature algorithm policy (an entry has no key).
- **Create:** the destination rule again (pure; only a plan written outside
  the service fails it, `InvalidDestination`), then the insert of the
  plan's `entry_id`, `purpose`, `exact_destination` and `status`
  (`registry::create_egress_allowlist_entry`), where the `0002` checks and
  the unique key run: a pair that exists is `AlreadyExists` naming
  `egress_allowlist_entry_purpose_exact_destination_key`, and a taken ID
  `AlreadyExists` too. The event is `egress_allowlist_entry.create`,
  revisions none and 1.
- **Enable:** the entry row `FOR NO KEY UPDATE` at the operation's
  `expected_revision`, after the operation row: `egress_allowlist_entry` is
  a `0002` table, which the `0005` order puts after
  `administrative_operation` (migrations README, "order the locks of a
  write that creates an operation", `service/migrations/README.md:1508-1521`;
  a role binding enable locks its binding first only because
  `admin_role_binding` is a `0005` table that comes before it). A missing
  entry is `NotFound`, another revision `StaleRevision`: the stale-plan
  refusal. Then its `purpose`, `exact_destination` and `status` must be the
  plan's (`PlanIntegrity` otherwise, inferred: the first two are immutable,
  `0002`'s `egress_allowlist_entry_immutable`, and the revision pins the
  third), the destination rule again (`InvalidStoredDestination`), and the
  compare-and-set to `enabled` (`registry::update_egress_allowlist_entry`).
  The event is `egress_allowlist_entry.enable`, revisions the expected one
  and the next.
- **Refusals.** Each is the direct write's `AdminWriteError` inside a new
  `ApprovalError::Egress` (E6); the savepoint rolls back, nothing is
  written, and the operation stays pending until it is cancelled, rejected
  or expires (D14). On the wire (when the routes are served) the refusals
  by the stored state, `StaleRevision`, `AlreadyExists` and `NotFound`, are
  409 `not_approvable`, as for the operator kinds (S5d), since the approver
  can fix none of them; a `Retry` stays 503 `auth_unavailable`.
- No last-`security_admin` check (neither write narrows) and no
  affected-source listing: the event lists only the entry, as the direct
  write's does until the IR-152 source list lands (`admin/mod.rs:550-558`).

Cancel and reject are the generic instance ones (the requester cancels,
another instance `security_admin` rejects); expiry is derived (D22). None
reads the entry.

### 7. Interactions

**A05 (trust sources).** A source's request and its approval both require
an enabled entry under `FOR SHARE`; an egress approval writes the entry
under `FOR NO KEY UPDATE`; an ungated disable applies at once. So the
approvals must come in dependency order. Every outcome below follows the
COMMITTED state of the entry for the destination pair, never a pending
request: a pending create or enable changes nothing a source reads until it
is approved.

| Case                                                                                                                         | Committed entry state                                  | What happens                                                                                                                                                                                                                                                                       |
| ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An entry create is pending; a `trust_admin` requests a source on its destination                                             | no entry for the pair                                  | The source request is refused at once, `EgressNotAllowed`; nothing goes pending. The entry's approval comes first, then the source is requested.                                                                                                                                   |
| The same, but a create for a pair that already has a committed entry is pending (a duplicate request, E4)                    | an enabled entry for the pair                          | The pending create changes nothing for sources: the committed enabled entry governs, so the source request is accepted. The duplicate's approval is `AlreadyExists` (open question 3) and it stays pending.                                                                       |
| The same duplicate create is pending                                                                                         | a disabled entry for the pair                          | The source request is refused, `EgressNotAllowed`: the committed entry is disabled, and the pending create cannot enable it (its approval is `AlreadyExists`). Only an enable of that entry makes the destination available.                                                        |
| A create of a disabled entry is approved                                                                                     | no entry for the pair before the approval              | The entry exists after the approval but is disabled, so the destination stays unavailable to sources; sources are refused until an enable is approved. Only an enabled create or an approved enable opens the destination.                                                        |
| An entry is disabled and its enable is pending; a source is requested on it                                                  | the entry, disabled                                    | The same: refused at the request until the enable is approved.                                                                                                                                                                                                                     |
| A source is pending (its entry was enabled at the request); the entry is then disabled (ungated) and its re-enable requested | the entry, disabled (the enable is pending)            | The source's approval is refused, `ApprovalError::Source(EgressNotAllowed)`, and stays pending (the M1a-4 case); once the enable is approved, the same source operation can be approved, if it has not expired (24 hours from its own request) and its target has not moved.          |
| A source update that leaves both destinations unchanged, whatever any entry request is pending                               | any (no entry is read)                                 | Not refused for a missing or disabled entry, as IR-152 keeps: only a write that changes `discovery_url` or `token_review_endpoint` needs an enabled entry. Pending egress operations do not change this.                                                                          |
| Both are pending and the approver approves the source first                                                                  | the entry, disabled                                    | Refused as above, nothing written; approving the enable and then the source applies both. One approver may approve both if it is neither requester; each approval is a separate review.                                                                                          |
| An entry disable runs while an enable's approval holds the entry                                                             | the entry, enabled or disabled, at the request         | They serialize on the entry row. Disable first: the approval is `StaleRevision` and can never apply (cancel or let it expire). Approval first: the disable's own `expected_revision` is stale and its caller reads the entry again.                                                 |
| A source approval holds the entry `FOR SHARE` while an enable's approval wants it                                            | the entry, enabled                                     | The enable waits for the source approval's commit; neither locks a row the other holds next, and an egress write locks no `trust_source` row, so there is no cycle.                                                                                                                 |
| Two pending enables of one entry                                                                                             | the entry, disabled                                    | The first approved wins; the second is `StaleRevision`.                                                                                                                                                                                                                            |
| A source is already applied when its entry is disabled                                                                       | the entry, disabled                                    | Unchanged: the source is not rewritten; it is degraded at fetch (IR-152). Re-enabling it, now gated, clears that.                                                                                                                                                                  |

A source plan holds its destinations as text, not an entry ID, so an egress
approval changes no source plan, and a source approval never reads an
egress operation.

**A04 (keyset versions).** No dependency: an uploaded keyset uses no egress
entry, and a `jwks` entry governs only a discovered `jwks_uri`, at fetch
(IR-152). A keyset request and an egress request both take the policy row
`FOR SHARE`, which they share; their approvals share no row but the audit
head. An egress operation never orders against a keyset operation.

**A48 (the toggle and `single_actor_mode`).** The toggle's rules hold
unchanged for the new kinds:

- the toggle turned off while an egress operation is pending: the approval
  still applies it (an approval is never less safe); the requester may
  instead cancel it and write directly with `success_widening`;
- the toggle turned on while a direct egress write is in flight: the write
  holds the policy row `FOR SHARE` until its commit, so the toggle's
  `FOR NO KEY UPDATE` waits; a write that reads the row after the toggle
  committed goes pending;
- `single_actor_mode` on: no egress operation is ever created (section 4);
- the A48 chain from an empty installation with the toggle on and
  `single_actor_mode` off gains an approval step: an `oidc_discovery` or
  `token_review` entry must be approved by a second instance
  `security_admin` before a source on it can be requested.

### 8. Audit trail

| Step                     | Events, in chain order                                                                                                                             | Outcome                                                    |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| request, pending         | `administrative_operation.create` (instance: `tenant_id` null; actor the requester; `object_id` the operation; revision 1)                        | `success`                                                  |
| request, applied at once | `egress_allowlist_entry.create` or `.enable`, as today                                                                                             | `success_widening` or `success_single_actor`, as today     |
| approve                  | `administrative_operation.approve` (actor the approver), then `egress_allowlist_entry.create` or `.enable` (actor the requester), both instance    | `success`                                                  |
| cancel, reject           | `administrative_operation.cancel` or `.reject`                                                                                                     | `success`                                                  |
| disable                  | `egress_allowlist_entry.disable`, as today                                                                                                         | `success`                                                  |

No action is new (`AUDIT_ACTIONS` has all of them). A consumer joins the
operation event's `object_id` to the operation row to read its kind and
plan, as for every kind.

### 9. Migration impact

None. `administrative_operation.kind` is an open, bounded name with no kind
list (`service/migrations/0005_operator.sql:266-274`): `0005` has no
check constraint or enum of kinds, no per-kind plan check and no kind in
the open-operations index, which is why the operator kinds of S5c needed no
migration (`service/migrations/README.md:3583-3590`). The plan is checked in
code and fixed by the immutability guard and the digest. The runtime role
already inserts and updates `egress_allowlist_entry` (S2a) and inserts and
consumes operations. Were a kind list ever wanted, it would be an
amendment of `0005` in place (pre-beta: no data is kept until a beta
release, the user's ruling of 2026-11-23), not a new migration; this
proposal adds none (E7).

### 10. The code change (a later PR; not made here)

- `service/src/operation/mod.rs`: the two variants in `OperationKind`,
  `ALL`, `as_str` and `requester_role`; the kinds list of the module docs;
  `Applied::EgressAllowlistEntry`; `ApprovalError::Egress` (Display, Debug,
  `source()` as `Operator`'s).
- `service/src/operation/egress_plan.rs` (new): the two plans' members,
  bounds and parse, as `operator_plan.rs`.
- `service/src/operation/approval.rs`: the two `Payload` variants and their
  step 5 (`apply_egress_create`, `apply_egress_enable`).
- `service/src/operation/read.rs`: the instance path's kinds.
- `service/src/admin/egress.rs` and `admin/mod.rs`: `widening_mode` in place
  of `widening_outcome`, the pending branch, the `Gated` return, the module
  docs ("Widening writes fail closed" becomes the pending path);
  `SecondApproverRequired` stays for the grant writes only (D3), and its
  doc and the admin router's error table say so.
- `service/src/admin_http/error.rs`: the `Egress` mapping (section 6).
- `service/migrations/README.md`: one sentence beside the operator kinds'
  (no migration).
- `service/src/admin_http/objects.rs` and `approvals.rs`: the approval
  response. `Applied::EgressAllowlistEntry` makes the exhaustive conversion
  of `Applied` into a response (`objects.rs:396-414`) fail to compile, and
  the instance approve handler (`approvals.rs:210`) already uses it, so the
  same PR adds the egress entry's response object (the entry as the
  tenant-free instance view shows it), the conversion arm, and a successful
  HTTP approval test (a distinct instance `security_admin` approves a pending
  egress create and enable over the admin read router's approve route and
  receives the entry). The request routes stay later.

- `service/tests/ungated_writes_private.rs` (protected; the test session
  edits it): the approval's entry writes change the private writer caller
  inventory, which rejects unexpected callers. The code PR shares the
  post-authorization write steps between the direct write and the
  approval, and checks their visibility and their exact callers in the same
  PR.
- The gate-off callers of the egress writes in the demo journeys (M1a-3,
  M1a-8 and M1a-9 read `.row` and `.event` of the result directly): with the
  `Gated` return type they require `Gated::Applied` instead (E3), updated in
  the same PR.

The `/admin/v1/egress-allowlist` request routes stay unserved by that PR
(open question 1); the approve route and its response are part of it.

### 11. The contract edit (this PR)

- identity-registry IR-152, the widening bullet: the two kinds, their
  requester, approver and plan, the approval's rechecks, and that a disable
  is never gated and there is no delete.
- public-api, `/admin/v1/egress-allowlist`: 201 applied or 202 pending of
  the two kinds; `/admin/v1/operations/{operation}/approve`: what the two
  kinds answer and that a refusal by the stored state is 409
  `not_approvable`.
- tasks §2 matrix row of `/admin/v1/egress-allowlist`: the two kinds; tasks
  §13: the row "Egress allowlist writes under the gate" now records the
  ruling and points here.

IR-052 and IR-054 already require the approval and need no edit; design
§7.2 lists no operation kind and needs none.

## Tests (rows only; none written here)

| Where                                         | Test (name indicative)                                                                                                                                           | Scenario |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| `operation/mod.rs` unit                       | the two kinds' names round-trip; `ALL` has eleven; `requester_role` is instance `security_admin` with no tenant and `None` with one                                | A48      |
| `operation/egress_plan.rs` unit               | each plan holds exactly its members; a missing, extra, mistyped or over-bound member is refused                                                                    | A48      |
| `operation/read.rs` unit                      | the instance path's kinds include the two; a tenant path's do not                                                                                                | A48      |
| `service/tests/admin_egress.rs`               | with the gate on and not single-actor, a create and an enable go pending: only `administrative_operation`, `audit_event` and the head change; IDs in E3's order   | A48      |
| `service/tests/admin_egress.rs`               | a pending request still refuses as the direct write: no acknowledgement, no policy row, an invalid destination, a missing entry, a stale revision, an invalid stored destination, a non-`security_admin` | A48 |
| `service/tests/admin_egress.rs`               | under `single_actor_mode` both apply at once with `success_single_actor`; a disable is never gated                                                                | A48      |
| new `service/tests/egress_approval.rs`        | a distinct instance `security_admin` approves each kind: the entry as planned, the events, the operation consumed; the requester is `SelfApproval`, a `trust_admin` `Unauthorized`, a tenant path `NotFound` | A48 |
| `service/tests/egress_approval.rs`            | the stale-plan refusals: a disable between an enable's request and its approval (`StaleRevision`), a pair created meanwhile and a pair already present at the request (a duplicate create goes pending) are each `AlreadyExists`, 409 `not_approvable` on the wire; nothing written, still pending | A48 |
| `service/tests/egress_approval.rs`            | a plan altered in the row is `PlanIntegrity`; an expired operation `NotApprovable(Expired)`; cancel and reject                                                     | A48      |
| `service/tests/egress_approval.rs`            | two connections: an enable's approval and a disable serialize on the entry row; a source approval and an enable's approval do not deadlock                         | A05      |
| `tests/security` (A05)                        | a pending source whose entry was disabled is refused, its entry's re-enable goes pending, and after that approval the same source operation is approved             | A05      |
| `tests/security` (A05)                        | a source requested while its entry's create or enable is pending is refused at the request only when the committed entry is absent or disabled; with a committed enabled entry and a pending duplicate create it is accepted, and the duplicate's approval is `AlreadyExists`; an approved disabled create leaves the destination unavailable; a source update that leaves both destinations unchanged is not refused | A05 |
| `service/src/admin_http/*` tests              | a successful HTTP approval of a pending egress create and of an enable returns the entry (the response object and conversion of section 10)                        | A22      |
| `tests/security/egress_fixture.rs`            | the fixture's gate-on panic moves from `SecondApproverRequired` to a pending result (it still allows destinations before the gate goes on)                          | A54      |
| `service/src/admin_http/error.rs` unit        | `ApprovalError::Egress` maps as section 6                                                                                                                         | A22      |
| the wire error catalogue fixture              | the `not_approvable` text names the egress kinds beside the operator kinds, when the routes are served                                                            | A22      |

No T00.x is ticked and no conformance stage changes status: these are
partial tests of existing stages.

## The M1a-4 demo journey

The M1a-4 journey (PR #372, not merged) creates its two
entries in its setup with the toggle off, applied with `success_widening`.
That stays valid once this lands: a write before the toggle goes on is
applied at once. Its "Not shown" note, which says a gated egress write is
refused for want of a kind, becomes stale and should then say the egress
kinds exist. A follow-up may extend step 4: after the entry is disabled
and the source's approval refused, the entry's re-enable goes pending, a
distinct `security_admin` approves it, and the same source operation is
then approved, which shows the A05 order of section 7 (E8). The M1a-1
journey of the demo walkthroughs, whose chain creates an entry, gains the
same approval step whenever it runs with the toggle on. With this landed,
the journey keeps its gate-off setup for brevity only, not for want of a
path.

## Decisions (proposal picks, 2026-12-13, for the lead's review)

- **E1.** Kind names `egress_allowlist_entry_create` and
  `egress_allowlist_entry_enable` (section 2).
- **E2.** The plans of section 3: the create's ID generated at the request;
  the enable's stored purpose, destination and status, read at the request.
- **E3.** Both writes return `Gated<Audited<EgressAllowlistEntry>>`; ID
  order: `entry_id`, then the operation's, then its event's.
- **E4.** No unique-key read at a create's request; a taken pair is the
  approval's `AlreadyExists` (the operator kinds' rule).
- **E5.** Step 5 of section 6: no tenant row, no policy row, the entry
  locked after the operation row, the stored members compared with the
  plan.
- **E6.** A new `ApprovalError::Egress(AdminWriteError)` rather than reusing
  `ApprovalError::Operator`, whose text says "operator write"; the wire
  maps it as the operator kinds' (409 `not_approvable` for a refusal by the
  stored state).
- **E7.** No migration.
- **E8.** The M1a-4 extension is a follow-up of the demo, not part of the
  code PR.
- **E9.** The ruling's "delete" clause is recorded as: there is no delete
  (IR-152); one added later would narrow and be ungated.

## Open questions

1. **When are the egress routes served?** `/admin/v1/egress-allowlist` is
   not on the admin router (`admin_http/mod.rs:80-82`). Recommendation:
   the code PR stays library-level (kinds, plans, approval, reads), and the
   routes come in their own slice with the 201/202 shape the contract now
   states, so the approval path exists before any route exposes the write.
2. **Should an egress operation's read list the trust sources that wait on
   its destination?** Recommendation: no, not in M1a. The approver sees the
   destination in the plan and can list the open trust source operations;
   a cross-reference needs a tenant-crossing read on the instance path,
   which the read path deliberately does not do.
3. **Should a request refuse a pair that already exists?** Recommendation:
   no (E4): it matches the operator kinds, a refusal at the approval is
   typed and leaves the operation to cancel, and a read at the request would
   still race with a create committed before the approval.
