# Proposal: dry-run and diff of admin writes (T13.3)

Status: approved by the lead with conditions and partly built (section 6,
2026-12-27). Drafted with the S4 slice (the admin router's operation reads),
so sections 1 to 5 describe the code of that time. Choices marked
"(inferred)" are the draft's picks; where section 6 differs, it stands. It
ratifies no ADR and ticks no task.

T13.3 asks for an operator API "with revisions/diff/dry-run/audit", and the
M1a lead decisions assign dry-run and diff to it
([tasks §13](../skyoauth-tasks.md#13-m1a-lead-decisions-2026-11-24), "Plan
splits"). Revisions and audit exist: every write of `crate::admin` is
revision-checked and appends one audit event in the same savepoint, and the
gated trust writes and the instance policy toggle store a pending operation
whose plan is the canonical text that
`GET /admin/v1/tenants/{tenant}/operations/{operation}` returns verbatim
(D4, `service/src/admin_http`). This proposal plans the missing two: a way
to ask "what would this write do" without doing it, and the shape of the
answer.

## 1. The hook: run the write in a transaction that never commits

A dry-run runs the real write function, unchanged, in a savepoint of a
transaction that is always rolled back, and returns what the write returned
plus a diff computed before the rollback (inferred).

- **One function, no mode flag in the write path.** `crate::admin` gets one
  wrapper, sketched as
  `dry_run(pool, |transaction| write(transaction, request, ...)) -> Result<DryRun<T>, AdminWriteError>`.
  It begins its own transaction and checks the isolation level as every
  write does. It then authorizes before it reads any target: it runs the
  write's own authorization (the same role, scope and disabled-tenant
  check, under the same operator locks, held to the end of the
  transaction), and only after that and the scope check passes does it
  read the "before" state it needs (section 2), in the same transaction,
  so a caller the write would refuse never has a target row read on its
  behalf, and the before state is the one the authorized write then
  changes. It runs the write through the existing `in_savepoint`, then
  `SET CONSTRAINTS ALL IMMEDIATE`, so the deferred constraint triggers
  (the audit chain's `audit_event_head_reached`, and the grant
  binding-set check `service_grant_has_binding` and
  `service_grant_binding_keeps_one`) run now rather than at a commit that
  never comes; any error there is the dry-run's error, mapped as the
  commit's would be, and no success is reported. Only then does it compute
  the diff from the write's `Audited { row, event }` and the before state,
  and roll the whole transaction back. The write functions take no
  `dry_run: bool` and do not know they are previewed. Rejected alternative: a flag on `AdminRequest`
  that skips the audit append or the row write inside each write. Every
  such branch is a place where a mutant (or a bug) turns a real write into
  an unaudited one, and the preview would stop exercising the checks the
  real write runs (the audit append's guards, the foreign keys, the
  compare-and-set).
- **The type keeps it from committing.** The wrapper takes the pool, not
  the caller's transaction, so no caller can commit after it; the
  transaction is dropped or rolled back on every path, `Ok` and `Err`
  alike. A unit test shows that a dry-run leaves no row, no event and the
  chain head where it was, and an integration test runs every write of
  `crate::admin` once as a dry-run and once for real and compares the
  dry-run's diff with the committed change.
- **What a dry-run consumes.** A generated ID is used up, as for a failed
  write (D1: IDs are random, never a sequence, so nothing is skipped or
  reused). No other state outlives the rollback. Writes with effects
  outside the database are not previewed by running them: a trust keyset
  validation that would call the validation worker, and any later write
  that fetches from the network, either preview their database part only
  or refuse the dry-run (open item 3).
- **Gated writes.** The second-approver flow already previews: the
  pending operation's plan is the preview, and its approver reads it before
  approving. A dry-run of a gated write runs the request step
  (`submit_*` up to the pending row) and returns the plan that would be
  stored, without storing it (the rollback takes the pending row and its
  `administrative_operation.create` event back). It never runs the approval
  or the apply step (inferred). Approving remains the only way to apply.
- **What a gated dry-run cannot show, and what it holds.** The
  [second-approver proposal](second-approver-gated-writes.md#decisions-provisional-lead-picks-2026-11-23)'s
  D7 runs the database constraints (`0004`,
  `0011`, the unique keys) at the approve only, when the row is written,
  and D27 lets a request pre-validate only the plainly typed ones (amended
  for trust sources, whose request also checks every `CHECK` of the caller's
  own values). So for a write that goes pending, a dry-run cannot surface the database-constraint
  refusals that only the approve hits: a clean dry-run is no promise that
  the approve applies. D7 also rejected a savepoint dry run at the request
  for the reason that holds here: a write that applies at once runs the
  real compare-and-set. A dry-run of `submit_update_source` with the gate
  off (or under `single_actor_mode`, or not widening) applies the update
  in its savepoint and so holds the source row `FOR UPDATE` until the
  rollback; for that time every `principal_binding` and
  `consumed_assertion` insert that references the source waits, or fails
  with `55P03` under its `lock_timeout`: binding writes and the token
  exchange path through that source (`service/src/trust/source.rs`, the
  lock order, step 4). The wrapper's short timeouts and prompt rollback
  (section 4) bound that hold; they do not remove it.

## 2. The diff: canonical plan text or a row diff

Two outputs fit, and the plan proposes both, one per kind of write
(inferred):

- **Gated writes: the canonical plan text.** The same string the operation
  reads return and the digest covers (`operation::canonical_plan`), with
  the would-be envelope (kind, tenant, expected revision, expiry) but no
  `id` and no `request_digest`: the ID is regenerated on the real request,
  so a digest of the dry-run would never match a stored one, and showing it
  would invite comparing them. An operator who wants to know what an
  approver will see gets exactly that text.
- **Direct writes: a row diff.** For the writes of `crate::admin` that
  apply at once there is no plan. The answer is the action the audit event
  would carry (`tenant.disable`, `resource_server.update` and so on, the
  module's classification table), the object's kind and ID, the revision
  before and after, and two objects, `before` and `after`, holding only the
  members that change. A create has `before: null` and its ID is shown as
  `null` with `"generated": true` rather than the throwaway ID of the
  dry-run (inferred). Set changes (a checker's tenant set, an assignment's
  ceiling) are shown as `added` and `removed` lists rather than two whole
  sets.
- **Gated kinds that apply at once: the same row diff.** A gated kind's
  write applies at once, with no pending operation, when the gate is off
  (outcome `success_widening`), under `single_actor_mode`
  (`success_single_actor`), or when it does not widen (`success`). Its
  dry-run output is the row diff of a direct write, with the mode of
  section 3, not a plan: no plan is stored for it.
- **The diff's serialization is its own.** It is not the plan's canonical
  form (`operation::canonical_plan`), which refuses any number that is not
  an `i64` and so cannot carry a stored row's every value. The diff sorts
  members byte-wise and writes `i64` integers as JSON integers, and writes
  every other number (the floats of a trust source's `proof_bounds`, say)
  as its decimal string, exactly as stored, so no value is rounded through
  a binary float (inferred). The registry decodes `proof_bounds` into a
  `serde_json` map, whose numbers outside `i64` and `u64` pass through
  `f64`, so the diff reads that column as text (`proof_bounds::text`) or as
  a `RawValue`, never from the decoded row. Nothing digests the diff.
- **Generated IDs in a gated create's plan.** A gated create's plan embeds
  the ID the request generates for the new object (D1): the `id` of a
  trust source create plan (`service/src/operation/source_plan.rs`) and
  the `version_id` of a keyset version create plan
  (`service/src/operation/keyset_plan.rs`). The dry-run's copy of the plan
  gets the rule of a create's row diff: each such member is `null`, and the
  response says `"generated": true` and names those members (inferred).
  The real request's plan, and the string its digest covers, are
  unchanged: only the dry-run's rendering nulls them, so the dry-run's
  plan text is not byte for byte the text a later read returns. A keyset
  version enable plan's `version_id` names an existing version and stays.
- **Why not one form for both.** A row diff of a gated write would show the
  pending operation row, not the change the operation will make once
  approved; a plan for a direct write would be a second, unreviewed
  serialization of every write's input. Each output reuses what already
  exists for its kind.
- **What a diff never holds.** The same rules as the error mapping of
  `crate::admin_http`: no private key bytes (a keyset upload's private
  members are refused before any write), no secret namespace value (shown
  as `changed: true` only; inferred), and no value the caller cannot already
  read through a `GET` of the same object with the same role.

## 3. Authorization and audit

- **Authorization: the write's own.** A dry-run runs the write, so it
  authorizes as the write does: the same role, the same scope, the same
  disabled-tenant rule. A caller who may not make the write gets the
  write's 403, so a dry-run is never a read for someone who cannot read
  the object. The authorization comes before any read of the target
  (section 1). Its refusals map through the same table as the write's
  (`crate::admin_http`, "Errors"): a dry-run of a stale revision is 409
  `stale_revision`, which is itself a useful answer.
- **No acknowledgement needed; the mode reported.** A dry-run of a
  widening write needs no `acknowledge_widening`: the wrapper runs the
  write with it given, since nothing commits, and the response says
  whether the real write would need it (`acknowledgement_required`) and
  the mode it would take: applied with outcome `success_widening` (gate
  off), `pending` (gate on: the plan, section 2), or applied with
  `success_single_actor` (`single_actor_mode`); a write that does not
  widen applies with `success` (inferred names).
- **Audit: none in the database chain.** The write's audit event is
  appended inside the dry-run and rolled back with it, so the chain shows
  no dry-run (refusals are not audited either). D6 is ruled by the user
  (2026-11-27, relayed by the lead): one syslog-over-TLS forwarder that
  reads committed events by `sequence`, so a rolled-back dry-run event never
  reaches the sink; whether a dry-run commits a separate sink event, and of
  which kind, stays open for the lead (open item 1).
  Either way it writes no dry-run marker into a sink event: a new member
  of the event envelope is an ADR-level change (IR-056), as D23 of the
  second-approver proposal ruled for `success_widening`.
  The response says it is a dry-run (a `dry_run: true` member and its own
  route or query parameter; open item 2), so a client cannot mistake it
  for an applied write.

## 4. Concurrency and cost

- **Locks.** A dry-run takes every lock the write takes, for as long as the
  write runs: the operator rows and the tenant row `FOR SHARE`, the target
  row's compare-and-set, and the audit chain head, last. The chain head
  serializes all audited writes, so a dry-run holds up every other write
  for its own duration, as a real write does. The wrapper therefore sets a
  short `lock_timeout` and `statement_timeout` in its transaction (inferred:
  the same as the writes', which the admin writes now set: 5 s and 30 s,
  for the transaction only, in `run_write`; tasks, "S7 router hardening:
  admin write timeouts") and rolls back the moment
  the diff is computed. A lock or statement timeout (`55P03`, `57014`)
  stays `RegistryError::Other` in the registry (only `40001` and `40P01`
  are its `Retry`), and the admin HTTP mapping answers it as it answers a
  `Retry`: 503 `auth_unavailable` with `Retry-After: 1`. A dry-run's
  timeout is therefore retryable like a write's.
- **The result is advisory.** The diff describes the database at the
  moment of the dry-run. The real write is still a compare-and-set on the
  revision the dry-run reports, so a change in between makes the real
  write 409 `stale_revision` rather than applying something other than
  what was previewed. A client that wants that guarantee sends the
  dry-run's `before` revision as the write's expected revision.
- **Cost.** A dry-run costs a write plus a rollback, with no fsync of a
  commit. It is rate-limited with the writes, not the reads (inferred),
  and it is never cached.

## 5. Routes

Ruled (the lead, 2026-12-27): each write route but the approve, cancel and
reject of an operation gets a twin with `/admin/v1/dry-run/` in place of
`/admin/v1/`, at the same method, listed in a route table of its own. Not a
query parameter: a write refuses any query.

## 6. Rulings and state

The lead's rulings of 2026-12-27, which replace what sections 1, 2 and 5
say where they differ; the contract is public-api API-164.

- **The runner** is `run_dry_run` (`service/src/admin_http/dry_run.rs`),
  beside `run_write` in the admin HTTP layer, not a wrapper in
  `crate::admin` that takes the pool. Both open the transaction through one
  function, `open_write` (begin, timeouts, anchor and credential checks,
  IDs). The runner holds the transaction in a type that has no commit, runs
  `SET CONSTRAINTS ALL IMMEDIATE` after the write and always rolls back.
- **A pending write** is previewed from what the write returns: every
  string of the plan that is an ID generated during the run becomes `null`,
  so no plan needs its own rule.
- **The row diff** is read with the `GET` renderers and each `GET`'s
  authorization. As built there is no savepoint: the object is read
  before the write, first in the write's transaction and with no extra
  lock, then the write runs, then the object is read again. The basis is
  checked instead: when the write applies, the `before` read must be of
  the row the write changed, by the write's own check: of the revision
  the request expected (an operator's disable, which takes none: of an
  enabled one; a credential's revocation: of one whose `revoked_at` is
  unset), or the answer is 503
  `auth_unavailable` with `Retry-After`, as it is when that read found no
  object and the write then did. A refusal of the `before` read
  never replaces the write's own. The events and `mode` come from the
  audit events the run appended. It shows nothing the caller could not
  read with a `GET`; a registry test runs each dry run route and its write
  and checks that every row the write changes is shown, named in
  `not_shown` or an audit row.
- **Members beyond the revision.** A tenant's object shows the policy's
  `single_actor_mode` and `widening_second_approver`, read from the
  policy row, which the tenant's revision does not cover. The policy's own
  `single_actor_mode`, `audit_sink_config_digest` and
  `audit_sink_validated_at` are written without a revision bump, by
  `start`'s mirror of the deployment configuration and by the sink
  forwarder's validation record. No dry-run write changes any of these, so
  the diff carries each from `before` into `after` and never shows it as
  changed, whatever another writer committed between the two reads. The
  other `GET` renderers take members only from their object's row and its
  sets (their other joins are existence checks); the operator and
  credential objects have no revision.
- **Effects a rollback does not undo.** No write changes state in the
  process or wakes another task (the sink forwarder reads committed rows).
  Two effects remain: IDs are drawn from the generator, and a write that
  accepts a flagged algorithm, or refuses one, logs it
  (`signature_algorithm.flagged` or `.refused`), here inside a `dry_run`
  span. A keyset version create runs its Stage A validation in process, as
  the write does.
- **Cost.** A dry run holds the write's row locks, the audit chain head's
  among them, until its rollback, so it delays other audited writes as a
  write does, and it leaves no audit event. It takes a credential with the
  write's authority; nothing limits its rate today.
- **Built:** the runner, the routes (`ADMIN_DRY_RUN_ROUTES`, 45, the
  handler chosen by type, so no runtime flag), the preview of a pending
  operation and the applied answer (public-api API-164), and the operator
  client's `--dry-run`, a switch of every remote write but the decisions
  ([the remote client's note](operator-cli-remote.md#t133-the-writes-dry-run-as-built);
  the issuer key writes have no client command yet). An issuer key's
  promotion also retires the key that was active, which its path does not
  name: the dry run shows that change too, first.

## Open items

1. **External sink.** Ruled: a dry run sends no sink event.
2. **Route shape.** Ruled (section 5).
3. **Writes with effects outside the database.** Ruled: a keyset version
   create's dry run validates as the write does (section 6).
4. **Generated values in a create's diff.** The picks above (`null` with
   `"generated": true`, `changed: true` for a secret namespace) are
   inferred; a contract may want a different rendering.
5. **Timeouts.** The `lock_timeout` and `statement_timeout` values, shared
   with the writes, are now set on every admin write's transaction (5 s and
   30 s, `AdminState` defaults until the S7 listener's configuration; tasks,
   "S7 router hardening: admin write timeouts"); a dry-run wrapper would
   take the same. The reads (`read_as`, the operation reads) and the
   lock-free reads before a write's transaction (`authenticate`, the
   approve's `prepare_approval` reads) run in bounded read transactions
   (`REPEATABLE READ`, `READ ONLY`, then the same minimum-timeouts
   statement; S7a-3, [the S7 note](s7-admin-listener.md), 2(c)). Their
   refusal maps to a retryable 503 (section 4).
6. **Contract text.** public-api API-164, the applied write's answer
   included.
