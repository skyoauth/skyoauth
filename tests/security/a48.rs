//! A48: from an empty installation to a working chain through the staged
//! operator tools, with no SQL. Expected: the workload chain in M1a and
//! the human chain in M1b, a portable operator client and local verifier,
//! no SQL or M4 dependency, missing roles deny (tasks §8; T13.3, T13.8,
//! T13.10; identity-registry IR-052 to IR-054; design §7.2; ADR-008 item
//! 12).
//!
//! **A48 partial: the second-approver toggle through the library only; A48
//! M1a stays planned (scope "workload").** These tests are registered on
//! A48's planned M1a stage, so they are no evidence for it: the reporter
//! lists their results as not counted, and they are no claim. They test
//! the `widening_second_approver` toggle legs of A48's row through the
//! public API of `skyoauth_service` against a real PostgreSQL, one fresh
//! database per test: [`submit_widening_toggle`], [`prepare_approval`],
//! [`approve_operation`], [`cancel_operation`] and [`reject_operation`]
//! (`skyoauth_service::operation`, the second-approver flow of
//! `docs/proposals/second-approver-gated-writes.md`, PRs 2 and 3), with
//! [`bootstrap_instance`], the operator writers and
//! [`authorize_operator`]'s inputs, [`get_instance_security_policy`],
//! [`lock_administrative_operation`] (in a transaction rolled back, as a
//! read) and [`verify_audit_chain`] of the registry
//! (`skyoauth_service::persistence::registry`). The scenarios of this file
//! after the library tests drive the admin router in process
//! (`skyoauth_service::admin_http::admin_router`, behind a fake acceptor's
//! peer, no TLS: S7 serves it) and so the same writes over the wire; the
//! library tests call these functions directly.
//!
//! The fixture is local ([`fixture`]): an instance bootstrapped through
//! [`bootstrap_instance`] (its operator `adm_first`, instance
//! `security_admin`, key [`FIRST`]), after a start of the server for the
//! tests that need `single_actor_mode` ([`Policy`]), the tenant `ten_a`,
//! and operators made
//! with the registry's operator writers, each enabled with one credential:
//! the requester `adm_req` (instance `security_admin`; keys [`REQ`] and
//! [`REQ_B`], two credentials of one operator), the approvers `adm_sec`
//! ([`SEC`]) and `adm_sec2` ([`SEC_2`]), both instance `security_admin`,
//! an instance `auditor` `adm_aud` ([`AUDITOR`]) and `adm_trust`
//! ([`TRUST`]), `trust_admin` of `ten_a`. Every time is fixed ([`at`]),
//! the approve's clock included ([`FixedClock`]), so the tests pass
//! whatever the date. Each call runs in a transaction of its own that the
//! helper commits whatever the call returned, so a refusal also shows that
//! the call's savepoint left nothing behind.
//!
//! `single_actor_mode` and the audit sink come from deployment
//! configuration, which only the server's start writes into the policy
//! row (IR-053; S8). These tests run that write itself: a start
//! ([`start`]) is [`mirror::sync`], the startup mirror the server's
//! `serve()` runs before it serves, with the default signature algorithm
//! policy (the server calls `sync_with_algorithms` with the configured
//! one; `sync` is compiled with the `test-support` feature only;
//! `service/src/main.rs`; `docs/proposals/mirror-revision-rule.md`,
//! "S8 implemented"), with a
//! configuration ([`Deployment`]), on a fresh pool of the test database's
//! runtime login (`TestDb::runtime_pool`, the server's role), closed after
//! it as a stop would close it. The fixture's start comes before
//! bootstrap: the mirror inserts the row with an `instance_id` of its own
//! and its `instance_security_policy.create` event, and bootstrap adopts
//! the row unchanged with that `instance_id` (`registry::bootstrap`,
//! "Adopting a policy row"); a later [`start`] is a restart. The SQL
//! stand-in `seed_policy`, which wrote the row before bootstrap while the
//! mirror did not exist (layout §1.3, "Deployment-configuration
//! stand-ins"), is gone, with no SQL-seeded variant left: no test here
//! needs a state of the row the mirror cannot produce. What it wrote and
//! the mirror does not, no test needs: the `audit_sink_validated_at` time
//! (the mirror writes a new digest with no validation time, O4, and the
//! sink's background validation writes the time later; nothing in the
//! toggle or the approval reads it, and the single-actor positive now
//! checks that it is `NULL`) and the fixed [`INSTANCE_ID`] (the tests of a
//! mirrored row read the row's own `instance_id`). The tests that start
//! from [`Policy::Bootstrapped`] run no start: bootstrap inserts the row
//! itself, as it still does on a database with none. A start with
//! `single_actor_mode` off and no sink would write the same columns; what
//! it adds, its generated `instance_id` and its `create` event before the
//! bootstrap event, those tests do not need.
//!
//! The SQL of the module is read-only, documented where it is:
//! [`events`], [`startup_events`], [`operation_ids`] and
//! [`operator_rows`], since the registry lists neither audit events,
//! operations nor operator rows, and [`sw_kept`] and [`sw_stored`], which
//! read a stored trust source as the database's text, except for two
//! operator-kind tests that write a row past `0005`'s immutability
//! triggers as the database owner ([`rewrite_plan`], [`rewrite_binding`];
//! see "The operator kinds") and three trust source tests that store
//! `proof_bounds` no write of the service stores ([`sw_set_raw_bounds`]).
//!
//! - **Positive, a distinct approver.** With `single_actor_mode` off (as
//!   bootstrap leaves it), a `security_admin`'s request to turn
//!   `widening_second_approver` on is a pending
//!   `instance_security_policy_update` operation and changes nothing; it
//!   takes effect only when another instance `security_admin` prepares
//!   and approves it: the policy row moves to revision 2 with the flag on,
//!   the operation is consumed as `applied`, an `approve` operation by the
//!   approver names it, and the events are the request's
//!   `administrative_operation.create`, the approver's
//!   `administrative_operation.approve` and the requester's
//!   `instance_security_policy.update`, at the approve's one clock sample.
//!   Turning it off is gated the same way, here approved by the
//!   bootstrap's operator. `single_actor_mode` and the audit sink fields
//!   stay as they were (`a48_pos_a_distinct_security_admin_approval_applies_the_toggle`).
//! - **Positive, single actor.** With `single_actor_mode` on in the policy
//!   row a start mirrored before bootstrap (a configured sink: its digest,
//!   no validation time yet), one `security_admin` turns the
//!   flag on and then off, each applied at once with an
//!   `instance_security_policy.update` event of outcome
//!   `success_single_actor` and no operation; `single_actor_mode` and the
//!   audit sink fields stay as mirrored; an operator without instance
//!   `security_admin` is still refused and writes nothing
//!   (`a48_pos_single_actor_mode_lets_one_security_admin_toggle_at_once`).
//! - **Positive, the startup mirror sets the mode.** The start before
//!   bootstrap inserts the row with the configured `single_actor_mode` and
//!   sink digest, no validation time, the flag off and revision 1, with
//!   one `instance_security_policy.create` event by the system actor before
//!   the bootstrap event, and bootstrap adopts it unchanged; one
//!   `security_admin`'s toggle then applies at once (`success_single_actor`,
//!   no operation). After a restart whose configuration turns the mode
//!   off (an `instance_security_policy.mirror` event, the revision kept),
//!   the same `security_admin`'s toggle goes pending, its self-approval is
//!   refused, and a distinct `security_admin` applies it
//!   (`a48_pos_the_startup_mirror_sets_single_actor_mode_and_one_admin_toggles_at_once`).
//! - **Positive, a pending toggle across restarts.** A toggle requested at
//!   revision N = 2 and prepared by a distinct `security_admin` stays
//!   pending across three restarts, one that changes `single_actor_mode`
//!   (on), one the sink's digest, one both (the mode off, no sink): each
//!   keeps the row at N and the flag, writes only the mirrored columns and
//!   its system events at N, and leaves the operation `pending`; the
//!   preparation made before them then applies it, the row moves to N + 1
//!   with the mirrored columns as the last start left them
//!   (`a48_pos_a_pending_toggle_survives_a_mirror_resync`).
//! - **Negative, no distinct approver.** A pending toggle that nobody else
//!   approves never applies: the policy row and the operation stay as the
//!   request left them through its 24-hour expiry (`PENDING_OPERATION_TTL`;
//!   proposal Q1, ruled by the user, 2026-11-23), and an approval prepared
//!   before the expiry is `NotApprovable(Expired)` at it and after it,
//!   writing nothing; the operation stays `pending`
//!   (`a48_neg_a_toggle_without_a_distinct_approver_never_applies`).
//! - **Negative, self-approval.** The requester, by the credential it
//!   requested with or by its other one, is `SelfApproval` at the
//!   preparation, at the approval (with another approver's preparation)
//!   and at a reject, and so is the bootstrap's operator for a toggle it
//!   requested; nothing is written, and another `security_admin` then
//!   applies it (`a48_neg_self_approval_of_the_toggle_is_refused`). This
//!   pins the flow's own checks, which refuse before any write: the `0005`
//!   guard behind them, `administrative_operation_approver_distinct`, is
//!   never reached, so these tests stay green without it; it has service
//!   tests only (`service/tests/schema_operation_approval_guard.rs`,
//!   `service/tests/registry_operation.rs`).
//! - **Negative, approver without `security_admin`.** A `trust_admin`, an
//!   instance `auditor`, an unknown key, and `security_admin`s whose
//!   binding was disabled, credential revoked or identity disabled after
//!   their own preparation are `Unauthorized` at the preparation, the
//!   approval and a reject on the instance path; the `trust_admin` is
//!   `Unauthorized` on its tenant's path too, at the preparation, the
//!   approval (with another approver's instance preparation) and a reject;
//!   nothing is written, and a `security_admin` then applies it
//!   (`a48_neg_an_approver_without_security_admin_is_refused`).
//! - **Negative, each toggle step without its role.** The toggle's request
//!   by an operator without instance `security_admin` (a `trust_admin`, an
//!   instance `auditor`, an unknown key) is `Unauthorized` and writes
//!   nothing; a cancel by one of them is `Unauthorized`; and once the
//!   requester has lost its role, its own cancel is `Unauthorized` and an
//!   approval is `RequesterNotAuthorized` (proposal Q5; D21), writing
//!   nothing (`a48_neg_each_toggle_step_without_its_role_is_refused`). Only
//!   the toggle's steps: the other steps of the chain are pending (below).
//! - **Negative, cancel and reject.** A cancel by another
//!   `security_admin` is `Unauthorized` and a reject by the requester
//!   `SelfApproval`; the requester's cancel (by its other credential) and
//!   another `security_admin`'s reject each revoke their toggle, with an
//!   `administrative_operation.cancel` or `.reject` event by their actor,
//!   and neither toggle then applies: its approval (prepared before the
//!   revocation or after it), a second revocation and the other kind of
//!   revocation are `NotApprovable(Revoked)`; the policy row is unchanged
//!   (`a48_neg_a_cancelled_or_rejected_toggle_never_applies`).
//! - **Negative, the refusal order.** What a caller learns depends on the
//!   order of the checks: the approver's authorization before the
//!   operation is looked up (`Unauthorized`, not `NotFound`, for a missing
//!   operation), the path's scope, self-approval before the operation's
//!   state (`SelfApproval`, not `Consumed` or `Expired`), then consumed or
//!   expired; a reject and a cancel authorize their actor before the
//!   lookup too (`a48_neg_refusals_come_in_the_flows_order`).
//! - **Negative, a mirror write is no operator write.** A restart that
//!   changes every mirrored column (the mode on, another sink) keeps the
//!   revision, the flag and the `instance_id`, changes only
//!   `single_actor_mode` and the sink's digest, consumes and writes no
//!   operation, and appends only the system actor's
//!   `instance_security_policy.change_sink` and `.mirror` events at the
//!   kept revision; a restart with the same configuration writes nothing.
//!   The two toggles requested before it stay pending: the mode turned on
//!   applies neither, and the requester's self-approval is still refused.
//!   An operator toggle, approved by a distinct `security_admin`, still
//!   bumps the revision; a restart after it keeps the bumped revision; and
//!   the other toggle, requested at the old revision, is `StaleRevision`
//!   at its approval and writes nothing
//!   (`a48_neg_a_mirror_write_never_bumps_the_revision_or_takes_a_security_admin_s_place`).
//! - **Negative, single actor needs `security_admin`.** With
//!   `single_actor_mode` on (mirrored at the start) and the toggle turned on at
//!   once, a gated write by a `trust_admin` of `ten_a` without instance
//!   `security_admin` (a keyset version create, through
//!   `skyoauth_service::trust::submit_create_version`) is not applied
//!   alone: it is a pending `trust_keyset_version_create` operation, no
//!   version is written, and an instance `security_admin` then approves it
//!   on the tenant's path; the same create by an operator that holds both
//!   roles is applied at once with the outcome `success_single_actor` and
//!   no operation (proposal Q4, ruled)
//!   (`a48_neg_single_actor_mode_does_not_let_a_trust_admin_write_alone`).
//! - **Negative, the toggle off without the acknowledgement.** Turning
//!   `widening_second_approver` off is a widening write (the user's ruling,
//!   2026-11-24): a request that sets it to false without
//!   `acknowledge_widening`, false to false included, is
//!   `WideningNotAcknowledged` and writes nothing (no operation, no event,
//!   the policy row and its revision unchanged), with `single_actor_mode`
//!   off (`a48_neg_a_toggle_off_without_the_acknowledgement_is_refused`)
//!   and on
//!   (`a48_neg_a_single_actor_toggle_off_without_the_acknowledgement_is_refused`).
//!   It comes after the authorization (an operator without instance
//!   `security_admin` is `Unauthorized`) and before the policy row and any
//!   write (a stale revision, or an operation and event ID already taken,
//!   is still `WideningNotAcknowledged`). A request that turns it on
//!   without the flag is not refused, and with the flag a toggle off goes
//!   pending, or applies at once under `single_actor_mode`, as before.
//!
//! # The operator kinds
//!
//! With `widening_second_approver` on, the four gated operator writes of
//! `skyoauth_service::admin` (`enroll_operator`, `add_operator_credential`,
//! `create_role_binding`, `enable_role_binding`; S5c) are pending instance
//! operations of the kinds `operator_enroll`, `operator_credential_add`,
//! `operator_role_binding_create` and `operator_role_binding_enable`, which
//! another instance `security_admin` approves through the same
//! [`prepare_approval`] and [`approve_operation`]. The fixture
//! ([`operator_fixture`]) turns the gate on through the toggle and adds the
//! writes' target `adm_target`, a tenant `auditor` of `ten_a` with two
//! disabled bindings, and `adm_both`, `trust_admin` of `ten_a` and instance
//! `security_admin`. Each test loops over one write of each kind
//! ([`OPERATOR_WRITES`]), with IDs from [`SequentialIds`]:
//!
//! - **Positive, a distinct approver.** The request writes the operation
//!   and its `administrative_operation.create` event only; the approval by
//!   another instance `security_admin` writes exactly the rows whose IDs
//!   the plan holds (the enrollment's identity and credential, the
//!   rotation's credential, the new binding, the re-enabled binding), with
//!   the events request, approve, then the requester's domain event(s) in
//!   chain order, and consumes the operation as `applied` with an `approve`
//!   operation of the approver
//!   (`a48_pos_a_distinct_security_admin_approval_applies_each_operator_write_once`).
//! - **Negative, self-approval.** The requester, by either credential, is
//!   `SelfApproval` at the preparation, the approval and a reject; nothing
//!   is written and the operations stay pending, until another
//!   `security_admin` applies them
//!   (`a48_neg_self_approval_of_an_operator_write_is_refused_and_writes_nothing`).
//! - **Negative, cancel and reject.** A cancelled or rejected operator
//!   operation is `NotApprovable(Revoked)` at an approval prepared before
//!   the revocation and at a fresh preparation, and no operator row ever
//!   changes (`a48_neg_a_cancelled_or_rejected_operator_write_is_never_applied`).
//! - **Negative, replay and expiry.** After its approval, the same
//!   approval again, another approver's earlier preparation, a fresh
//!   preparation, a reject and a cancel are `NotApprovable(Consumed)` and
//!   write nothing
//!   (`a48_neg_a_replayed_operator_approval_is_consumed_and_writes_nothing`);
//!   at and after the expiry a preparation and an approval are
//!   `NotApprovable(Expired)`, nothing is written and the operation stays
//!   pending (`a48_neg_an_operator_write_approved_at_or_after_its_expiry_is_never_applied`).
//! - **Negative, the path.** An operator kind is an instance operation: on
//!   a tenant's path (its requester's tenant, another, or one that does not
//!   exist) its preparation, approval, reject and its requester's cancel
//!   are `NotFound`, as for an unknown operation, writing nothing
//!   (`a48_neg_an_operator_write_is_found_only_on_the_instance_path`). The
//!   API takes no instance ID, so no other instance's path can be named.
//! - **Negative, the approver's role.** A tenant `trust_admin` (also on its
//!   tenant's path), an instance `auditor`, a tenant `auditor` and an
//!   unknown key are `Unauthorized` at the preparation, the approval and a
//!   reject, writing nothing
//!   (`a48_neg_an_operator_write_approver_without_instance_security_admin_is_refused`).
//! - **Negative, plan integrity.** A plan rewritten after the request
//!   (another operator, another credential's owner, a wider role, another
//!   binding) is `PlanIntegrity` at an approval prepared before or after
//!   the rewrite
//!   (`a48_neg_an_operator_plan_rewritten_after_the_request_is_plan_integrity`),
//!   and so is an enable whose binding's role, tenant or operator changed
//!   after the request
//!   (`a48_neg_an_enable_whose_binding_changed_after_the_request_is_plan_integrity`);
//!   nothing is written and the operation stays pending. Both write their
//!   row as the database owner past `0005`'s triggers ([`rewrite_plan`],
//!   [`rewrite_binding`]), the only way to such a row. A row the plan
//!   creates whose ID was taken since the request is no plan integrity
//!   error but the write's own `AlreadyExists` on the table's primary key,
//!   again writing nothing and leaving the operation pending
//!   (`a48_neg_an_approval_whose_planned_row_ids_are_taken_writes_nothing`).
//!
//! # Spec and flow picks
//!
//! The spec's rules these tests pin through the library: turning
//! `widening_second_approver` on or off is the one online write to
//! `InstanceSecurityPolicy`, by instance `security_admin`, revision-checked
//! and audited, with a distinct second `security_admin` approver, or one
//! actor when `single_actor_mode` is on (IR-052; ADR-008 item 12); an
//! approval is an `approve` operation by a distinct `security_admin`, no
//! self-approval (IR-054); `single_actor_mode` lets one actor act where a
//! second approver is otherwise required (IR-053). The rest is the flow's,
//! provisional lead picks of the proposal (D1 to D29, 2026-11-23) or
//! inferred there, not the spec's: the operation kind's name and its
//! outcomes (`pending`, `applied`, `cancelled`, `rejected`,
//! `success_single_actor`), the event actions and their actors (the
//! approver on `administrative_operation.approve`, the requester on the
//! policy event), the `approve`, `cancel` and `reject` operations, the
//! 24-hour expiry (D5; proposal Q1 is the user's ruling), that an expired
//! operation stays `pending` (D22), that the requester must still hold its
//! role and credential at the approval (proposal Q5; D21), that cancel is
//! the requester's and reject another `security_admin`'s (section 3), that
//! under `single_actor_mode` the one actor must hold instance
//! `security_admin` (proposal Q4), that both events of an approve carry
//! its one clock sample (D28), and the refusal order and its error names
//! (D20, section 3; `ApprovalError`). Turning the setting off is a
//! widening write and needs `acknowledge_widening` (the user's ruling,
//! 2026-11-24), so [`request`] sends `true` on every request; on one that
//! turns it on, never widening, the flag is accepted and ignored (D2). Only
//! the acknowledgement tests leave it out, through [`submit`].
//!
//! These tests pin those picks by exact name or value; a change of a pick
//! must touch the tests listed with it:
//!
//! - the refusal order (D20): `a48_neg_refusals_come_in_the_flows_order`,
//!   and the error each refusal test expects;
//! - the toggle off refused without the acknowledgement, after the
//!   authorization and before the policy row's revision check and any write
//!   (section 3, request step 3; the refusal itself is the user's ruling of
//!   2026-11-24): both acknowledgement tests. The lock order is pinned by the
//!   service test
//!   `the_acknowledgement_is_checked_after_the_authorization_before_any_lock_or_write`;
//! - a cancel by another operator on the instance path is `Unauthorized`
//!   (proposal Q1's instance-path rule; `NotFound` on a tenant path):
//!   `a48_neg_a_cancelled_or_rejected_toggle_never_applies`;
//! - a reject by the requester is `SelfApproval`:
//!   `a48_neg_a_cancelled_or_rejected_toggle_never_applies`,
//!   `a48_neg_self_approval_of_the_toggle_is_refused` and
//!   `a48_neg_refusals_come_in_the_flows_order`;
//! - an expired operation stays `pending` (D22):
//!   `a48_neg_a_toggle_without_a_distinct_approver_never_applies` and
//!   `a48_neg_refusals_come_in_the_flows_order`;
//! - the audit events' actors, revisions, outcomes and actions, the
//!   operation kinds (`instance_security_policy_update`, `approve`,
//!   `cancel`, `reject`, `trust_keyset_version_create`) and outcomes
//!   (`pending`, `applied`, `cancelled`, `rejected`, `success`,
//!   `success_single_actor`), and the event times at the approve's clock
//!   sample (D28): both positives,
//!   `a48_neg_a_cancelled_or_rejected_toggle_never_applies` and
//!   `a48_neg_single_actor_mode_does_not_let_a_trust_admin_write_alone`;
//! - the startup mirror's picks (`docs/proposals/mirror-revision-rule.md`,
//!   sections 3, 4 and 6, O3 and O4, "S8 implemented"): its event actions
//!   (`instance_security_policy.create`, `.change_sink` and `.mirror`),
//!   their system actor, outcome `success` and revisions (none and 1 for
//!   the insert, the row's kept revision as both otherwise), `change_sink`
//!   before `mirror`, the revision a mirror write keeps, and a new digest
//!   with no validation time:
//!   `a48_pos_the_startup_mirror_sets_single_actor_mode_and_one_admin_toggles_at_once`,
//!   `a48_pos_a_pending_toggle_survives_a_mirror_resync`,
//!   `a48_neg_a_mirror_write_never_bumps_the_revision_or_takes_a_security_admin_s_place`
//!   and, for the validation time,
//!   `a48_pos_single_actor_mode_lets_one_security_admin_toggle_at_once`.
//!
//! # Not expressible through the library, so not tested
//!
//! - **An online write to `single_actor_mode` or the audit sink fields.**
//!   No online path writes them: there is no endpoint, the toggle's writer
//!   of the policy row (`set_widening_second_approver`) is crate-private
//!   and writes only `widening_second_approver` and the revision, and the
//!   one writer of the mirrored columns is the startup mirror, which runs
//!   at the server's start, before it serves. The positives check that the
//!   toggle, applied at once or approved, leaves `single_actor_mode` and
//!   the sink fields as they were; the refusal of an online write to them
//!   needs the operator endpoint and is pending (IR-053; T13.3, T13.8).
//! - **`single_actor_mode` from the deployment's variables.** A start here
//!   is the library's [`mirror::sync`] given a [`Deployment`]: the
//!   variable `SKYOAUTH_SINGLE_ACTOR_MODE`, the sink's variables, the
//!   server binary's start and the sink's background validation (which
//!   writes `audit_sink_validated_at`) are not driven here. They have
//!   service tests only (`service/tests/serve_policy_mirror.rs`,
//!   `serve_audit_sink.rs` and `policy_mirror.rs`).
//!
//! **Missing, so not a claim.** A48 M1a needs its row end to end on the
//! workload chain: the full chain from an empty installation through the
//! operator API with no SQL, the OP harness component
//! (`skyoauth-operator`, T13.10) as the client and the service-local
//! verifier (T13.3), each step of that chain refused without its role
//! (tenants, audiences, sources, grants; T13.2, T13.8), and the toggle
//! through the operator endpoints, with the request layer they need
//! (generated IDs, T10.2; the role of each endpoint; T13.3). None of that
//! is built. The read path of a pending operation (OQ-API-14; proposal Q1
//! ruled) and
//! the external audit sink to which T13.3 emits admin-operation events
//! (OQ-TM-12) are not tested here either. A48's M1b stage, "human", is not
//! touched.
//!
//! # Overlap
//!
//! The flow's own tests are the service tests of
//! `service/tests/operation_approval.rs` (and, for the gated trust kinds,
//! `keyset_approval.rs` and `source_approval.rs`): the digest and its
//! recomputation, the echo, the clock sample, plan integrity, the policy
//! row's locks and races, and `UnsupportedIsolation`. They claim no
//! scenario and count for nothing (layout §1). This module is the
//! scenario slice of A48's row: observable results only (the policy row,
//! the operation's outcome and the audit events), with the operators and
//! the toggle the row names. The mirror's own tests are the service tests
//! of `service/tests/policy_mirror.rs` (S8): the new tests here repeat
//! three of their cases (a pending toggle across a re-sync, the mode a
//! toggle runs in after a restart, an operator toggle that still bumps)
//! on A48's fixture and operators, through the toggle's full flow. The
//! operator kinds' own tests are the service tests of
//! `service/tests/operator_approval.rs` (S5c): the plans and digests, the
//! lock order, the D14 refusals, the runtime role and the narrowing
//! writes, which the tests here do not repeat. Their approver, cancel,
//! reject, consumed and plan-integrity cases overlap the operator-kind
//! tests here, which repeat them on A48's fixture over all four kinds, with
//! the whole ledger compared (the policy row, the operations, the events
//! and every operator row), and add the replay by a second approver, the
//! expiry, the tenant paths and the taken IDs.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, OperatorKey, RoleBindingCreate},
    identity::canonical_public_identity,
    ids::{IdGenerator, IdKind, test_support::SequentialIds},
    jwk::DEFAULT_ALLOWED_ALGORITHMS,
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, Gated,
        OperationKind, PendingOperation, PreparedApproval, RevokeIds, Submission,
        approve_operation, cancel_operation, prepare_approval, reject_operation,
        submit_widening_toggle,
    },
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, AdminRoleBindingChanges, AdministrativeOperation, AuditActor,
            BootstrapRequest, ChainVerdict, InstanceSecurityPolicy, NewAdminCredential,
            NewAdminIdentity, NewAdminRoleBinding, NewTenant, NewTrustKeyset, RegistryError,
            Status, TrustKeysetVersion, bootstrap_instance, lock_administrative_operation,
            mirror::{self, Deployment, MirrorOutcome, MirroredSink},
        },
    },
    trust::{KeysetWriteError, NewKeysetVersion, submit_create_version, validate_upload},
};

/// The instance ID of a fixture bootstrapped with no start before it
/// ([`Policy::Bootstrapped`]): a lowercase UUIDv7 (IR-057). A mirrored row
/// has the mirror's own.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";

/// The bootstrap event, which [`events`] leaves out.
const BOOTSTRAP_EVENT: &str = "aud_bootstrap";

/// The keys (`public_identity`) of the fixture's credentials.
const FIRST: &str = "spki-sha256:first";
const REQ: &str = "spki-sha256:req";
const REQ_B: &str = "spki-sha256:req-b";
const SEC: &str = "spki-sha256:sec";
const SEC_2: &str = "spki-sha256:sec-2";
const AUDITOR: &str = "spki-sha256:auditor";
const TRUST: &str = "spki-sha256:trust";
/// Registered for nobody.
const UNKNOWN: &str = "spki-sha256:unknown";

const INSTANCE: ApprovalScope<'static> = ApprovalScope::Instance;

/// The pending operation's lifetime in microseconds (24 hours;
/// `skyoauth_service::operation::PENDING_OPERATION_TTL`).
const DAY: u64 = 86_400_000_000;

/// Microseconds from the epoch of [`at`]`(0)`: a whole microsecond, so
/// every stored time equals the time given.
const T0: u64 = 1_790_000_000_123_456;

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

/// The approve's clock, set by the test (D28).
struct FixedClock(SystemTime);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// The policy row the fixture starts from.
#[derive(Clone, Copy)]
enum Policy {
    /// No start before bootstrap: the row bootstrap inserts, both flags
    /// off, no audit sink, with [`INSTANCE_ID`].
    Bootstrapped,
    /// The row a start with `single_actor_mode` as given and the sink
    /// [`SINK`] mirrors before bootstrap ([`start`], the event IDs of seed
    /// 1, at [`at`]`(0)`): the configured values, no validation time, the
    /// flag off, revision 1 and an `instance_id` of the mirror's; bootstrap
    /// adopts it with that `instance_id`.
    Mirrored { single_actor_mode: bool },
}

/// The configuration digests of two audit sinks a start may mirror
/// (`SinkConfig::digest`; any 32 bytes do, since nothing here validates
/// a sink).
const SINK: [u8; 32] = [0x5a; 32];
const SINK_2: [u8; 32] = [0xa5; 32];

/// The bound of a start's mirror transaction (`lock_timeout` and
/// `statement_timeout`; the server passes its acquire timeout). Nothing
/// here waits for it: no other transaction holds the row at a start.
const BOUND: Duration = Duration::from_secs(30);

/// A start of the server whose deployment configures `single_actor_mode`
/// and the sink whose digest is `sink` (`None`: no sink), at `now`: the
/// startup mirror, [`mirror::sync`], as `serve()` calls it, on a pool of a
/// fresh login of the test database's runtime role (the server's role),
/// closed after it, with the audit event IDs of [`SequentialIds`] of
/// `seed` ([`mirror_event_id`]). One seed per start of a test, so no two
/// starts give the same ID.
async fn start(
    db: &mut TestDb,
    single_actor_mode: bool,
    sink: Option<[u8; 32]>,
    seed: u64,
    now: SystemTime,
) -> MirrorOutcome {
    let deployment = Deployment {
        single_actor_mode,
        sink: match sink {
            None => MirroredSink::Absent,
            Some(digest) => MirroredSink::Configured { digest },
        },
    };
    let (_, runtime) = db.runtime_pool(1).await;
    let outcome = mirror::sync(
        &runtime,
        &deployment,
        &SequentialIds::with_seed(seed),
        now,
        BOUND,
    )
    .await
    .expect("the startup mirror");
    runtime.close().await;
    outcome
}

/// The `n`th audit event ID (from 1) of the start with `seed`.
fn mirror_event_id(seed: u64, n: usize) -> String {
    let ids = SequentialIds::with_seed(seed);
    let mut id = String::new();
    for _ in 0..n {
        id = ids.new_id(IdKind::AuditEvent).unwrap();
    }
    id
}

/// One enabled operator `admin` with the credential `crd_<admin>` (`key`)
/// and the enabled bindings `(id, role, tenant)`.
async fn operator(
    pool: &PgPool,
    admin: &str,
    key: &str,
    bindings: &[(&str, AdminRole, Option<&str>)],
) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    credential(pool, &format!("crd_{admin}"), admin, key).await;
    for &(id, role, tenant_id) in bindings {
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: id.into(),
                admin_id: admin.into(),
                role,
                tenant_id: tenant_id.map(Into::into),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
}

async fn credential(pool: &PgPool, id: &str, admin: &str, key: &str) {
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: id.into(),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// A fresh database with the instance bootstrapped from `policy`, the
/// tenant `ten_a` and the operators of the module docs.
async fn fixture(policy: Policy) -> (TestDb, PgPool) {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let instance_id = match policy {
        Policy::Bootstrapped => INSTANCE_ID.to_owned(),
        Policy::Mirrored { single_actor_mode } => {
            let outcome = start(&mut db, single_actor_mode, Some(SINK), 1, at(0)).await;
            assert!(outcome.created, "{outcome:?}");
            outcome.instance_id
        }
    };
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: &instance_id,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: FIRST,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &[0x11; 32],
            audit_event_id: BOOTSTRAP_EVENT,
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_a".into(),
            name: "Tenant A".into(),
            secret_namespace: "ns_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let sec = AdminRole::SecurityAdmin;
    operator(&pool, "adm_req", REQ, &[("rb_req", sec, None)]).await;
    credential(&pool, "crd_adm_req_b", "adm_req", REQ_B).await;
    operator(&pool, "adm_sec", SEC, &[("rb_sec", sec, None)]).await;
    operator(&pool, "adm_sec2", SEC_2, &[("rb_sec2", sec, None)]).await;
    operator(
        &pool,
        "adm_aud",
        AUDITOR,
        &[("rb_aud", AdminRole::Auditor, None)],
    )
    .await;
    operator(
        &pool,
        "adm_trust",
        TRUST,
        &[("rb_trust", AdminRole::TrustAdmin, Some("ten_a"))],
    )
    .await;
    (db, pool)
}

/// [`submit`] with `acknowledge_widening`: turning the setting off needs it
/// (the user's ruling, 2026-11-24); a request that turns it on is never
/// widening, so there the flag is accepted and ignored (D2).
async fn request(
    pool: &PgPool,
    key: &str,
    op: &str,
    revision: i64,
    value: bool,
    now: SystemTime,
) -> Result<Gated<InstanceSecurityPolicy>, ApprovalError> {
    submit(pool, key, op, revision, value, true, now).await
}

/// Requests the toggle to `value` at the policy's `revision` with `key`,
/// as the operation `op` recorded by the event `evt_<op>`, with
/// `acknowledge_widening` set to `acknowledge`, at `now`, in a transaction
/// committed either way.
async fn submit(
    pool: &PgPool,
    key: &str,
    op: &str,
    revision: i64,
    value: bool,
    acknowledge: bool,
    now: SystemTime,
) -> Result<Gated<InstanceSecurityPolicy>, ApprovalError> {
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity: key,
            acknowledge_widening: acknowledge,
            operation_id: op,
            event_id: &event_id,
            now,
        },
        revision,
        value,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// [`request`], which must go pending.
async fn pending(
    pool: &PgPool,
    key: &str,
    op: &str,
    revision: i64,
    value: bool,
    now: SystemTime,
) -> PendingOperation {
    match request(pool, key, op, revision, value, now).await {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("{op}: not pending: {other:?}"),
    }
}

/// [`prepare_approval`] of `op` by `key` on `scope` at `now`.
async fn prepare_on(
    pool: &PgPool,
    key: &str,
    scope: ApprovalScope<'_>,
    op: &str,
    now: SystemTime,
) -> Result<PreparedApproval, ApprovalError> {
    prepare_approval(pool, key, scope, op, DEFAULT_ALLOWED_ALGORITHMS, now).await
}

/// [`prepare_on`] the instance path.
async fn prepare(
    pool: &PgPool,
    key: &str,
    op: &str,
    now: SystemTime,
) -> Result<PreparedApproval, ApprovalError> {
    prepare_on(pool, key, INSTANCE, op, now).await
}

/// [`approve_on`] the instance path.
async fn approve(
    pool: &PgPool,
    key: &str,
    prepared: &PreparedApproval,
    pending: &PendingOperation,
    now: SystemTime,
) -> Result<Applied, ApprovalError> {
    approve_on(pool, key, INSTANCE, prepared, pending, now).await
}

/// Approves `prepared` with `key` on `scope`, echoing `pending`, with the
/// clock at `now`, in a transaction committed either way. The IDs it
/// writes are `appr_<op>`, `evt_appr_<op>` and `evt_write_<op>`.
async fn approve_on(
    pool: &PgPool,
    key: &str,
    scope: ApprovalScope<'_>,
    prepared: &PreparedApproval,
    pending: &PendingOperation,
    now: SystemTime,
) -> Result<Applied, ApprovalError> {
    let op = prepared.operation_id();
    let (approve_operation_id, approve_event_id, write_event_id) = (
        format!("appr_{op}"),
        format!("evt_appr_{op}"),
        format!("evt_write_{op}"),
    );
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_operation(
        &mut transaction,
        key,
        scope,
        prepared,
        &ApprovalEcho {
            request_digest: pending.request_digest,
            expected_revision: pending.expected_revision,
        },
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &FixedClock(now),
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

#[derive(Clone, Copy)]
enum Revocation {
    Cancel,
    Reject,
}

/// A cancel or a reject of `op` by `key` on `scope` at `now`, in a
/// transaction committed either way. The IDs it writes are `<kind>_<op>`
/// and `evt_<kind>_<op>`.
async fn revoke(
    pool: &PgPool,
    revocation: Revocation,
    key: &str,
    scope: ApprovalScope<'_>,
    op: &str,
    now: SystemTime,
) -> Result<(), ApprovalError> {
    let name = match revocation {
        Revocation::Cancel => "cancel",
        Revocation::Reject => "reject",
    };
    let (revoking_operation_id, event_id) = (format!("{name}_{op}"), format!("evt_{name}_{op}"));
    let ids = RevokeIds {
        revoking_operation_id: &revoking_operation_id,
        event_id: &event_id,
    };
    let mut transaction = pool.begin().await.unwrap();
    let result = match revocation {
        Revocation::Cancel => cancel_operation(&mut transaction, key, scope, op, &ids, now).await,
        Revocation::Reject => reject_operation(&mut transaction, key, scope, op, &ids, now).await,
    };
    transaction.commit().await.unwrap();
    result
}

async fn cancel(pool: &PgPool, key: &str, op: &str, now: SystemTime) -> Result<(), ApprovalError> {
    revoke(pool, Revocation::Cancel, key, INSTANCE, op, now).await
}

async fn reject(pool: &PgPool, key: &str, op: &str, now: SystemTime) -> Result<(), ApprovalError> {
    revoke(pool, Revocation::Reject, key, INSTANCE, op, now).await
}

/// `result` is the error whose `Debug` is `expected` (fixed text per
/// variant; `ApprovalError` prints no value of the request).
#[track_caller]
fn refused<T: std::fmt::Debug>(result: Result<T, ApprovalError>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

async fn policy(pool: &PgPool) -> InstanceSecurityPolicy {
    registry::get_instance_security_policy(pool).await.unwrap()
}

/// The operation `id`, read under its lock in a transaction rolled back,
/// or `None`.
async fn find_operation(pool: &PgPool, id: &str) -> Option<AdministrativeOperation> {
    let mut transaction = pool.begin().await.unwrap();
    let row = lock_administrative_operation(&mut transaction, id)
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    row
}

async fn operation(pool: &PgPool, id: &str) -> AdministrativeOperation {
    find_operation(pool, id)
        .await
        .unwrap_or_else(|| panic!("no operation {id}"))
}

/// The operation's outcome, consumed and revoked times, and revoking
/// operation.
type State = (
    String,
    Option<SystemTime>,
    Option<SystemTime>,
    Option<String>,
);

async fn state(pool: &PgPool, id: &str) -> State {
    let row = operation(pool, id).await;
    (
        row.outcome,
        row.consumed_at,
        row.revoked_at,
        row.revocation_operation_id,
    )
}

fn open() -> State {
    ("pending".into(), None, None, None)
}

/// An audit event as stored: ID, actor, action, object, revisions,
/// outcome, and its time in microseconds after [`at`]`(0)`.
type Event = (
    String,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    String,
    i64,
);

#[allow(clippy::too_many_arguments)]
fn event(
    id: &str,
    actor: &str,
    action: &str,
    object_id: &str,
    previous_revision: Option<i64>,
    new_revision: Option<i64>,
    outcome: &str,
    micros: u64,
) -> Event {
    (
        id.into(),
        AuditActor::Operator(actor.into()).canonical_json(),
        action.into(),
        object_id.into(),
        previous_revision,
        new_revision,
        outcome.into(),
        i64::try_from(micros).unwrap(),
    )
}

/// The `administrative_operation.create` event of a request at `at(micros)`.
fn created(op: &str, micros: u64) -> Event {
    event(
        &format!("evt_{op}"),
        "adm_req",
        "administrative_operation.create",
        op,
        None,
        Some(1),
        "success",
        micros,
    )
}

/// A startup mirror's event of `action` on the policy row `instance_id`
/// (section 6 of the mirror proposal): `id` ([`mirror_event_id`]), the
/// system actor, `previous_revision` and `new_revision` (the row's kept
/// revision as both, O3; none and 1 for the insert), outcome `success`.
fn mirrored(
    id: String,
    action: &str,
    instance_id: &str,
    previous_revision: Option<i64>,
    new_revision: i64,
    micros: u64,
) -> Event {
    (
        id,
        AuditActor::System.canonical_json(),
        action.into(),
        instance_id.into(),
        previous_revision,
        Some(new_revision),
        "success".into(),
        i64::try_from(micros).unwrap(),
    )
}

/// The events after the bootstrap event, in chain order: neither the
/// bootstrap event nor a start's events before it ([`startup_events`]).
/// Read-only SQL: the registry reads no audit event back.
async fn events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT id, actor, action, object_id, previous_revision, new_revision, outcome, \
         (extract(epoch FROM timestamp) * 1000000)::bigint - $2 \
         FROM audit_event \
         WHERE sequence > (SELECT sequence FROM audit_event WHERE id = $1) ORDER BY sequence",
    )
    .bind(BOOTSTRAP_EVENT)
    .bind(i64::try_from(T0).unwrap())
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The events before the bootstrap event, in chain order: those of the
/// fixture's start. Read-only SQL, as [`events`].
async fn startup_events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT id, actor, action, object_id, previous_revision, new_revision, outcome, \
         (extract(epoch FROM timestamp) * 1000000)::bigint - $2 \
         FROM audit_event \
         WHERE sequence < (SELECT sequence FROM audit_event WHERE id = $1) ORDER BY sequence",
    )
    .bind(BOOTSTRAP_EVENT)
    .bind(i64::try_from(T0).unwrap())
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Every operation ID, byte-wise. Read-only SQL: the registry lists no
/// operations.
async fn operation_ids(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT id FROM administrative_operation ORDER BY id COLLATE \"C\"")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// What a refused call must leave unchanged: the policy row, the
/// operations and the events.
async fn written(pool: &PgPool) -> (InstanceSecurityPolicy, Vec<String>, Vec<Event>) {
    (
        policy(pool).await,
        operation_ids(pool).await,
        events(pool).await,
    )
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = registry::verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

/// The policy's flag and revision.
fn flag(policy: &InstanceSecurityPolicy) -> (i64, bool) {
    (policy.revision, policy.widening_second_approver)
}

/// The columns no online write may change (IR-053).
fn deployment(
    policy: &InstanceSecurityPolicy,
) -> (bool, Option<Vec<u8>>, Option<SystemTime>, String) {
    (
        policy.single_actor_mode,
        policy.audit_sink_config_digest.clone(),
        policy.audit_sink_validated_at,
        policy.instance_id.clone(),
    )
}

#[tokio::test]
async fn a48_pos_a_distinct_security_admin_approval_applies_the_toggle() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let before = policy(&pool).await;
    assert_eq!(flag(&before), (1, false));
    assert_eq!(deployment(&before), (false, None, None, INSTANCE_ID.into()));

    // The request is a pending operation and changes nothing.
    let on = pending(&pool, REQ, "op_on", 1, true, at(0)).await;
    assert_eq!(on.id, "op_on");
    assert_eq!(on.kind, OperationKind::InstanceSecurityPolicyUpdate);
    assert_eq!(on.expected_revision, 1);
    assert_eq!(on.expires_at, at(DAY));
    assert_eq!(policy(&pool).await, before);
    assert_eq!(state(&pool, "op_on").await, open());
    let request_row = operation(&pool, "op_on").await;
    assert_eq!(
        (
            request_row.tenant_id.as_deref(),
            request_row.actor_id.as_str(),
            request_row.kind.as_str(),
        ),
        (None, "adm_req", "instance_security_policy_update")
    );
    assert_eq!(events(&pool).await, [created("op_on", 0)]);

    // Another security_admin's approval applies it, at its clock sample.
    let prepared = prepare(&pool, SEC, "op_on", at(1)).await.unwrap();
    assert_eq!(prepared.kind(), OperationKind::InstanceSecurityPolicyUpdate);
    let applied = approve(&pool, SEC, &prepared, &on, at(10)).await.unwrap();
    let after = policy(&pool).await;
    assert_eq!(applied, Applied::InstanceSecurityPolicy(after.clone()));
    assert_eq!(flag(&after), (2, true));
    assert_eq!(deployment(&after), deployment(&before));
    assert_eq!(
        state(&pool, "op_on").await,
        ("applied".into(), Some(at(10)), None, None)
    );
    let approval = operation(&pool, "appr_op_on").await;
    assert_eq!(
        (
            approval.kind.as_str(),
            approval.actor_id.as_str(),
            approval.approves_operation_id.as_deref(),
            approval.outcome.as_str(),
            approval.request_digest.as_slice(),
        ),
        (
            "approve",
            "adm_sec",
            Some("op_on"),
            "success",
            on.request_digest.as_bytes().as_slice(),
        )
    );
    assert_eq!(
        events(&pool).await,
        [
            created("op_on", 0),
            event(
                "evt_appr_op_on",
                "adm_sec",
                "administrative_operation.approve",
                "op_on",
                Some(1),
                Some(2),
                "success",
                10
            ),
            event(
                "evt_write_op_on",
                "adm_req",
                "instance_security_policy.update",
                INSTANCE_ID,
                Some(1),
                Some(2),
                "success",
                10
            ),
        ]
    );

    // Turning it off is gated the same way; the bootstrap's operator, a
    // security_admin too, approves it.
    let off = pending(&pool, REQ_B, "op_off", 2, false, at(20)).await;
    assert_eq!(policy(&pool).await, after);
    assert_eq!(state(&pool, "op_off").await, open());
    let prepared = prepare(&pool, FIRST, "op_off", at(21)).await.unwrap();
    approve(&pool, FIRST, &prepared, &off, at(30))
        .await
        .unwrap();
    let last = policy(&pool).await;
    assert_eq!(flag(&last), (3, false));
    assert_eq!(deployment(&last), deployment(&before));
    assert_eq!(operation(&pool, "appr_op_off").await.actor_id, "adm_first");
    assert_eq!(
        events(&pool).await[3..],
        [
            created("op_off", 20),
            event(
                "evt_appr_op_off",
                "adm_first",
                "administrative_operation.approve",
                "op_off",
                Some(1),
                Some(2),
                "success",
                30
            ),
            event(
                "evt_write_op_off",
                "adm_req",
                "instance_security_policy.update",
                INSTANCE_ID,
                Some(2),
                Some(3),
                "success",
                30
            ),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_pos_single_actor_mode_lets_one_security_admin_toggle_at_once() {
    let (db, pool) = fixture(Policy::Mirrored {
        single_actor_mode: true,
    })
    .await;
    let before = policy(&pool).await;
    assert_eq!(flag(&before), (1, false));
    // As the start mirrored it: the sink's digest, and no validation time
    // until the sink's background validation writes one (O4).
    let (single_actor_mode, digest, validated_at, instance_id) = deployment(&before);
    assert!(single_actor_mode);
    assert_eq!((digest, validated_at), (Some(SINK.to_vec()), None));

    for (revision, value) in [(1, true), (2, false)] {
        let op = format!("op_{revision}");
        let micros = u64::try_from(revision).unwrap();
        let Ok(Gated::Applied(row)) = request(&pool, REQ, &op, revision, value, at(micros)).await
        else {
            panic!("{op}: not applied at once");
        };
        assert_eq!(row, policy(&pool).await);
        assert_eq!(flag(&row), (revision + 1, value));
        assert_eq!(deployment(&row), deployment(&before));
        assert_eq!(find_operation(&pool, &op).await, None);
    }
    assert_eq!(
        events(&pool).await,
        [
            event(
                "evt_op_1",
                "adm_req",
                "instance_security_policy.update",
                &instance_id,
                Some(1),
                Some(2),
                "success_single_actor",
                1
            ),
            event(
                "evt_op_2",
                "adm_req",
                "instance_security_policy.update",
                &instance_id,
                Some(2),
                Some(3),
                "success_single_actor",
                2
            ),
        ]
    );
    assert_eq!(operation_ids(&pool).await, Vec::<String>::new());

    // The one actor must still be an instance security_admin.
    let unchanged = written(&pool).await;
    for key in [TRUST, AUDITOR, UNKNOWN] {
        refused(
            request(&pool, key, "op_x", 3, true, at(5)).await,
            "Unauthorized",
        );
    }
    assert_eq!(written(&pool).await, unchanged);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_a_toggle_without_a_distinct_approver_never_applies() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let before = policy(&pool).await;
    let on = pending(&pool, REQ, "op_on", 1, true, at(0)).await;
    assert_eq!(on.expires_at, at(DAY));
    let unchanged = written(&pool).await;
    assert_eq!(unchanged.0, before);

    // A preparation a microsecond before the expiry still succeeds, and an
    // approval with it is refused from the expiry on.
    let prepared = prepare(&pool, SEC, "op_on", at(DAY - 1)).await.unwrap();
    refused(
        prepare(&pool, SEC, "op_on", at(DAY)).await,
        "NotApprovable(Expired)",
    );
    for now in [at(DAY), at(DAY + 1), at(2 * DAY)] {
        refused(
            approve(&pool, SEC, &prepared, &on, now).await,
            "NotApprovable(Expired)",
        );
    }
    assert_eq!(written(&pool).await, unchanged);
    // Expired, the operation stays pending (D22), and the flag stays off.
    assert_eq!(state(&pool, "op_on").await, open());
    assert_eq!(flag(&policy(&pool).await), (1, false));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_self_approval_of_the_toggle_is_refused() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let on = pending(&pool, REQ, "op_on", 1, true, at(0)).await;
    let prepared = prepare(&pool, SEC, "op_on", at(1)).await.unwrap();
    // The bootstrap's operator requests too.
    let first_on = pending(&pool, FIRST, "op_first", 1, true, at(2)).await;
    let first_prepared = prepare(&pool, SEC, "op_first", at(3)).await.unwrap();
    let unchanged = written(&pool).await;

    for (key, op, prepared, pending) in [
        (REQ, "op_on", &prepared, &on),
        (REQ_B, "op_on", &prepared, &on),
        (FIRST, "op_first", &first_prepared, &first_on),
    ] {
        refused(prepare(&pool, key, op, at(4)).await, "SelfApproval");
        refused(
            approve(&pool, key, prepared, pending, at(5)).await,
            "SelfApproval",
        );
        refused(reject(&pool, key, op, at(6)).await, "SelfApproval");
    }
    assert_eq!(written(&pool).await, unchanged);
    assert_eq!(state(&pool, "op_on").await, open());
    assert_eq!(state(&pool, "op_first").await, open());

    // Another security_admin may.
    approve(&pool, SEC, &prepared, &on, at(10)).await.unwrap();
    assert_eq!(flag(&policy(&pool).await), (2, true));
    assert_eq!(operation(&pool, "appr_op_on").await.actor_id, "adm_sec");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_approver_without_security_admin_is_refused() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let sec = AdminRole::SecurityAdmin;
    // security_admins who lose their authority after preparing.
    operator(
        &pool,
        "adm_lapsed",
        "spki-sha256:lapsed",
        &[("rb_lapsed", sec, None)],
    )
    .await;
    operator(
        &pool,
        "adm_revoked",
        "spki-sha256:revoked",
        &[("rb_revoked", sec, None)],
    )
    .await;
    operator(
        &pool,
        "adm_off",
        "spki-sha256:off",
        &[("rb_off", sec, None)],
    )
    .await;
    let on = pending(&pool, REQ, "op_on", 1, true, at(0)).await;
    let prepared = prepare(&pool, SEC, "op_on", at(1)).await.unwrap();
    let mut lost = Vec::new();
    for key in [
        "spki-sha256:lapsed",
        "spki-sha256:revoked",
        "spki-sha256:off",
    ] {
        lost.push((key, prepare(&pool, key, "op_on", at(1)).await.unwrap()));
    }
    let binding = registry::get_admin_role_binding(&pool, "rb_lapsed")
        .await
        .unwrap();
    registry::test_support::update_admin_role_binding(
        &pool,
        "rb_lapsed",
        binding.revision,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::revoke_admin_credential(&pool, "crd_adm_revoked", at(2))
        .await
        .unwrap();
    registry::test_support::disable_admin_identity(&pool, "adm_off")
        .await
        .unwrap();
    let unchanged = written(&pool).await;

    for key in [
        TRUST,
        AUDITOR,
        UNKNOWN,
        "spki-sha256:lapsed",
        "spki-sha256:revoked",
        "spki-sha256:off",
    ] {
        refused(prepare(&pool, key, "op_on", at(3)).await, "Unauthorized");
        refused(
            approve(&pool, key, &prepared, &on, at(4)).await,
            "Unauthorized",
        );
        refused(reject(&pool, key, "op_on", at(5)).await, "Unauthorized");
    }
    // With its own preparation, made while it held the role.
    for (key, own) in &lost {
        refused(approve(&pool, key, own, &on, at(6)).await, "Unauthorized");
    }
    // The trust_admin on its own tenant's path: an approver is an instance
    // security_admin on every path.
    let ten_a = ApprovalScope::Tenant("ten_a");
    refused(
        prepare_on(&pool, TRUST, ten_a, "op_on", at(7)).await,
        "Unauthorized",
    );
    refused(
        approve_on(&pool, TRUST, ten_a, &prepared, &on, at(7)).await,
        "Unauthorized",
    );
    refused(
        revoke(&pool, Revocation::Reject, TRUST, ten_a, "op_on", at(7)).await,
        "Unauthorized",
    );
    assert_eq!(written(&pool).await, unchanged);
    assert_eq!(state(&pool, "op_on").await, open());

    approve(&pool, SEC, &prepared, &on, at(10)).await.unwrap();
    assert_eq!(flag(&policy(&pool).await), (2, true));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_each_toggle_step_without_its_role_is_refused() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let empty = written(&pool).await;
    // The request.
    for key in [TRUST, AUDITOR, UNKNOWN] {
        refused(
            request(&pool, key, "op_x", 1, true, at(0)).await,
            "Unauthorized",
        );
    }
    assert_eq!(written(&pool).await, empty);
    assert_eq!(find_operation(&pool, "op_x").await, None);

    // The cancel.
    let on = pending(&pool, REQ, "op_on", 1, true, at(1)).await;
    let prepared = prepare(&pool, SEC, "op_on", at(2)).await.unwrap();
    let unchanged = written(&pool).await;
    for key in [TRUST, AUDITOR, UNKNOWN] {
        refused(cancel(&pool, key, "op_on", at(3)).await, "Unauthorized");
    }
    assert_eq!(written(&pool).await, unchanged);

    // The requester without its role: its cancel, and an approval of what
    // it requested (proposal Q5; D21).
    let binding = registry::get_admin_role_binding(&pool, "rb_req")
        .await
        .unwrap();
    registry::test_support::update_admin_role_binding(
        &pool,
        "rb_req",
        binding.revision,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    let unchanged = written(&pool).await;
    for key in [REQ, REQ_B] {
        refused(cancel(&pool, key, "op_on", at(4)).await, "Unauthorized");
    }
    refused(
        approve(&pool, SEC, &prepared, &on, at(5)).await,
        "RequesterNotAuthorized",
    );
    assert_eq!(written(&pool).await, unchanged);
    assert_eq!(state(&pool, "op_on").await, open());
    assert_eq!(flag(&policy(&pool).await), (1, false));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_a_cancelled_or_rejected_toggle_never_applies() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let before = policy(&pool).await;
    let cancelled = pending(&pool, REQ, "op_c", 1, true, at(0)).await;
    let rejected = pending(&pool, REQ, "op_r", 1, true, at(1)).await;
    let prepared_c = prepare(&pool, SEC, "op_c", at(2)).await.unwrap();
    let prepared_r = prepare(&pool, SEC_2, "op_r", at(2)).await.unwrap();

    // The wrong actors: a cancel is the requester's, a reject another
    // security_admin's.
    let unchanged = written(&pool).await;
    for key in [SEC, SEC_2, FIRST] {
        refused(cancel(&pool, key, "op_c", at(3)).await, "Unauthorized");
    }
    for key in [REQ, REQ_B] {
        refused(reject(&pool, key, "op_r", at(3)).await, "SelfApproval");
    }
    assert_eq!(written(&pool).await, unchanged);

    cancel(&pool, REQ_B, "op_c", at(5)).await.unwrap();
    reject(&pool, SEC, "op_r", at(6)).await.unwrap();
    assert_eq!(
        state(&pool, "op_c").await,
        (
            "cancelled".into(),
            None,
            Some(at(5)),
            Some("cancel_op_c".into())
        )
    );
    assert_eq!(
        state(&pool, "op_r").await,
        (
            "rejected".into(),
            None,
            Some(at(6)),
            Some("reject_op_r".into())
        )
    );
    for (id, actor, kind) in [
        ("cancel_op_c", "adm_req", "cancel"),
        ("reject_op_r", "adm_sec", "reject"),
    ] {
        let row = operation(&pool, id).await;
        assert_eq!(
            (
                row.actor_id.as_str(),
                row.kind.as_str(),
                row.outcome.as_str()
            ),
            (actor, kind, "success")
        );
    }
    assert_eq!(
        events(&pool).await,
        [
            created("op_c", 0),
            created("op_r", 1),
            event(
                "evt_cancel_op_c",
                "adm_req",
                "administrative_operation.cancel",
                "op_c",
                Some(1),
                Some(2),
                "success",
                5
            ),
            event(
                "evt_reject_op_r",
                "adm_sec",
                "administrative_operation.reject",
                "op_r",
                Some(1),
                Some(2),
                "success",
                6
            ),
        ]
    );

    // Neither then applies, nor is revoked again.
    let unchanged = written(&pool).await;
    for (op, key, prepared, pending) in [
        ("op_c", SEC, &prepared_c, &cancelled),
        ("op_r", SEC_2, &prepared_r, &rejected),
    ] {
        refused(
            prepare(&pool, key, op, at(7)).await,
            "NotApprovable(Revoked)",
        );
        refused(
            approve(&pool, key, prepared, pending, at(8)).await,
            "NotApprovable(Revoked)",
        );
        refused(
            cancel(&pool, REQ, op, at(9)).await,
            "NotApprovable(Revoked)",
        );
        refused(
            reject(&pool, SEC_2, op, at(9)).await,
            "NotApprovable(Revoked)",
        );
    }
    assert_eq!(written(&pool).await, unchanged);
    assert_eq!(policy(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_refusals_come_in_the_flows_order() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    // op_done: applied. op_late: pending, prepared after its expiry.
    let done = pending(&pool, REQ, "op_done", 1, true, at(0)).await;
    let prepared = prepare(&pool, SEC, "op_done", at(1)).await.unwrap();
    approve(&pool, SEC, &prepared, &done, at(2)).await.unwrap();
    pending(&pool, REQ, "op_late", 2, false, at(3)).await;
    let late = at(3 + DAY);
    let unchanged = written(&pool).await;

    let ten_a = ApprovalScope::Tenant("ten_a");
    for (key, scope, op, now, expected) in [
        // The approver before the operation is looked up.
        (UNKNOWN, INSTANCE, "op_none", at(4), "Unauthorized"),
        (TRUST, INSTANCE, "op_none", at(4), "Unauthorized"),
        (TRUST, INSTANCE, "op_done", at(4), "Unauthorized"),
        (SEC, INSTANCE, "op_none", at(4), "NotFound"),
        // The path's scope before the requester and the state.
        (SEC, ten_a, "op_done", at(4), "NotFound"),
        (REQ, ten_a, "op_done", at(4), "NotFound"),
        // Self-approval before the state.
        (REQ, INSTANCE, "op_done", at(4), "SelfApproval"),
        (REQ, INSTANCE, "op_late", late, "SelfApproval"),
        // Then the state.
        (SEC, INSTANCE, "op_done", at(4), "NotApprovable(Consumed)"),
        (SEC, INSTANCE, "op_late", late, "NotApprovable(Expired)"),
    ] {
        refused(prepare_on(&pool, key, scope, op, now).await, expected);
    }
    // A reject and a cancel authorize their actor before the lookup.
    for (revocation, key, op, expected) in [
        (Revocation::Reject, UNKNOWN, "op_none", "Unauthorized"),
        (Revocation::Reject, TRUST, "op_none", "Unauthorized"),
        (Revocation::Reject, SEC, "op_none", "NotFound"),
        (Revocation::Reject, REQ, "op_done", "SelfApproval"),
        (
            Revocation::Reject,
            SEC_2,
            "op_done",
            "NotApprovable(Consumed)",
        ),
        (Revocation::Cancel, TRUST, "op_none", "Unauthorized"),
        (Revocation::Cancel, REQ, "op_none", "NotFound"),
        (
            Revocation::Cancel,
            REQ,
            "op_done",
            "NotApprovable(Consumed)",
        ),
    ] {
        refused(
            revoke(&pool, revocation, key, INSTANCE, op, at(5)).await,
            expected,
        );
    }
    assert_eq!(written(&pool).await, unchanged);
    assert_eq!(state(&pool, "op_late").await, open());
    assert_eq!(flag(&policy(&pool).await), (2, true));
    db.drop([pool]).await;
}

/// The key of `adm_both`, `trust_admin` of `ten_a` and instance
/// `security_admin`.
const BOTH: &str = "spki-sha256:both";

/// The P-256 generator `G` and `2G`, as JWK coordinates: two distinct
/// public keys on the curve, so the overlap check of two enabled versions
/// finds no key under two kids.
const P256_G: (&str, &str) = (
    "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
    "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
);
const P256_2G: (&str, &str) = (
    "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg",
    "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
);

/// Submits the create of the enabled, open-ended version `id` of `ks_a`
/// with one ES256 key `kid` at `point`, by `key`, as the operation `op`
/// recorded by the event `evt_<op>`, at `now`, in a transaction committed
/// either way.
async fn create_version(
    pool: &PgPool,
    key: &str,
    op: &str,
    id: &str,
    (kid, point): (&str, (&str, &str)),
    now: SystemTime,
) -> Result<Gated<TrustKeysetVersion>, KeysetWriteError> {
    let (x, y) = point;
    let keys = validate_upload(
        json!({"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                         "kid": kid, "x": x, "y": y}]}),
        DEFAULT_ALLOWED_ALGORITHMS,
    )
    .await
    .unwrap();
    let Value::Object(provenance) = json!({"uploaded_by": key, "file": format!("{kid}.jwks.json")})
    else {
        unreachable!()
    };
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_create_version(
        &mut transaction,
        &Submission {
            public_identity: key,
            acknowledge_widening: true,
            operation_id: op,
            event_id: &event_id,
            now,
        },
        &NewKeysetVersion {
            id,
            tenant_id: "ten_a",
            keyset_id: "ks_a",
            keys: &keys,
            effective_at: at(0),
            expires_at: None,
            status: Status::Enabled,
            provenance: &provenance,
        },
        DEFAULT_ALLOWED_ALGORITHMS,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

#[tokio::test]
async fn a48_neg_single_actor_mode_does_not_let_a_trust_admin_write_alone() {
    let (db, pool) = fixture(Policy::Mirrored {
        single_actor_mode: true,
    })
    .await;
    operator(
        &pool,
        "adm_both",
        BOTH,
        &[
            ("rb_both_trust", AdminRole::TrustAdmin, Some("ten_a")),
            ("rb_both_sec", AdminRole::SecurityAdmin, None),
        ],
    )
    .await;
    registry::test_support::create_trust_keyset(
        &pool,
        &NewTrustKeyset {
            id: "ks_a".into(),
            tenant_id: "ten_a".into(),
            name: "partner".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    // The gate on, at once: the one actor is a security_admin.
    let Ok(Gated::Applied(gate)) = request(&pool, REQ, "op_gate", 1, true, at(1)).await else {
        panic!("the toggle is not applied at once");
    };
    assert!(gate.widening_second_approver && gate.single_actor_mode);
    let gated = policy(&pool).await;

    // The trust_admin alone: pending, no version written.
    let Gated::Pending(pending) = create_version(
        &pool,
        TRUST,
        "op_kv",
        "kv_trust",
        ("k-trust", P256_G),
        at(2),
    )
    .await
    .unwrap() else {
        panic!("the trust_admin's create is applied alone");
    };
    assert_eq!(pending.kind, OperationKind::TrustKeysetVersionCreate);
    assert_eq!(pending.expected_revision, 0);
    assert!(matches!(
        registry::get_trust_keyset_version(&pool, "ten_a", "kv_trust").await,
        Err(RegistryError::NotFound)
    ));
    assert_eq!(state(&pool, "op_kv").await, open());
    assert_eq!(operation(&pool, "op_kv").await.actor_id, "adm_trust");

    // An instance security_admin approves it on the tenant's path.
    let ten_a = ApprovalScope::Tenant("ten_a");
    let prepared = prepare_on(&pool, SEC, ten_a, "op_kv", at(3)).await.unwrap();
    let Applied::KeysetVersion(written_kv) =
        approve_on(&pool, SEC, ten_a, &prepared, &pending, at(4))
            .await
            .unwrap()
    else {
        panic!("the approval applied something else");
    };
    assert_eq!(
        (
            written_kv.id.as_str(),
            written_kv.status,
            written_kv.revision
        ),
        ("kv_trust", Status::Enabled, 1)
    );
    assert_eq!(
        state(&pool, "op_kv").await,
        ("applied".into(), Some(at(4)), None, None)
    );

    // An operator with both roles is applied at once, with no operation.
    let Gated::Applied(both_kv) =
        create_version(&pool, BOTH, "op_kv2", "kv_both", ("k-both", P256_2G), at(5))
            .await
            .unwrap()
    else {
        panic!("the security_admin's create is not applied at once");
    };
    assert_eq!(
        (both_kv.id.as_str(), both_kv.status, both_kv.revision),
        ("kv_both", Status::Enabled, 1)
    );
    assert_eq!(find_operation(&pool, "op_kv2").await, None);
    assert_eq!(policy(&pool).await, gated);
    assert_eq!(
        events(&pool).await[1..],
        [
            event(
                "evt_op_kv",
                "adm_trust",
                "administrative_operation.create",
                "op_kv",
                None,
                Some(1),
                "success",
                2
            ),
            event(
                "evt_appr_op_kv",
                "adm_sec",
                "administrative_operation.approve",
                "op_kv",
                Some(1),
                Some(2),
                "success",
                4
            ),
            event(
                "evt_write_op_kv",
                "adm_trust",
                "trust_keyset_version.create",
                "kv_trust",
                None,
                Some(1),
                "success",
                4
            ),
            event(
                "evt_op_kv2",
                "adm_both",
                "trust_keyset_version.create",
                "kv_both",
                None,
                Some(1),
                "success_single_actor",
                5
            ),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_a_toggle_off_without_the_acknowledgement_is_refused() {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let empty = written(&pool).await;
    assert_eq!(flag(&empty.0), (1, false));

    // False to false: refused all the same.
    refused(
        submit(&pool, REQ, "op_x", 1, false, false, at(0)).await,
        "WideningNotAcknowledged",
    );
    assert_eq!(written(&pool).await, empty);

    // Turning it on needs no acknowledgement: pending, then approved.
    let Ok(Gated::Pending(on)) = submit(&pool, REQ, "op_on", 1, true, false, at(1)).await else {
        panic!("the toggle on without the acknowledgement is not pending");
    };
    let prepared = prepare(&pool, SEC, "op_on", at(2)).await.unwrap();
    approve(&pool, SEC, &prepared, &on, at(3)).await.unwrap();
    assert_eq!(flag(&policy(&pool).await), (2, true));
    let unchanged = written(&pool).await;

    // True to false: refused after the authorization, and before the policy
    // row and any write.
    for (key, op, revision, expected) in [
        (REQ, "op_off", 2, "WideningNotAcknowledged"),
        (REQ_B, "op_off", 2, "WideningNotAcknowledged"),
        // A stale revision.
        (REQ, "op_off", 1, "WideningNotAcknowledged"),
        // An operation and event ID already taken.
        (REQ, "op_on", 2, "WideningNotAcknowledged"),
        // Without the role.
        (TRUST, "op_off", 2, "Unauthorized"),
        (UNKNOWN, "op_off", 2, "Unauthorized"),
    ] {
        refused(
            submit(&pool, key, op, revision, false, false, at(4)).await,
            expected,
        );
    }
    assert_eq!(written(&pool).await, unchanged);
    assert_eq!(find_operation(&pool, "op_off").await, None);

    // With it, the toggle off is gated as before.
    let off = pending(&pool, REQ, "op_off", 2, false, at(5)).await;
    assert_eq!(policy(&pool).await, unchanged.0);
    let prepared = prepare(&pool, SEC, "op_off", at(6)).await.unwrap();
    approve(&pool, SEC, &prepared, &off, at(7)).await.unwrap();
    assert_eq!(flag(&policy(&pool).await), (3, false));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_a_single_actor_toggle_off_without_the_acknowledgement_is_refused() {
    let (db, pool) = fixture(Policy::Mirrored {
        single_actor_mode: true,
    })
    .await;
    let empty = written(&pool).await;
    assert_eq!(flag(&empty.0), (1, false));
    assert!(empty.0.single_actor_mode);

    // False to false: refused, not applied at once.
    refused(
        submit(&pool, REQ, "op_x", 1, false, false, at(0)).await,
        "WideningNotAcknowledged",
    );
    assert_eq!(written(&pool).await, empty);

    // Turning it on needs no acknowledgement: applied at once.
    let Ok(Gated::Applied(on)) = submit(&pool, REQ, "op_on", 1, true, false, at(1)).await else {
        panic!("the toggle on without the acknowledgement is not applied at once");
    };
    assert_eq!(flag(&on), (2, true));
    let unchanged = written(&pool).await;

    // True to false: refused after the authorization, and before the policy
    // row and any write.
    for (key, op, revision, expected) in [
        (REQ, "op_off", 2, "WideningNotAcknowledged"),
        // A stale revision.
        (REQ, "op_off", 1, "WideningNotAcknowledged"),
        // An event ID already taken.
        (REQ, "op_on", 2, "WideningNotAcknowledged"),
        // Without the role.
        (TRUST, "op_off", 2, "Unauthorized"),
    ] {
        refused(
            submit(&pool, key, op, revision, false, false, at(2)).await,
            expected,
        );
    }
    assert_eq!(written(&pool).await, unchanged);

    // With it, applied at once as before.
    let Ok(Gated::Applied(off)) = request(&pool, REQ, "op_off", 2, false, at(3)).await else {
        panic!("the toggle off with the acknowledgement is not applied at once");
    };
    assert_eq!(off, policy(&pool).await);
    assert_eq!(flag(&off), (3, false));
    assert_eq!(deployment(&off), deployment(&empty.0));
    assert_eq!(
        events(&pool).await,
        [
            event(
                "evt_op_on",
                "adm_req",
                "instance_security_policy.update",
                &empty.0.instance_id,
                Some(1),
                Some(2),
                "success_single_actor",
                1
            ),
            event(
                "evt_op_off",
                "adm_req",
                "instance_security_policy.update",
                &empty.0.instance_id,
                Some(2),
                Some(3),
                "success_single_actor",
                3
            ),
        ]
    );
    assert_eq!(operation_ids(&pool).await, Vec::<String>::new());
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_pos_the_startup_mirror_sets_single_actor_mode_and_one_admin_toggles_at_once() {
    let (mut db, pool) = fixture(Policy::Mirrored {
        single_actor_mode: true,
    })
    .await;
    // The start inserted the row with the configuration, and bootstrap
    // adopted it unchanged.
    let before = policy(&pool).await;
    let id = before.instance_id.clone();
    assert_eq!(
        before,
        InstanceSecurityPolicy {
            instance_id: id.clone(),
            widening_second_approver: false,
            single_actor_mode: true,
            audit_sink_config_digest: Some(SINK.to_vec()),
            audit_sink_validated_at: None,
            revision: 1,
        }
    );
    assert_eq!(
        startup_events(&pool).await,
        [mirrored(
            mirror_event_id(1, 1),
            "instance_security_policy.create",
            &id,
            None,
            1,
            0
        )]
    );
    assert_eq!(events(&pool).await, []);

    // One security_admin's toggle applies at once.
    let Ok(Gated::Applied(row)) = request(&pool, REQ, "op_on", 1, true, at(1)).await else {
        panic!("the toggle is not applied at once");
    };
    assert_eq!(row, policy(&pool).await);
    assert_eq!(flag(&row), (2, true));
    assert_eq!(deployment(&row), deployment(&before));
    assert_eq!(find_operation(&pool, "op_on").await, None);

    // A restart whose configuration turns single_actor_mode off: the same
    // row at the same revision, the mode off.
    let outcome = start(&mut db, false, Some(SINK), 2, at(2)).await;
    assert_eq!(outcome.changed_columns(), ["single_actor_mode"]);
    assert_eq!(
        (
            outcome.instance_id.as_str(),
            outcome.revision,
            outcome.created
        ),
        (id.as_str(), 2, false)
    );
    let restarted = policy(&pool).await;
    assert_eq!(
        restarted,
        InstanceSecurityPolicy {
            single_actor_mode: false,
            ..row.clone()
        }
    );

    // The same security_admin's toggle now goes pending and changes
    // nothing, until a distinct security_admin approves it.
    let off = pending(&pool, REQ, "op_off", 2, false, at(3)).await;
    assert_eq!(off.expected_revision, 2);
    assert_eq!(policy(&pool).await, restarted);
    assert_eq!(state(&pool, "op_off").await, open());
    refused(prepare(&pool, REQ, "op_off", at(4)).await, "SelfApproval");
    let prepared = prepare(&pool, SEC, "op_off", at(4)).await.unwrap();
    approve(&pool, SEC, &prepared, &off, at(5)).await.unwrap();
    let last = policy(&pool).await;
    assert_eq!(flag(&last), (3, false));
    assert_eq!(deployment(&last), deployment(&restarted));
    assert_eq!(
        events(&pool).await,
        [
            event(
                "evt_op_on",
                "adm_req",
                "instance_security_policy.update",
                &id,
                Some(1),
                Some(2),
                "success_single_actor",
                1
            ),
            mirrored(
                mirror_event_id(2, 1),
                "instance_security_policy.mirror",
                &id,
                Some(2),
                2,
                2
            ),
            created("op_off", 3),
            event(
                "evt_appr_op_off",
                "adm_sec",
                "administrative_operation.approve",
                "op_off",
                Some(1),
                Some(2),
                "success",
                5
            ),
            event(
                "evt_write_op_off",
                "adm_req",
                "instance_security_policy.update",
                &id,
                Some(2),
                Some(3),
                "success",
                5
            ),
        ]
    );
    assert_eq!(operation_ids(&pool).await, ["appr_op_off", "op_off"]);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_pos_a_pending_toggle_survives_a_mirror_resync() {
    let (mut db, pool) = fixture(Policy::Mirrored {
        single_actor_mode: false,
    })
    .await;
    let id = policy(&pool).await.instance_id;
    // Revision N = 2: the flag on, approved.
    let on = pending(&pool, REQ, "op_on", 1, true, at(0)).await;
    let prepared = prepare(&pool, SEC, "op_on", at(1)).await.unwrap();
    approve(&pool, SEC, &prepared, &on, at(2)).await.unwrap();
    assert_eq!(flag(&policy(&pool).await), (2, true));

    // The toggle off, requested at N and prepared by a distinct
    // security_admin; then three restarts.
    let off = pending(&pool, REQ, "op_off", 2, false, at(3)).await;
    assert_eq!(off.expected_revision, 2);
    let prepared = prepare(&pool, SEC_2, "op_off", at(4)).await.unwrap();
    for (seed, single_actor_mode, sink, changed) in [
        (2, true, Some(SINK), &["single_actor_mode"][..]),
        (3, true, Some(SINK_2), &["audit_sink_config_digest"][..]),
        (
            4,
            false,
            None,
            &["single_actor_mode", "audit_sink_config_digest"][..],
        ),
    ] {
        let outcome = start(&mut db, single_actor_mode, sink, seed, at(3 + seed)).await;
        assert_eq!(outcome.changed_columns(), changed, "start {seed}");
        assert_eq!(
            (
                outcome.instance_id.as_str(),
                outcome.revision,
                outcome.created
            ),
            (id.as_str(), 2, false)
        );
        let row = policy(&pool).await;
        assert_eq!(flag(&row), (2, true), "start {seed}");
        assert_eq!(
            deployment(&row),
            (single_actor_mode, sink.map(Vec::from), None, id.clone())
        );
        assert_eq!(state(&pool, "op_off").await, open(), "start {seed}");
    }

    // The approval prepared before the restarts applies it at N + 1.
    let mirrored_columns = deployment(&policy(&pool).await);
    let applied = approve(&pool, SEC_2, &prepared, &off, at(10))
        .await
        .unwrap();
    let after = policy(&pool).await;
    assert_eq!(applied, Applied::InstanceSecurityPolicy(after.clone()));
    assert_eq!(flag(&after), (3, false));
    assert_eq!(deployment(&after), mirrored_columns);
    assert_eq!(
        state(&pool, "op_off").await,
        ("applied".into(), Some(at(10)), None, None)
    );
    let sink = "instance_security_policy.change_sink";
    let mode = "instance_security_policy.mirror";
    assert_eq!(
        events(&pool).await[3..],
        [
            created("op_off", 3),
            mirrored(mirror_event_id(2, 1), mode, &id, Some(2), 2, 5),
            mirrored(mirror_event_id(3, 1), sink, &id, Some(2), 2, 6),
            mirrored(mirror_event_id(4, 1), sink, &id, Some(2), 2, 7),
            mirrored(mirror_event_id(4, 2), mode, &id, Some(2), 2, 7),
            event(
                "evt_appr_op_off",
                "adm_sec2",
                "administrative_operation.approve",
                "op_off",
                Some(1),
                Some(2),
                "success",
                10
            ),
            event(
                "evt_write_op_off",
                "adm_req",
                "instance_security_policy.update",
                &id,
                Some(2),
                Some(3),
                "success",
                10
            ),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_a_mirror_write_never_bumps_the_revision_or_takes_a_security_admin_s_place() {
    let (mut db, pool) = fixture(Policy::Mirrored {
        single_actor_mode: false,
    })
    .await;
    let before = policy(&pool).await;
    let id = before.instance_id.clone();
    // Two toggles requested at revision 1, gated.
    let op_a = pending(&pool, REQ, "op_a", 1, true, at(0)).await;
    let op_b = pending(&pool, REQ_B, "op_b", 1, true, at(1)).await;

    // A restart that changes every mirrored column.
    let outcome = start(&mut db, true, Some(SINK_2), 2, at(2)).await;
    assert_eq!(
        outcome,
        MirrorOutcome {
            instance_id: id.clone(),
            revision: 1,
            created: false,
            single_actor_mode_changed: true,
            digest_changed: true,
            validated_at_cleared: false,
        }
    );
    // Only the mirrored columns changed: the revision, the flag and the
    // instance_id are as they were.
    assert_eq!(
        policy(&pool).await,
        InstanceSecurityPolicy {
            single_actor_mode: true,
            audit_sink_config_digest: Some(SINK_2.to_vec()),
            ..before.clone()
        }
    );
    // No operation consumed or written; the events are the system actor's,
    // at the kept revision.
    assert_eq!(state(&pool, "op_a").await, open());
    assert_eq!(state(&pool, "op_b").await, open());
    assert_eq!(operation_ids(&pool).await, ["op_a", "op_b"]);
    assert_eq!(
        events(&pool).await,
        [
            created("op_a", 0),
            created("op_b", 1),
            mirrored(
                mirror_event_id(2, 1),
                "instance_security_policy.change_sink",
                &id,
                Some(1),
                1,
                2
            ),
            mirrored(
                mirror_event_id(2, 2),
                "instance_security_policy.mirror",
                &id,
                Some(1),
                1,
                2
            ),
        ]
    );
    // A restart with the same configuration writes nothing.
    let unchanged = written(&pool).await;
    let again = start(&mut db, true, Some(SINK_2), 3, at(3)).await;
    assert!(!again.created && again.changed_columns().is_empty());
    assert_eq!(again.revision, 1);
    assert_eq!(written(&pool).await, unchanged);

    // The mode the mirror turned on applies neither toggle, and the
    // requester still may not approve its own.
    refused(prepare(&pool, REQ, "op_a", at(4)).await, "SelfApproval");
    let prepared_a = prepare(&pool, SEC, "op_a", at(4)).await.unwrap();
    let prepared_b = prepare(&pool, SEC_2, "op_b", at(4)).await.unwrap();
    // An operator toggle still bumps the revision.
    approve(&pool, SEC, &prepared_a, &op_a, at(5))
        .await
        .unwrap();
    assert_eq!(flag(&policy(&pool).await), (2, true));
    // A restart after it keeps the bumped revision.
    let outcome = start(&mut db, false, Some(SINK_2), 4, at(6)).await;
    assert_eq!(
        (outcome.revision, outcome.changed_columns()),
        (2, vec!["single_actor_mode"])
    );
    assert_eq!(flag(&policy(&pool).await), (2, true));
    // The toggle requested at the old revision is stale at its approval.
    let unchanged = written(&pool).await;
    refused(
        approve(&pool, SEC_2, &prepared_b, &op_b, at(7)).await,
        "StaleRevision",
    );
    assert_eq!(written(&pool).await, unchanged);
    assert_eq!(state(&pool, "op_b").await, open());
    assert_eq!(
        events(&pool).await[4..],
        [
            event(
                "evt_appr_op_a",
                "adm_sec",
                "administrative_operation.approve",
                "op_a",
                Some(1),
                Some(2),
                "success",
                5
            ),
            event(
                "evt_write_op_a",
                "adm_req",
                "instance_security_policy.update",
                &id,
                Some(1),
                Some(2),
                "success",
                5
            ),
            mirrored(
                mirror_event_id(4, 1),
                "instance_security_policy.mirror",
                &id,
                Some(2),
                2,
                6
            ),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// The operator kinds (S5c): `operator_enroll`, `operator_credential_add`,
// `operator_role_binding_create` and `operator_role_binding_enable`, the
// pending forms of the four gated writes of `skyoauth_service::admin`.

/// The key of `adm_target`, the target of the operator writes: the
/// `auditor` of `ten_a` (`rb_target`), so a tenant-scoped operator too.
const TARGET: &str = "spki-sha256:target";

/// The trust anchor reference of the credentials the operator writes
/// register.
const ANCHOR: &str = "deployment/enrolled-anchor";

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of the seed `n`: an
/// enrollment and a rotation take a real key, from which the registry
/// derives the credential's `public_identity`.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(&SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    der
}

fn operator_key(n: u8) -> OperatorKey {
    OperatorKey {
        public_key_der: spki(n),
        trust_anchor_ref: ANCHOR.into(),
    }
}

/// The `public_identity` the registry derives from [`spki`]`(n)`.
fn identity_of(n: u8) -> String {
    canonical_public_identity(&spki(n)).unwrap()
}

/// A gated operator write and its input.
#[derive(Debug, Clone, Copy)]
enum OperatorWrite {
    /// The enrollment of [`operator_key`]`(n)`.
    Enroll(u8),
    /// A rotation: [`operator_key`]`(n)` for `adm_target`.
    AddCredential(u8),
    /// A binding of `adm_target`.
    CreateBinding(AdminRole, Option<&'static str>),
    /// The re-enable of the binding, at its current revision.
    EnableBinding(&'static str),
}

impl OperatorWrite {
    fn kind(self) -> OperationKind {
        match self {
            Self::Enroll(_) => OperationKind::OperatorEnroll,
            Self::AddCredential(_) => OperationKind::OperatorCredentialAdd,
            Self::CreateBinding(..) => OperationKind::OperatorRoleBindingCreate,
            Self::EnableBinding(_) => OperationKind::OperatorRoleBindingEnable,
        }
    }
}

/// One write of each operator kind: none conflicts with another, so all
/// four apply in any order.
const OPERATOR_WRITES: [OperatorWrite; 4] = [
    OperatorWrite::Enroll(1),
    OperatorWrite::AddCredential(2),
    OperatorWrite::CreateBinding(AdminRole::TrustAdmin, Some("ten_a")),
    OperatorWrite::EnableBinding("rb_target_off"),
];

/// [`fixture`] ([`Policy::Bootstrapped`]) with `widening_second_approver`
/// turned on through the toggle (`op_gate`, requested by `adm_req` at
/// `at(0)`, approved by `adm_sec2` at `at(2)`), so every operator write is
/// pending, and with the tenant `ten_b`; the target `adm_target`
/// ([`TARGET`]: the enabled `auditor` binding of `ten_a` `rb_target`, the
/// disabled instance `auditor` binding `rb_target_off` and the disabled
/// `client_admin` binding of `ten_a` `rb_target_ten`, each at revision 1);
/// and `adm_both` ([`BOTH`]), `trust_admin` of `ten_a` and instance
/// `security_admin`.
async fn operator_fixture() -> (TestDb, PgPool) {
    let (db, pool) = fixture(Policy::Bootstrapped).await;
    let gate = pending(&pool, REQ, "op_gate", 1, true, at(0)).await;
    let prepared = prepare(&pool, SEC_2, "op_gate", at(1)).await.unwrap();
    approve(&pool, SEC_2, &prepared, &gate, at(2))
        .await
        .unwrap();
    assert_eq!(flag(&policy(&pool).await), (2, true));
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_b".into(),
            name: "Tenant B".into(),
            secret_namespace: "ns_b".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let auditor = AdminRole::Auditor;
    operator(
        &pool,
        "adm_target",
        TARGET,
        &[("rb_target", auditor, Some("ten_a"))],
    )
    .await;
    for (id, role, tenant_id) in [
        ("rb_target_off", auditor, None),
        ("rb_target_ten", AdminRole::ClientAdmin, Some("ten_a")),
    ] {
        registry::test_support::create_admin_role_binding(
            &pool,
            &NewAdminRoleBinding {
                id: id.into(),
                admin_id: "adm_target".into(),
                role,
                tenant_id: tenant_id.map(Into::into),
                status: Status::Disabled,
            },
        )
        .await
        .unwrap();
    }
    operator(
        &pool,
        "adm_both",
        BOTH,
        &[
            ("rb_both_trust", AdminRole::TrustAdmin, Some("ten_a")),
            ("rb_both_sec", AdminRole::SecurityAdmin, None),
        ],
    )
    .await;
    (db, pool)
}

async fn binding_revision(pool: &PgPool, id: &str) -> i64 {
    registry::get_admin_role_binding(pool, id)
        .await
        .unwrap()
        .revision
}

/// `write` by `key` with `acknowledge_widening`, at `now`, in a transaction
/// committed either way; what an applied write returned is left out.
async fn request_operator_write(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    key: &str,
    write: OperatorWrite,
    now: SystemTime,
) -> Result<Gated<()>, AdminWriteError> {
    fn without_row<T>(gated: Gated<T>) -> Gated<()> {
        match gated {
            Gated::Applied(_) => Gated::Applied(()),
            Gated::Pending(pending) => Gated::Pending(pending),
        }
    }
    let expected_revision = match write {
        OperatorWrite::EnableBinding(id) => binding_revision(pool, id).await,
        _ => 0,
    };
    let request = AdminRequest {
        public_identity: key,
        ids,
        now,
    };
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut transaction;
    let result = match write {
        OperatorWrite::Enroll(n) => admin::enroll_operator(tx, &request, &operator_key(n), true)
            .await
            .map(without_row),
        OperatorWrite::AddCredential(n) => {
            admin::add_operator_credential(tx, &request, "adm_target", &operator_key(n), true)
                .await
                .map(without_row)
        }
        OperatorWrite::CreateBinding(role, tenant_id) => {
            let new = RoleBindingCreate {
                admin_id: "adm_target".into(),
                role,
                tenant_id: tenant_id.map(Into::into),
            };
            admin::create_role_binding(tx, &request, &new, true)
                .await
                .map(without_row)
        }
        OperatorWrite::EnableBinding(id) => {
            admin::enable_role_binding(tx, &request, id, expected_revision, true)
                .await
                .map(without_row)
        }
    };
    transaction.commit().await.unwrap();
    result
}

/// [`request_operator_write`] by `key` at `at(5)`, which must go pending.
async fn operator_pending(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    key: &str,
    write: OperatorWrite,
) -> PendingOperation {
    match request_operator_write(pool, ids, key, write, at(5)).await {
        Ok(Gated::Pending(pending)) => {
            assert_eq!(pending.kind, write.kind(), "{write:?}");
            pending
        }
        other => panic!("{write:?}: not pending: {other:?}"),
    }
}

/// Each of [`OPERATOR_WRITES`] pending by `key` ([`operator_pending`]) and
/// prepared on the instance path by [`SEC`] at `at(6)`.
async fn prepared_operator_writes(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    key: &str,
) -> Vec<(OperatorWrite, PendingOperation, PreparedApproval)> {
    let mut operations = Vec::new();
    for write in OPERATOR_WRITES {
        let pending = operator_pending(pool, ids, key, write).await;
        let prepared = prepare(pool, SEC, &pending.id, at(6)).await.unwrap();
        assert_eq!(prepared.kind(), write.kind());
        operations.push((write, pending, prepared));
    }
    operations
}

/// The IDs [`approve_on`] writes for `op`: the approve operation, its
/// event and the write's event.
fn approval_ids(op: &str) -> (String, String, String) {
    (
        format!("appr_{op}"),
        format!("evt_appr_{op}"),
        format!("evt_write_{op}"),
    )
}

/// An operator row: its table, ID and the row as JSON text.
type OperatorRow = (String, String, String);

/// Every operator identity, credential and role binding, ordered by table
/// and ID. Read-only SQL: the registry lists none of them.
async fn operator_rows(pool: &PgPool) -> Vec<OperatorRow> {
    sqlx::query_as(
        "SELECT r.tbl, r.id, r.row FROM ( \
         SELECT 'admin_identity'::text AS tbl, id, to_jsonb(t)::text AS row \
         FROM admin_identity AS t \
         UNION ALL SELECT 'admin_credential', id, to_jsonb(t)::text FROM admin_credential AS t \
         UNION ALL SELECT 'admin_role_binding', id, to_jsonb(t)::text \
         FROM admin_role_binding AS t) AS r \
         ORDER BY r.tbl COLLATE \"C\", r.id COLLATE \"C\"",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The table and ID of each row of `after` that `before` does not hold as
/// it is: the rows written in between.
fn rows_written(before: &[OperatorRow], after: &[OperatorRow]) -> Vec<(String, String)> {
    after
        .iter()
        .filter(|row| !before.contains(row))
        .map(|(table, id, _)| (table.clone(), id.clone()))
        .collect()
}

/// The table and ID of each row of `before` that `after` no longer holds
/// under that ID: the rows removed in between (a changed row keeps its ID).
fn rows_gone(before: &[OperatorRow], after: &[OperatorRow]) -> Vec<(String, String)> {
    before
        .iter()
        .filter(|(table, id, _)| !after.iter().any(|(t, i, _)| t == table && i == id))
        .map(|(table, id, _)| (table.clone(), id.clone()))
        .collect()
}

/// Every operation row as JSON text, ordered by ID: its revision, state and
/// outcome too, which [`operation_ids`] does not carry. Read-only SQL.
async fn operation_rows(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT to_jsonb(t)::text FROM administrative_operation AS t \
         ORDER BY t.id COLLATE \"C\"",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// What a refused operator approval, cancel or reject must leave unchanged:
/// [`written`], the operator rows and the operations as whole rows.
type Ledger = (
    (InstanceSecurityPolicy, Vec<String>, Vec<Event>),
    Vec<OperatorRow>,
    Vec<String>,
);

async fn ledger(pool: &PgPool) -> Ledger {
    (
        written(pool).await,
        operator_rows(pool).await,
        operation_rows(pool).await,
    )
}

/// The `administrative_operation.create` event of `pending`, requested by
/// `actor` at `at(5)`, with the ID its row records.
async fn operator_created(pool: &PgPool, pending: &PendingOperation, actor: &str) -> Event {
    let row = operation(pool, &pending.id).await;
    event(
        &row.audit_id,
        actor,
        "administrative_operation.create",
        &pending.id,
        None,
        Some(1),
        "success",
        5,
    )
}

#[tokio::test]
async fn a48_pos_a_distinct_security_admin_approval_applies_each_operator_write_once() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let off_revision = binding_revision(&pool, "rb_target_off").await;
    assert_eq!(off_revision, 1);
    for write in OPERATOR_WRITES {
        let rows = operator_rows(&pool).await;
        let chain = events(&pool).await;

        // The request is a pending instance operation of the requester and
        // writes no operator row.
        let pending = operator_pending(&pool, &ids, REQ, write).await;
        let op = pending.id.clone();
        assert_eq!(pending.expires_at, at(5 + DAY));
        let request_row = operation(&pool, &op).await;
        assert_eq!(
            (
                request_row.tenant_id.as_deref(),
                request_row.actor_id.as_str(),
                request_row.kind.as_str(),
            ),
            (None, "adm_req", write.kind().as_str()),
            "{write:?}"
        );
        assert_eq!(state(&pool, &op).await, open());
        assert_eq!(operator_rows(&pool).await, rows, "{write:?}");
        let created = operator_created(&pool, &pending, "adm_req").await;
        assert_eq!(
            &events(&pool).await[chain.len()..],
            std::slice::from_ref(&created)
        );
        let plan = request_row.immutable_plan;
        let member = |name: &str| plan[name].as_str().unwrap().to_owned();

        // Another instance security_admin's approval applies it.
        let prepared = prepare(&pool, SEC, &op, at(6)).await.unwrap();
        let applied = approve(&pool, SEC, &prepared, &pending, at(10))
            .await
            .unwrap();
        let (approve_id, approve_event_id, write_event_id) = approval_ids(&op);
        let (mut planned, domain_events) = match (write, applied) {
            (
                OperatorWrite::Enroll(n),
                Applied::OperatorEnrolled {
                    identity,
                    credential,
                },
            ) => {
                let (admin_id, credential_id) = (member("admin_id"), member("credential_id"));
                assert_eq!(
                    (identity.id.as_str(), identity.status, identity.created_at),
                    (admin_id.as_str(), Status::Enabled, at(5))
                );
                assert_eq!(
                    (
                        credential.id.as_str(),
                        credential.admin_id.as_str(),
                        credential.public_identity.clone(),
                        credential.trust_anchor_ref.as_str(),
                        credential.status,
                        credential.revoked_at,
                    ),
                    (
                        credential_id.as_str(),
                        admin_id.as_str(),
                        identity_of(n),
                        ANCHOR,
                        Status::Enabled,
                        None
                    )
                );
                assert_eq!(
                    registry::get_admin_identity(&pool, &admin_id)
                        .await
                        .unwrap(),
                    identity
                );
                assert_eq!(
                    registry::get_admin_credential(&pool, &credential_id)
                        .await
                        .unwrap(),
                    credential
                );
                let events = vec![
                    event(
                        &write_event_id,
                        "adm_req",
                        "admin_identity.create",
                        &admin_id,
                        None,
                        None,
                        "success",
                        10,
                    ),
                    event(
                        &member("credential_event_id"),
                        "adm_req",
                        "admin_credential.create",
                        &credential_id,
                        None,
                        None,
                        "success",
                        10,
                    ),
                ];
                (
                    vec![
                        ("admin_identity".to_owned(), admin_id),
                        ("admin_credential".to_owned(), credential_id),
                    ],
                    events,
                )
            }
            (OperatorWrite::AddCredential(n), Applied::OperatorCredential(credential)) => {
                let credential_id = member("credential_id");
                assert_eq!(
                    (
                        credential.id.as_str(),
                        credential.admin_id.as_str(),
                        credential.public_identity.clone(),
                        credential.trust_anchor_ref.as_str(),
                        credential.status,
                        credential.revoked_at,
                    ),
                    (
                        credential_id.as_str(),
                        "adm_target",
                        identity_of(n),
                        ANCHOR,
                        Status::Enabled,
                        None
                    )
                );
                assert_eq!(
                    registry::get_admin_credential(&pool, &credential_id)
                        .await
                        .unwrap(),
                    credential
                );
                let events = vec![event(
                    &write_event_id,
                    "adm_req",
                    "admin_credential.create",
                    &credential_id,
                    None,
                    None,
                    "success",
                    10,
                )];
                (vec![("admin_credential".to_owned(), credential_id)], events)
            }
            (OperatorWrite::CreateBinding(role, tenant_id), Applied::OperatorRoleBinding(row)) => {
                let binding_id = member("binding_id");
                assert_eq!(
                    (
                        row.id.as_str(),
                        row.admin_id.as_str(),
                        row.role.as_str(),
                        row.tenant_id.as_deref(),
                        row.status,
                        row.revision,
                    ),
                    (
                        binding_id.as_str(),
                        "adm_target",
                        role.as_str(),
                        tenant_id,
                        Status::Enabled,
                        1
                    )
                );
                assert_eq!(
                    registry::get_admin_role_binding(&pool, &binding_id)
                        .await
                        .unwrap(),
                    row
                );
                let events = vec![event(
                    &write_event_id,
                    "adm_req",
                    "admin_role_binding.create",
                    &binding_id,
                    None,
                    Some(1),
                    "success",
                    10,
                )];
                (vec![("admin_role_binding".to_owned(), binding_id)], events)
            }
            (OperatorWrite::EnableBinding(id), Applied::OperatorRoleBinding(row)) => {
                assert_eq!(member("binding_id"), id);
                assert_eq!(
                    (row.id.as_str(), row.status, row.revision),
                    (id, Status::Enabled, off_revision + 1)
                );
                assert_eq!(
                    registry::get_admin_role_binding(&pool, id).await.unwrap(),
                    row
                );
                let events = vec![event(
                    &write_event_id,
                    "adm_req",
                    "admin_role_binding.enable",
                    id,
                    Some(off_revision),
                    Some(off_revision + 1),
                    "success",
                    10,
                )];
                (
                    vec![("admin_role_binding".to_owned(), id.to_owned())],
                    events,
                )
            }
            (write, other) => panic!("{write:?} applied {other:?}"),
        };

        // Exactly the plan's rows, nothing else, and no row removed.
        planned.sort();
        let after_rows = operator_rows(&pool).await;
        assert_eq!(rows_written(&rows, &after_rows), planned, "{write:?}");
        assert_eq!(
            rows_gone(&rows, &after_rows),
            Vec::<(String, String)>::new(),
            "{write:?} removed a row"
        );
        // The request's event, the approver's, then the requester's write.
        let mut expected = vec![
            created,
            event(
                &approve_event_id,
                "adm_sec",
                "administrative_operation.approve",
                &op,
                Some(1),
                Some(2),
                "success",
                10,
            ),
        ];
        expected.extend(domain_events);
        assert_eq!(events(&pool).await[chain.len()..], expected, "{write:?}");
        // Consumed, by an approve operation of the approver that names it.
        assert_eq!(
            state(&pool, &op).await,
            ("applied".into(), Some(at(10)), None, None)
        );
        let approval = operation(&pool, &approve_id).await;
        assert_eq!(
            (
                approval.kind.as_str(),
                approval.actor_id.as_str(),
                approval.approves_operation_id.as_deref(),
                approval.tenant_id.as_deref(),
                approval.outcome.as_str(),
            ),
            ("approve", "adm_sec", Some(op.as_str()), None, "success")
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_self_approval_of_an_operator_write_is_refused_and_writes_nothing() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let operations = prepared_operator_writes(&pool, &ids, REQ).await;
    let unchanged = ledger(&pool).await;
    for (write, pending, prepared) in &operations {
        // The requester, by the credential it requested with or by its
        // other one: at the preparation, at the approval with another
        // approver's preparation, and at a reject.
        for key in [REQ, REQ_B] {
            refused(
                prepare(&pool, key, &pending.id, at(7)).await,
                "SelfApproval",
            );
            refused(
                approve(&pool, key, prepared, pending, at(8)).await,
                "SelfApproval",
            );
            refused(reject(&pool, key, &pending.id, at(9)).await, "SelfApproval");
        }
        assert_eq!(state(&pool, &pending.id).await, open(), "{write:?}");
    }
    assert_eq!(ledger(&pool).await, unchanged);

    // Another security_admin may.
    for (write, pending, prepared) in &operations {
        approve(&pool, SEC, prepared, pending, at(10))
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(state(&pool, &pending.id).await.0, "applied");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_a_cancelled_or_rejected_operator_write_is_never_applied() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let operators = operator_rows(&pool).await;
    for write in OPERATOR_WRITES {
        let cancelled = operator_pending(&pool, &ids, REQ, write).await;
        let rejected = operator_pending(&pool, &ids, REQ, write).await;
        let (c, r) = (cancelled.id.as_str(), rejected.id.as_str());
        // Prepared before the revocation.
        let prepared_c = prepare(&pool, SEC, c, at(6)).await.unwrap();
        let prepared_r = prepare(&pool, SEC_2, r, at(6)).await.unwrap();
        let chain = events(&pool).await;

        // The requester cancels (by its other credential), another
        // security_admin rejects.
        cancel(&pool, REQ_B, c, at(7)).await.unwrap();
        reject(&pool, SEC, r, at(8)).await.unwrap();
        assert_eq!(
            state(&pool, c).await,
            (
                "cancelled".into(),
                None,
                Some(at(7)),
                Some(format!("cancel_{c}"))
            )
        );
        assert_eq!(
            state(&pool, r).await,
            (
                "rejected".into(),
                None,
                Some(at(8)),
                Some(format!("reject_{r}"))
            )
        );
        assert_eq!(
            events(&pool).await[chain.len()..],
            [
                event(
                    &format!("evt_cancel_{c}"),
                    "adm_req",
                    "administrative_operation.cancel",
                    c,
                    Some(1),
                    Some(2),
                    "success",
                    7
                ),
                event(
                    &format!("evt_reject_{r}"),
                    "adm_sec",
                    "administrative_operation.reject",
                    r,
                    Some(1),
                    Some(2),
                    "success",
                    8
                ),
            ]
        );
        assert_eq!(operator_rows(&pool).await, operators, "{write:?}");

        // Neither then applies: with the preparation made before, or a
        // fresh one.
        let unchanged = ledger(&pool).await;
        for (op, key, prepared, pending) in [
            (c, SEC, &prepared_c, &cancelled),
            (r, SEC_2, &prepared_r, &rejected),
        ] {
            refused(
                approve(&pool, key, prepared, pending, at(10)).await,
                "NotApprovable(Revoked)",
            );
            refused(
                prepare(&pool, FIRST, op, at(10)).await,
                "NotApprovable(Revoked)",
            );
        }
        assert_eq!(ledger(&pool).await, unchanged, "{write:?}");
    }
    assert_eq!(operator_rows(&pool).await, operators);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_a_replayed_operator_approval_is_consumed_and_writes_nothing() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    for write in OPERATOR_WRITES {
        let pending = operator_pending(&pool, &ids, REQ, write).await;
        let op = pending.id.as_str();
        // Two approvers prepare; the first applies it.
        let prepared = prepare(&pool, SEC, op, at(6)).await.unwrap();
        let prepared_2 = prepare(&pool, SEC_2, op, at(6)).await.unwrap();
        approve(&pool, SEC, &prepared, &pending, at(10))
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let unchanged = ledger(&pool).await;

        // The same approval again, the other approver's, a fresh one, and a
        // revocation: each finds it consumed.
        refused(
            approve(&pool, SEC, &prepared, &pending, at(11)).await,
            "NotApprovable(Consumed)",
        );
        refused(
            approve(&pool, SEC_2, &prepared_2, &pending, at(11)).await,
            "NotApprovable(Consumed)",
        );
        refused(
            prepare(&pool, FIRST, op, at(11)).await,
            "NotApprovable(Consumed)",
        );
        refused(
            reject(&pool, SEC_2, op, at(11)).await,
            "NotApprovable(Consumed)",
        );
        refused(
            cancel(&pool, REQ, op, at(11)).await,
            "NotApprovable(Consumed)",
        );
        assert_eq!(ledger(&pool).await, unchanged, "{write:?}");
        assert_eq!(
            state(&pool, op).await,
            ("applied".into(), Some(at(10)), None, None)
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_operator_write_approved_at_or_after_its_expiry_is_never_applied() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let expiry = 5 + DAY;
    let mut operations = Vec::new();
    for write in OPERATOR_WRITES {
        let pending = operator_pending(&pool, &ids, REQ, write).await;
        assert_eq!(pending.expires_at, at(expiry));
        // A preparation a microsecond before the expiry still succeeds.
        let prepared = prepare(&pool, SEC, &pending.id, at(expiry - 1))
            .await
            .unwrap();
        operations.push((write, pending, prepared));
    }
    let unchanged = ledger(&pool).await;
    for (write, pending, prepared) in &operations {
        refused(
            prepare(&pool, SEC, &pending.id, at(expiry)).await,
            "NotApprovable(Expired)",
        );
        for now in [at(expiry), at(expiry + 1), at(expiry + DAY)] {
            refused(
                approve(&pool, SEC, prepared, pending, now).await,
                "NotApprovable(Expired)",
            );
        }
        // Expired, the operation stays pending (D22).
        assert_eq!(state(&pool, &pending.id).await, open(), "{write:?}");
    }
    assert_eq!(ledger(&pool).await, unchanged);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_operator_write_is_found_only_on_the_instance_path() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    // Requested by adm_both, which may also act on ten_a's path.
    let operations = prepared_operator_writes(&pool, &ids, BOTH).await;
    for (_, pending, _) in &operations {
        assert_eq!(operation(&pool, &pending.id).await.tenant_id, None);
    }
    let unchanged = ledger(&pool).await;
    for (write, pending, prepared) in &operations {
        let op = pending.id.as_str();
        // On a tenant's path, an instance operation is NotFound, as an
        // unknown operation is: its tenant, another, or none that exists.
        for tenant in ["ten_a", "ten_b", "ten_missing"] {
            let scope = ApprovalScope::Tenant(tenant);
            for id in [op, "op_none"] {
                refused(prepare_on(&pool, SEC, scope, id, at(7)).await, "NotFound");
                refused(
                    revoke(&pool, Revocation::Reject, SEC, scope, id, at(7)).await,
                    "NotFound",
                );
            }
            refused(
                approve_on(&pool, SEC, scope, prepared, pending, at(8)).await,
                "NotFound",
            );
        }
        // The requester's cancel on the path of the tenant where it holds
        // trust_admin.
        let ten_a = ApprovalScope::Tenant("ten_a");
        for id in [op, "op_none"] {
            refused(
                revoke(&pool, Revocation::Cancel, BOTH, ten_a, id, at(7)).await,
                "NotFound",
            );
        }
        assert_eq!(state(&pool, op).await, open(), "{write:?}");
    }
    assert_eq!(ledger(&pool).await, unchanged);

    // On the instance path each is found, and applies.
    for (write, pending, prepared) in &operations {
        approve(&pool, SEC, prepared, pending, at(10))
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_operator_write_approver_without_instance_security_admin_is_refused() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let operations = prepared_operator_writes(&pool, &ids, REQ).await;
    let unchanged = ledger(&pool).await;
    for (write, pending, prepared) in &operations {
        let op = pending.id.as_str();
        // A tenant trust_admin, an instance auditor, a tenant auditor (the
        // write's own target) and an unknown key, on the instance path.
        for key in [TRUST, AUDITOR, TARGET, UNKNOWN] {
            refused(prepare(&pool, key, op, at(7)).await, "Unauthorized");
            refused(
                approve(&pool, key, prepared, pending, at(8)).await,
                "Unauthorized",
            );
            refused(reject(&pool, key, op, at(9)).await, "Unauthorized");
        }
        // The trust_admin on its own tenant's path.
        let ten_a = ApprovalScope::Tenant("ten_a");
        refused(
            prepare_on(&pool, TRUST, ten_a, op, at(7)).await,
            "Unauthorized",
        );
        refused(
            approve_on(&pool, TRUST, ten_a, prepared, pending, at(8)).await,
            "Unauthorized",
        );
        refused(
            revoke(&pool, Revocation::Reject, TRUST, ten_a, op, at(9)).await,
            "Unauthorized",
        );
        assert_eq!(state(&pool, op).await, open(), "{write:?}");
    }
    assert_eq!(ledger(&pool).await, unchanged);

    // An instance security_admin then applies each.
    for (write, pending, prepared) in &operations {
        approve(&pool, SEC, prepared, pending, at(10))
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Runs `statements` in one transaction, binding `binds` to the one that
/// starts with `UPDATE`: raw SQL as the database owner, the only way past
/// `0005`'s immutability triggers (no write of the service can).
async fn owner_update(pool: &PgPool, statements: &[String], binds: [&str; 2]) {
    let mut transaction = pool.begin().await.unwrap();
    for statement in statements {
        let query = sqlx::query(sqlx::AssertSqlSafe(statement.clone()));
        let query = if statement.starts_with("UPDATE") {
            query.bind(binds[0]).bind(binds[1])
        } else {
            query
        };
        query.execute(&mut *transaction).await.unwrap();
    }
    transaction.commit().await.unwrap();
}

/// Sets the member `member` of the stored plan of the operation `id` to
/// `value`, past the immutability guard (`administrative_operation_immutable`),
/// and leaves its digest as it was (as `service/tests/operator_approval.rs`
/// does).
async fn rewrite_plan(pool: &PgPool, id: &str, member: &str, value: Value) {
    let mut plan = operation(pool, id).await.immutable_plan;
    plan.insert(member.into(), value);
    let plan = Value::Object(plan).to_string();
    let statements = [
        "ALTER TABLE administrative_operation DISABLE TRIGGER administrative_operation_immutable",
        "UPDATE administrative_operation SET immutable_plan = $2::jsonb, \
         revision = revision + 1 WHERE id = $1",
        "ALTER TABLE administrative_operation \
         ENABLE ALWAYS TRIGGER administrative_operation_immutable",
    ]
    .map(String::from);
    owner_update(pool, &statements, [id, &plan]).await;
}

/// Sets `column` of the role binding `id` to `value`, past its immutability
/// and revision triggers, so the binding keeps its revision (as
/// `service/tests/operator_approval.rs` does).
async fn rewrite_binding(pool: &PgPool, id: &str, column: &str, value: &str) {
    let statements = [
        "ALTER TABLE admin_role_binding DISABLE TRIGGER admin_role_binding_immutable".to_owned(),
        "ALTER TABLE admin_role_binding DISABLE TRIGGER admin_role_binding_revision".to_owned(),
        format!("UPDATE admin_role_binding SET {column} = $2 WHERE id = $1"),
        "ALTER TABLE admin_role_binding ENABLE ALWAYS TRIGGER admin_role_binding_immutable"
            .to_owned(),
        "ALTER TABLE admin_role_binding ENABLE ALWAYS TRIGGER admin_role_binding_revision"
            .to_owned(),
    ];
    owner_update(pool, &statements, [id, value]).await;
}

#[tokio::test]
async fn a48_neg_an_operator_plan_rewritten_after_the_request_is_plan_integrity() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let operations = prepared_operator_writes(&pool, &ids, REQ).await;
    // Another operator, another credential's owner, a wider role, another
    // binding.
    let rewrites = [
        ("admin_id", json!("adm_planted")),
        ("admin_id", json!("adm_aud")),
        ("role", json!("security_admin")),
        ("binding_id", json!("rb_target_ten")),
    ];
    for ((write, pending, prepared), (member, value)) in operations.iter().zip(rewrites) {
        let op = pending.id.as_str();
        rewrite_plan(&pool, op, member, value).await;
        let unchanged = ledger(&pool).await;
        // With the preparation made before the rewrite.
        refused(
            approve(&pool, SEC, prepared, pending, at(10)).await,
            "PlanIntegrity",
        );
        // Prepared again from the row as it is: its digest does not match.
        let again = prepare(&pool, SEC, op, at(11)).await.unwrap();
        refused(
            approve(&pool, SEC, &again, pending, at(12)).await,
            "PlanIntegrity",
        );
        assert_eq!(ledger(&pool).await, unchanged, "{write:?}");
        assert_eq!(state(&pool, op).await, open(), "{write:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_enable_whose_binding_changed_after_the_request_is_plan_integrity() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    for (binding, column, value) in [
        ("rb_target_off", "role", "security_admin"),
        ("rb_target_ten", "tenant_id", "ten_b"),
        ("rb_target_off", "admin_id", "adm_aud"),
    ] {
        let enable =
            operator_pending(&pool, &ids, REQ, OperatorWrite::EnableBinding(binding)).await;
        let prepared = prepare(&pool, SEC, &enable.id, at(6)).await.unwrap();
        let revision = binding_revision(&pool, binding).await;
        rewrite_binding(&pool, binding, column, value).await;
        assert_eq!(binding_revision(&pool, binding).await, revision);
        let unchanged = ledger(&pool).await;
        refused(
            approve(&pool, SEC, &prepared, &enable, at(10)).await,
            "PlanIntegrity",
        );
        assert_eq!(ledger(&pool).await, unchanged, "{column}");
        assert_eq!(state(&pool, &enable.id).await, open(), "{column}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_approval_whose_planned_row_ids_are_taken_writes_nothing() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let operations = prepared_operator_writes(&pool, &ids, REQ).await;
    // The ID of a row the plan creates, taken since the request by a row of
    // another operator (the registry's bare writers).
    for (write, pending, prepared) in &operations[..3] {
        let plan = operation(&pool, &pending.id).await.immutable_plan;
        let member = |name: &str| plan[name].as_str().unwrap().to_owned();
        let expected = match write {
            OperatorWrite::Enroll(_) => {
                registry::test_support::create_admin_identity(
                    &pool,
                    &NewAdminIdentity {
                        id: member("admin_id"),
                        status: Status::Enabled,
                        created_at: at(0),
                    },
                )
                .await
                .unwrap();
                "admin_identity_pkey"
            }
            OperatorWrite::AddCredential(_) => {
                credential(
                    &pool,
                    &member("credential_id"),
                    "adm_aud",
                    "spki-sha256:taken",
                )
                .await;
                "admin_credential_pkey"
            }
            OperatorWrite::CreateBinding(..) => {
                registry::test_support::create_admin_role_binding(
                    &pool,
                    &NewAdminRoleBinding {
                        id: member("binding_id"),
                        admin_id: "adm_aud".into(),
                        role: AdminRole::Auditor,
                        tenant_id: Some("ten_a".into()),
                        status: Status::Enabled,
                    },
                )
                .await
                .unwrap();
                "admin_role_binding_pkey"
            }
            OperatorWrite::EnableBinding(_) => unreachable!("an enable creates no row"),
        };
        let unchanged = ledger(&pool).await;
        refused(
            approve(&pool, SEC, prepared, pending, at(10)).await,
            &format!("Operator(Registry(AlreadyExists {{ constraint: \"{expected}\" }}))"),
        );
        assert_eq!(ledger(&pool).await, unchanged, "{write:?}");
        assert_eq!(state(&pool, &pending.id).await, open(), "{write:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_enrollment_whose_credential_id_is_taken_rolls_back_its_identity() {
    let (db, pool) = operator_fixture().await;
    let ids = SequentialIds::with_seed(48);
    let operations = prepared_operator_writes(&pool, &ids, REQ).await;
    let (write, pending, prepared) = &operations[0];
    assert!(matches!(write, OperatorWrite::Enroll(_)));
    // Only the credential's planned ID is taken, since the request, by a
    // credential of another operator: the enrollment's identity insert comes
    // first and succeeds, its credential insert then fails.
    let plan = operation(&pool, &pending.id).await.immutable_plan;
    let member = |name: &str| plan[name].as_str().unwrap().to_owned();
    credential(
        &pool,
        &member("credential_id"),
        "adm_aud",
        "spki-sha256:taken-credential",
    )
    .await;
    let unchanged = ledger(&pool).await;
    refused(
        approve(&pool, SEC, prepared, pending, at(10)).await,
        "Operator(Registry(AlreadyExists { constraint: \"admin_credential_pkey\" }))",
    );
    assert_eq!(ledger(&pool).await, unchanged);
    // The identity the enrollment would have created first is absent.
    let identity: Option<String> =
        sqlx::query_scalar("SELECT id FROM admin_identity WHERE id = $1")
            .bind(member("admin_id"))
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert_eq!(identity, None, "the identity survived the failed approval");
    assert_eq!(state(&pool, &pending.id).await, open());
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// --- operator operations at the wire (S5c wire probes) ---
//
// The scenario-layer wire form of the operator kinds (S5d serves their
// routes): the four gated operator writes are requested through the admin
// router (`skyoauth_service::admin_http::admin_router`, driven with
// `tower::ServiceExt::oneshot` through the tests' fake acceptor
// `admin_http::test_support::with_admin_peer`, as `security::a49_wire` and
// `security::a22_wire` drive it) on [`operator_fixture`]'s database (the
// gate on), and their approve, cancel and reject are probed for the bytes
// they answer and for what those bytes do not reveal. Every error answer is
// compared with the wire error catalogue
// (`tests/conformance/fixtures/_wire/errors.v1.json`, through
// `security::wire_fixture`), never with a typed code, and every refusal
// leaves the whole database and the audit chain as they were
// (`security::ledger`). The semantics of these refusals (which store states
// an approve refuses, the outcomes) are the service tests'
// (`service/tests/admin_http_operators.rs`:
// `an_approval_the_stored_state_refuses_is_not_approvable`,
// `operator_operations_are_cancelled_and_rejected`) and the library tests'
// above; these tests add the answers' bytes: one 409 for the four kinds,
// the toggle's bytes for an operator operation's cancel and reject, and a
// tenant path's answers equal to those for an ID that does not exist.
//
// The settled and expired operator operations at the wire follow: an
// applied one (consumed) and an expired one, each probed beside the toggle
// and a tenant kind (a keyset version create of `ten_a`) in the same state,
// whose answers they must be byte for byte, and the exact expiry boundary.
//
// Not probed here: an approve that applies but whose response body is
// compared byte for byte (its object is the service tests'), and the
// deadlock's 503.

/// The router's clock: an hour after [`at`]`(0)`, after
/// [`operator_fixture`]'s writes and before any operation requested
/// through the router expires (a day after its request).
const OW_HOUR: u64 = 3_600_000_000;

/// The seeds of the keys the wire requests enroll and add ([`spki`]).
const OW_ENROLL: u8 = 0x71;
const OW_ADD: u8 = 0x72;

/// An operation ID that no row holds.
const OW_MISSING: &str = "op_ow_missing";

/// The tenant paths probed: the requester's own tenant (`adm_both` is
/// `trust_admin` of `ten_a`), another, and one that does not exist.
const OW_TENANTS: [&str; 3] = ["ten_a", "ten_b", "ten_missing"];

/// [`operator_fixture`] and the admin router on its database, with the
/// router's clock at [`OW_HOUR`] and its IDs from [`SequentialIds`] (a seed
/// of its own: the fixture's IDs are literal).
async fn ow_fixture() -> (TestDb, PgPool, axum::Router) {
    let (db, pool) = operator_fixture().await;
    let router = ow_router(&pool, std::sync::Arc::new(FixedClock(at(OW_HOUR))), 0x5c);
    (db, pool, router)
}

/// The admin router on `pool` with the clock `clock` and its IDs from
/// [`SequentialIds`] with `seed` (a seed per router that writes, so no two
/// routers on one database give the same ID).
fn ow_router(pool: &PgPool, clock: std::sync::Arc<dyn Clock + Send>, seed: u64) -> axum::Router {
    use skyoauth_service::admin_http::{AdminState, admin_router};

    let ids = std::sync::Arc::new(SequentialIds::with_seed(seed));
    admin_router(AdminState::new(pool.clone(), clock).with_ids(ids))
}

/// `method uri` with `body` and `Content-Type: application/json`, with the
/// verified peer `peer` (the fake acceptor's).
async fn ow_send(
    router: &axum::Router,
    peer: &str,
    method: axum::http::Method,
    uri: &str,
    body: &str,
) -> super::wire_fixture::Answer {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, header},
    };
    use skyoauth_service::admin_http::test_support::with_admin_peer;
    use tower::ServiceExt;

    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let request = with_admin_peer(request, peer);
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    super::wire_fixture::Answer {
        status,
        headers,
        body,
    }
}

/// `GET uri` with the verified peer `peer`.
async fn ow_get(router: &axum::Router, peer: &str, uri: &str) -> super::wire_fixture::Answer {
    super::wire_fixture::get_with(router, Some(peer), uri, &[]).await
}

/// The URI of the operation `id` on the instance path (`None`) or on the
/// path of `tenant`, with `/action` when given.
fn ow_uri(tenant: Option<&str>, id: &str, action: Option<&str>) -> String {
    let path = match tenant {
        None => format!("/admin/v1/operations/{id}"),
        Some(tenant) => format!("/admin/v1/tenants/{tenant}/operations/{id}"),
    };
    match action {
        None => path,
        Some(action) => format!("{path}/{action}"),
    }
}

/// Unpadded base64url (RFC 4648 section 5), written out here so the test
/// does not share the server's codec.
fn ow_base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from(block[0]) << 16 | u32::from(block[1]) << 8 | u32::from(block[2]);
        for index in 0..=chunk.len() {
            let sextet = (bits >> (18 - 6 * index)) & 0x3f;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

/// The four gated operator writes at the wire, each acknowledged: the kind
/// of its pending operation, the method, the URI and the body. The
/// enrollment of [`spki`]`(`[`OW_ENROLL`]`)`, the rotation of `adm_target`
/// to [`spki`]`(`[`OW_ADD`]`)`, a `trust_admin` binding of `adm_target` in
/// `ten_a` (a tenant binding, still an instance operation) and the
/// re-enable of `rb_target_off` at revision 1.
fn ow_requests() -> [(&'static str, axum::http::Method, &'static str, String); 4] {
    use axum::http::Method;

    let key_body = |n: u8| {
        json!({
            "public_key_der": ow_base64url(&spki(n)),
            "trust_anchor_ref": ANCHOR,
            "acknowledge_widening": true,
        })
        .to_string()
    };
    [
        (
            "operator_enroll",
            Method::POST,
            "/admin/v1/operators",
            key_body(OW_ENROLL),
        ),
        (
            "operator_credential_add",
            Method::POST,
            "/admin/v1/operators/adm_target/credentials",
            key_body(OW_ADD),
        ),
        (
            "operator_role_binding_create",
            Method::POST,
            "/admin/v1/operator-roles",
            json!({
                "admin_id": "adm_target",
                "role": "trust_admin",
                "tenant_id": "ten_a",
                "acknowledge_widening": true,
            })
            .to_string(),
        ),
        (
            "operator_role_binding_enable",
            Method::PATCH,
            "/admin/v1/operator-roles/rb_target_off",
            json!({
                "status": "enabled",
                "expected_revision": 1,
                "acknowledge_widening": true,
            })
            .to_string(),
        ),
    ]
}

/// The pending operation of a 202 `answer` of the kind `kind` requested
/// by `actor`: an instance operation (`tenant_id` null).
#[track_caller]
fn ow_pending(answer: &super::wire_fixture::Answer, kind: &str, actor: &str) -> Value {
    assert_eq!(
        answer.status,
        axum::http::StatusCode::ACCEPTED,
        "{kind}: {:?}",
        answer.body
    );
    let json = answer.json();
    assert_eq!(json["result"], "pending", "{kind}");
    let operation = json["operation"].clone();
    assert_eq!(operation["kind"], kind);
    assert_eq!(operation["tenant_id"], Value::Null, "{kind}");
    assert_eq!(operation["actor_id"], actor, "{kind}");
    assert_eq!(operation["outcome"], "pending", "{kind}");
    operation
}

/// Each of [`ow_requests`] by the peer `peer`, the operator `actor`: four
/// pending operations, in that order.
async fn ow_request_all(router: &axum::Router, peer: &str, actor: &str) -> Vec<Value> {
    let mut operations = Vec::new();
    for (kind, method, uri, body) in ow_requests() {
        let answer = ow_send(router, peer, method, uri, &body).await;
        operations.push(ow_pending(&answer, kind, actor));
    }
    operations
}

/// A toggle request by `peer` (`actor`) that turns the gate off at the
/// policy's `revision`, acknowledged: a pending
/// `instance_security_policy_update`, the operator kinds' sibling
/// instance operation.
async fn ow_toggle(router: &axum::Router, peer: &str, actor: &str, revision: i64) -> Value {
    let body = json!({
        "widening_second_approver": false,
        "expected_revision": revision,
        "acknowledge_widening": true,
    })
    .to_string();
    let answer = ow_send(
        router,
        peer,
        axum::http::Method::PATCH,
        "/admin/v1/instance-security-policy",
        &body,
    )
    .await;
    ow_pending(&answer, "instance_security_policy_update", actor)
}

/// The ID of `operation`.
fn ow_id(operation: &Value) -> &str {
    operation["id"].as_str().unwrap()
}

/// The approve body that echoes `operation`.
fn ow_echo(operation: &Value) -> String {
    json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    })
    .to_string()
}

/// What an answer about `operation` must not carry: its ID, digest and
/// requester, every string of its plan (IDs, key bytes, the trust anchor
/// reference, the tenant), the keys and identities the requests name, the
/// target operator, its bindings and the tenants.
fn ow_traces(operation: &Value) -> Vec<String> {
    let mut traces: Vec<String> = ["id", "request_digest", "actor_id"]
        .iter()
        .map(|member| operation[*member].as_str().unwrap().to_owned())
        .collect();
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    for value in plan.as_object().unwrap().values() {
        if let Some(text) = value.as_str() {
            traces.push(text.to_owned());
        }
    }
    for n in [OW_ENROLL, OW_ADD] {
        traces.push(ow_base64url(&spki(n)));
        traces.push(identity_of(n));
    }
    for trace in [
        "adm_target",
        "rb_target_off",
        "ten_a",
        "ten_b",
        "ten_missing",
        ANCHOR,
    ] {
        traces.push(trace.to_owned());
    }
    traces
}

/// Neither the body nor a header of `answer` carries any of `traces`.
#[track_caller]
fn ow_assert_no_trace(answer: &super::wire_fixture::Answer, traces: &[String], what: &str) {
    let body = String::from_utf8_lossy(&answer.body);
    for trace in traces {
        assert!(
            !body.contains(trace.as_str()),
            "{what}: the body carries {trace}"
        );
        for (name, value) in &answer.headers {
            assert!(
                !String::from_utf8_lossy(value.as_bytes()).contains(trace.as_str()),
                "{what}: the header {name} carries {trace}"
            );
        }
    }
}

/// A cancel or reject probe: its peer, its path's tenant (`None`: the
/// instance path) and its action.
type OwRevoke = (&'static str, Option<&'static str>, &'static str);

/// The probe `revoke` of the operation `id`, with the body `{}`.
async fn ow_revoke(
    router: &axum::Router,
    (peer, tenant, action): OwRevoke,
    id: &str,
) -> super::wire_fixture::Answer {
    let uri = ow_uri(tenant, id, Some(action));
    ow_send(router, peer, axum::http::Method::POST, &uri, "{}").await
}

/// Each of `probes` on each of `operations` answers its catalogue entry,
/// carries none of [`ow_traces`], and is byte for byte the answer to the
/// same probe on the toggle of `toggles` of the same index parity and, on
/// a tenant path, the answer to the same probe on [`OW_MISSING`].
async fn ow_check_revocations(
    router: &axum::Router,
    operations: &[Value],
    toggles: &[Value; 2],
    probes: &[(OwRevoke, &super::wire_fixture::WireError)],
    stage: &str,
) {
    use super::wire_fixture::assert_wire_error;

    for (index, operation) in operations.iter().enumerate() {
        let kind = operation["kind"].as_str().unwrap();
        let toggle = &toggles[index % 2];
        let traces = ow_traces(operation);
        for &(probe, expected) in probes {
            let (peer, tenant, action) = probe;
            let what = format!("{stage}: {kind}: {action} on {tenant:?} by {peer}");
            let answer = ow_revoke(router, probe, ow_id(operation)).await;
            assert_wire_error(&answer, expected, &what);
            ow_assert_no_trace(&answer, &traces, &what);
            let as_toggle = ow_revoke(router, probe, ow_id(toggle)).await;
            assert_eq!(answer, as_toggle, "{what}: not the toggle's answer");
            if tenant.is_some() {
                let missing = ow_revoke(router, probe, OW_MISSING).await;
                assert_eq!(answer, missing, "{what}: not a missing one's answer");
            }
        }
    }
}

#[tokio::test]
async fn a48_neg_an_approval_the_stored_state_refuses_is_the_same_409_for_all_four_operator_kinds()
{
    use axum::http::{Method, StatusCode};

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::{assert_wire_error, wire_error};

    let (db, pool, router) = ow_fixture().await;
    let operations = ow_request_all(&router, REQ, "adm_req").await;

    // Since the requests, the stored state refuses each plan: the
    // enrollment's key and the rotation's key registered by another
    // operator, the binding the create plans created, and the revision of
    // the binding the enable plans moved (enabled, then disabled again).
    credential(&pool, "crd_ow_enrolled", "adm_aud", &identity_of(OW_ENROLL)).await;
    credential(&pool, "crd_ow_added", "adm_aud", &identity_of(OW_ADD)).await;
    registry::test_support::create_admin_role_binding(
        &pool,
        &NewAdminRoleBinding {
            id: "rb_ow_since".into(),
            admin_id: "adm_target".into(),
            role: AdminRole::TrustAdmin,
            tenant_id: Some("ten_a".into()),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (revision, status) in [(1, Status::Enabled), (2, Status::Disabled)] {
        registry::test_support::update_admin_role_binding(
            &pool,
            "rb_target_off",
            revision,
            &AdminRoleBindingChanges { status },
        )
        .await
        .unwrap();
    }
    assert_eq!(binding_revision(&pool, "rb_target_off").await, 3);

    // The reads before the approvals, by the approver.
    let mut reads = Vec::new();
    for operation in &operations {
        let answer = ow_get(&router, SEC, &ow_uri(None, ow_id(operation), None)).await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        assert_eq!(answer.json(), *operation);
        reads.push(answer);
    }

    let before = whole(&pool).await;
    let not_approvable = wire_error("not_approvable");
    let mut answers = Vec::new();
    for (operation, read) in operations.iter().zip(&reads) {
        let id = ow_id(operation);
        let kind = operation["kind"].as_str().unwrap();
        let traces = ow_traces(operation);
        // Approved twice by a distinct instance security_admin: the same
        // 409 each time, which no retry turns into anything else.
        for attempt in 1..=2 {
            let what = format!("{kind}: approve {attempt}");
            let answer = ow_send(
                &router,
                SEC,
                Method::POST,
                &ow_uri(None, id, Some("approve")),
                &ow_echo(operation),
            )
            .await;
            assert_wire_error(&answer, &not_approvable, &what);
            ow_assert_no_trace(&answer, &traces, &what);
            answers.push(answer);
        }
        // Still pending: the read answers as before, byte for byte.
        let again = ow_get(&router, SEC, &ow_uri(None, id, None)).await;
        assert_eq!(again, *read, "{kind}: the read moved");
        assert_eq!(again.json()["outcome"], "pending", "{kind}");
    }
    // One answer for the four kinds: nothing in it says which kind, which
    // plan or which stored row refused it.
    assert_eq!(answers.len(), 8);
    for answer in &answers {
        assert_eq!(*answer, answers[0]);
    }
    assert_unchanged("the refused approvals", &before, &whole(&pool).await);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_cancel_and_reject_of_an_operator_operation_answer_as_the_toggles_do() {
    use axum::http::StatusCode;

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::wire_error;

    let (db, pool, router) = ow_fixture().await;
    // Requested by adm_both, instance security_admin and trust_admin of
    // ten_a, so its cancel on ten_a's path passes the path's role check and
    // reaches the operation.
    let operations = ow_request_all(&router, BOTH, "adm_both").await;
    let revision = flag(&policy(&pool).await).0;
    // The toggle's operations: [0] is cancelled, [1] rejected.
    let toggles = [
        ow_toggle(&router, BOTH, "adm_both", revision).await,
        ow_toggle(&router, BOTH, "adm_both", revision).await,
    ];
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let not_approvable = wire_error("not_approvable");

    // Pending: another's cancel and the requester's reject are 403 on the
    // instance path; on a tenant path the operation is a missing one.
    let before = whole(&pool).await;
    ow_check_revocations(
        &router,
        &operations,
        &toggles,
        &[
            ((SEC, None, "cancel"), &forbidden),
            ((BOTH, None, "reject"), &forbidden),
            ((BOTH, Some("ten_a"), "cancel"), &not_found),
            ((SEC, Some("ten_a"), "reject"), &not_found),
        ],
        "pending",
    )
    .await;
    assert_unchanged("the pending probes", &before, &whole(&pool).await);
    for operation in operations.iter().chain(&toggles) {
        let read = ow_get(&router, SEC, &ow_uri(None, ow_id(operation), None)).await;
        assert_eq!(read.json()["outcome"], "pending");
    }

    // Only the requester cancels, another security_admin rejects: the
    // even ones and toggles[0] are cancelled, the odd ones and toggles[1]
    // rejected, each answer the toggle's but for the operation's ID.
    let settle = |index: usize| {
        if index.is_multiple_of(2) {
            (BOTH, "cancel", "cancelled")
        } else {
            (SEC, "reject", "rejected")
        }
    };
    let mut settled_toggles = Vec::new();
    for (index, toggle) in toggles.iter().enumerate() {
        let (peer, action, outcome) = settle(index);
        let answer = ow_revoke(&router, (peer, None, action), ow_id(toggle)).await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        assert_eq!(
            answer.json(),
            json!({"id": ow_id(toggle), "outcome": outcome})
        );
        settled_toggles.push(answer);
    }
    for (index, operation) in operations.iter().enumerate() {
        let (peer, action, outcome) = settle(index);
        let kind = operation["kind"].as_str().unwrap();
        let answer = ow_revoke(&router, (peer, None, action), ow_id(operation)).await;
        let toggle = &settled_toggles[index % 2];
        assert_eq!(answer.status, toggle.status, "{kind}: {:?}", answer.body);
        assert_eq!(answer.headers, toggle.headers, "{kind}");
        let as_toggle = String::from_utf8(toggle.body.to_vec())
            .unwrap()
            .replace(ow_id(&toggles[index % 2]), ow_id(operation));
        assert_eq!(answer.body, as_toggle.as_bytes(), "{kind}");
        let read = ow_get(&router, SEC, &ow_uri(None, ow_id(operation), None)).await;
        assert_eq!(read.json()["outcome"], outcome, "{kind}");
    }

    // Settled (cancelled or rejected): a cancel by the requester and a
    // reject by another reach the revoked row, 409 `not_approvable`
    // (`check_open`: `NotApprovable(Revoked)`); the role checks before it
    // answer as while pending.
    let before = whole(&pool).await;
    ow_check_revocations(
        &router,
        &operations,
        &toggles,
        &[
            ((BOTH, None, "cancel"), &not_approvable),
            ((SEC, None, "reject"), &not_approvable),
            ((SEC, None, "cancel"), &forbidden),
            ((BOTH, None, "reject"), &forbidden),
            ((BOTH, Some("ten_a"), "cancel"), &not_found),
            ((SEC, Some("ten_a"), "reject"), &not_found),
        ],
        "settled",
    )
    .await;
    assert_unchanged("the settled probes", &before, &whole(&pool).await);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a48_neg_an_operator_operation_found_on_the_instance_path_only() {
    use axum::http::{Method, StatusCode};

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::{assert_wire_error, wire_error};

    let (db, pool, router) = ow_fixture().await;
    // Requested by adm_both, which may also act on ten_a's path.
    let operations = ow_request_all(&router, BOTH, "adm_both").await;
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");

    let before = whole(&pool).await;
    for operation in &operations {
        let id = ow_id(operation);
        let kind = operation["kind"].as_str().unwrap();
        let traces = ow_traces(operation);
        // The instance path reads it, for the approver and the requester:
        // the operation as the 202 gave it.
        for peer in [SEC, BOTH] {
            let read = ow_get(&router, peer, &ow_uri(None, id, None)).await;
            assert_eq!(read.status, StatusCode::OK, "{kind}: {:?}", read.body);
            assert_eq!(read.json(), *operation, "{kind}");
        }
        for tenant in OW_TENANTS {
            let path = Some(tenant);
            // A read: both are instance security_admins, who read every
            // tenant's path, and are told what a missing one is.
            for peer in [SEC, BOTH] {
                let what = format!("{kind}: GET on {tenant} by {peer}");
                let read = ow_get(&router, peer, &ow_uri(path, id, None)).await;
                assert_wire_error(&read, &not_found, &what);
                ow_assert_no_trace(&read, &traces, &what);
                let missing = ow_get(&router, peer, &ow_uri(path, OW_MISSING, None)).await;
                assert_eq!(read, missing, "{what}: not a missing one's answer");
            }
            // Acting on it there: the approve and the reject of an instance
            // security_admin, the requester's cancel. The cancel's role on a
            // tenant path is that tenant's trust_admin, so the requester is
            // told what a missing one is on its own tenant's path and is
            // refused before any row is read on another (403, the answer
            // for a missing ID there too).
            for (peer, action, body) in [
                (SEC, "approve", ow_echo(operation)),
                (SEC, "reject", "{}".to_owned()),
                (BOTH, "cancel", "{}".to_owned()),
            ] {
                let expected = if peer == SEC || tenant == "ten_a" {
                    &not_found
                } else {
                    &forbidden
                };
                let what = format!("{kind}: {action} on {tenant} by {peer}");
                let uri = ow_uri(path, id, Some(action));
                let answer = ow_send(&router, peer, Method::POST, &uri, &body).await;
                assert_wire_error(&answer, expected, &what);
                ow_assert_no_trace(&answer, &traces, &what);
                let uri = ow_uri(path, OW_MISSING, Some(action));
                let missing = ow_send(&router, peer, Method::POST, &uri, &body).await;
                assert_eq!(answer, missing, "{what}: not a missing one's answer");
            }
        }
        let read = ow_get(&router, SEC, &ow_uri(None, id, None)).await;
        assert_eq!(read.json()["outcome"], "pending", "{kind}");
    }
    assert_unchanged("the tenant paths", &before, &whole(&pool).await);

    // The instance path acts on it: a distinct security_admin approves
    // each, and the read then shows it applied.
    for operation in &operations {
        let id = ow_id(operation);
        let kind = operation["kind"].as_str().unwrap();
        let uri = ow_uri(None, id, Some("approve"));
        let answer = ow_send(&router, SEC, Method::POST, &uri, &ow_echo(operation)).await;
        assert_eq!(answer.status, StatusCode::OK, "{kind}: {:?}", answer.body);
        let json = answer.json();
        assert_eq!(json["result"], "applied", "{kind}");
        assert_eq!(json["operation_id"], id, "{kind}");
        let read = ow_get(&router, SEC, &ow_uri(None, id, None)).await;
        assert_eq!(read.json()["outcome"], "applied", "{kind}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The approver of the settled and expired probes, as in the tests above.
/// [`SEC_2`] is another instance `security_admin`.
const OW_APPROVER: &str = SEC;

/// The tenant kind beside the operator kinds: the keyset `ks_a` of `ten_a`
/// and, for each `(operation, version, point)` of `versions`, the pending
/// create of an enabled version of it with one ES256 key at `point`,
/// requested by `adm_trust` ([`TRUST`], `trust_admin` of `ten_a`) at the
/// router's clock through the library's gated submission
/// ([`create_version`]), as [`OW_APPROVER`] reads it on `ten_a`'s path.
async fn ow_tenant_operations(
    router: &axum::Router,
    pool: &PgPool,
    versions: &[(&str, &str, (&'static str, &'static str))],
) -> Vec<Value> {
    use axum::http::StatusCode;

    registry::test_support::create_trust_keyset(
        pool,
        &NewTrustKeyset {
            id: "ks_a".into(),
            tenant_id: "ten_a".into(),
            name: "partner".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let mut operations = Vec::new();
    for &(op, version, point) in versions {
        match create_version(pool, TRUST, op, version, ("k1", point), at(OW_HOUR)).await {
            Ok(Gated::Pending(_)) => {}
            other => panic!("{op}: not pending: {other:?}"),
        }
        let read = ow_get(router, OW_APPROVER, &ow_uri(Some("ten_a"), op, None)).await;
        assert_eq!(read.status, StatusCode::OK, "{op}: {:?}", read.body);
        let operation = read.json();
        assert_eq!(operation["kind"], "trust_keyset_version_create", "{op}");
        assert_eq!(operation["tenant_id"], "ten_a", "{op}");
        assert_eq!(operation["actor_id"], "adm_trust", "{op}");
        assert_eq!(operation["outcome"], "pending", "{op}");
        operations.push(operation);
    }
    operations
}

/// Who probes an operation: its requester ([`REQ`] for an instance one,
/// [`TRUST`] for `ten_a`'s), [`OW_APPROVER`], or [`SEC_2`].
#[derive(Debug, Clone, Copy)]
enum OwBy {
    Requester,
    Approver,
    Other,
}

/// The peer of `by` for `operation`.
fn ow_peer(operation: &Value, by: OwBy) -> &'static str {
    match by {
        OwBy::Requester => match operation["actor_id"].as_str().unwrap() {
            "adm_req" => REQ,
            "adm_trust" => TRUST,
            other => panic!("no requester key for {other}"),
        },
        OwBy::Approver => OW_APPROVER,
        OwBy::Other => SEC_2,
    }
}

/// The `action` (`approve`, `cancel` or `reject`) of `operation` by `by`
/// on its own path (the instance path, or its tenant's), through `router`:
/// an approve echoes the operation, a cancel or a reject sends `{}`.
async fn ow_act(
    router: &axum::Router,
    operation: &Value,
    by: OwBy,
    action: &str,
) -> super::wire_fixture::Answer {
    let body = if action == "approve" {
        ow_echo(operation)
    } else {
        "{}".to_owned()
    };
    let uri = ow_uri(
        operation["tenant_id"].as_str(),
        ow_id(operation),
        Some(action),
    );
    ow_send(
        router,
        ow_peer(operation, by),
        axum::http::Method::POST,
        &uri,
        &body,
    )
    .await
}

/// The read of `operation` on its own path by [`OW_APPROVER`].
async fn ow_read(router: &axum::Router, operation: &Value) -> super::wire_fixture::Answer {
    let uri = ow_uri(operation["tenant_id"].as_str(), ow_id(operation), None);
    ow_get(router, OW_APPROVER, &uri).await
}

/// `answer` is `reference` but for the operation's ID: the same status,
/// the same headers (`Content-Length` aside, which follows the body), and
/// the body of `reference` with `reference_id` in place of `id`.
#[track_caller]
fn ow_assert_but_id(
    answer: &super::wire_fixture::Answer,
    reference: &super::wire_fixture::Answer,
    (reference_id, id): (&str, &str),
    what: &str,
) {
    use axum::http::header::CONTENT_LENGTH;

    assert_eq!(answer.status, reference.status, "{what}: {:?}", answer.body);
    let headers = |answer: &super::wire_fixture::Answer| {
        let mut headers = answer.headers.clone();
        headers.remove(CONTENT_LENGTH);
        headers
    };
    assert_eq!(headers(answer), headers(reference), "{what}: headers");
    let expected = String::from_utf8(reference.body.to_vec())
        .unwrap()
        .replace(reference_id, id);
    assert_eq!(answer.body, expected.as_bytes(), "{what}: body");
}

/// A clock whose first sample is `first` and every later one `then`, with
/// the samples counted: through the admin router, an approve's first sample
/// is its preparation's (`prepare_approval`, before the transaction), its
/// second the request time of the transaction (`run_write`), its third the
/// approve's own, after the write (D28, step 6).
struct OwSteppingClock {
    first: SystemTime,
    then: SystemTime,
    samples: std::sync::atomic::AtomicUsize,
}

impl Clock for OwSteppingClock {
    fn now(&self) -> SystemTime {
        use std::sync::atomic::Ordering;

        if self.samples.fetch_add(1, Ordering::SeqCst) == 0 {
            self.first
        } else {
            self.then
        }
    }
}

/// Probes an applied (consumed) operator operation of each kind at the
/// wire, beside an applied toggle and an applied tenant kind (a keyset
/// version create of `ten_a`). Each is requested at [`OW_HOUR`] and
/// approved by [`OW_APPROVER`], which applies it (200 `applied`). Then a
/// second approve, a cancel and a reject, each by the requester, by the
/// approver and by another instance `security_admin` ([`SEC_2`]), on the
/// operation's own path, answer, as the code orders the checks:
///
/// - the approve of either `security_admin` and the reject of either: 409
///   `not_approvable` (`prepare_approval`'s unlocked state read, consumed
///   before revoked and expired, and `check_open` under the row lock in
///   `revoke_steps`: `NotApprovable(Consumed)`, mapped by
///   `admin_http::error::from_approval`);
/// - the requester's cancel: the same 409 (`check_open`);
/// - the requester's approve and reject: 403 `forbidden` (self-approval, or
///   for the tenant requester no instance `security_admin`, before the
///   state is read); the cancel of either `security_admin`: 403 `forbidden`
///   (another operator's operation on the instance path, or no
///   `trust_admin` of `ten_a` on its path).
///
/// Every answer is the catalogue's entry and byte for byte the toggle's and
/// the tenant kind's to the same probe, so the four kinds answer alike; no
/// probe writes anything (the whole ledger and the audit chain), so no
/// second object, and each read answers as before the probes.
#[tokio::test]
async fn a48_neg_an_applied_operator_operation_answers_later_probes_as_its_siblings_do() {
    use axum::http::StatusCode;

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::{assert_wire_error, wire_error};

    let (db, pool, router) = ow_fixture().await;
    let operations = ow_request_all(&router, REQ, "adm_req").await;
    let revision = flag(&policy(&pool).await).0;
    let toggle = ow_toggle(&router, REQ, "adm_req", revision).await;
    let tenant = ow_tenant_operations(&router, &pool, &[("op_ow_tk", "tkv_ow", P256_G)])
        .await
        .remove(0);

    // Applied, each by a distinct security_admin; the operator kinds
    // before the toggle, which turns the gate off.
    let mut reads = Vec::new();
    for operation in operations.iter().chain([&tenant, &toggle]) {
        let kind = operation["kind"].as_str().unwrap();
        let answer = ow_act(&router, operation, OwBy::Approver, "approve").await;
        assert_eq!(answer.status, StatusCode::OK, "{kind}: {:?}", answer.body);
        let json = answer.json();
        assert_eq!(json["result"], "applied", "{kind}");
        assert_eq!(json["operation_id"], ow_id(operation), "{kind}");
        let read = ow_read(&router, operation).await;
        assert_eq!(read.status, StatusCode::OK, "{kind}: {:?}", read.body);
        assert_eq!(read.json()["outcome"], "applied", "{kind}");
        reads.push(read);
    }

    let not_approvable = wire_error("not_approvable");
    let forbidden = wire_error("forbidden");
    let probes = [
        (OwBy::Approver, "approve", &not_approvable),
        (OwBy::Other, "approve", &not_approvable),
        (OwBy::Requester, "approve", &forbidden),
        (OwBy::Requester, "cancel", &not_approvable),
        (OwBy::Approver, "cancel", &forbidden),
        (OwBy::Other, "cancel", &forbidden),
        (OwBy::Approver, "reject", &not_approvable),
        (OwBy::Other, "reject", &not_approvable),
        (OwBy::Requester, "reject", &forbidden),
    ];
    let before = whole(&pool).await;
    for (by, action, expected) in probes {
        let what = format!("{action} by {by:?}");
        // The operator kinds first, each the catalogue's entry, then the
        // siblings' answers to the same probe.
        let mut answers = Vec::new();
        for operation in &operations {
            let kind = operation["kind"].as_str().unwrap();
            let what = format!("{kind}: {what}");
            let answer = ow_act(&router, operation, by, action).await;
            assert_wire_error(&answer, expected, &what);
            ow_assert_no_trace(&answer, &ow_traces(operation), &what);
            answers.push((kind, answer));
        }
        let as_toggle = ow_act(&router, &toggle, by, action).await;
        assert_wire_error(&as_toggle, expected, &format!("toggle: {what}"));
        let as_tenant = ow_act(&router, &tenant, by, action).await;
        assert_eq!(as_tenant, as_toggle, "tenant kind: {what}");
        for (kind, answer) in &answers {
            assert_eq!(
                *answer, as_toggle,
                "{kind}: {what}: not the toggle's answer"
            );
        }
    }
    assert_unchanged("the settled probes", &before, &whole(&pool).await);
    for (operation, read) in operations.iter().chain([&tenant, &toggle]).zip(&reads) {
        let again = ow_read(&router, operation).await;
        assert_eq!(again, *read, "{}: the read moved", ow_id(operation));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Probes an expired operator operation of each kind at the wire, beside
/// expired toggles and expired tenant-kind operations (keyset version
/// creates of `ten_a`). Each is requested at [`OW_HOUR`] and expires a day
/// later (its `expires_at`); a second router on the same database has its
/// clock at that expiry exactly. The rule is `now < expires_at`, to the
/// microsecond: `prepare_approval` reads the row open only when
/// `expires_at > now` (`READ_STATE`) and the approve's own sample refuses
/// `now >= expires_at` (step 6, D28); behind both, the `0005` check
/// `administrative_operation_consumed_before_expiry_check`
/// (`consumed_at < expires_at`) refuses the consume, which maps to the
/// same 409 (`admin_http::error::from_applied_registry`). The wire answer
/// does not tell these three apart, so this test pins the answer, not
/// which of them gave it.
///
/// - Approved by [`OW_APPROVER`] at the expiry: 409 `not_approvable`
///   (`NotApprovable(Expired)` from the preparation), byte for byte the
///   toggle's and the tenant kind's answer, and the same when the
///   preparation runs a microsecond before the expiry and only the
///   samples after it are at the expiry ([`OwSteppingClock`]: the third
///   sample is taken, so the preparation passed and the approve reached
///   its own check). The count of three samples (preparation, `run_write`'s
///   request time, the approve's own) pins an internal detail, which the
///   straddling case cannot do without: it is the proof that the approve
///   reached its own check. If a refactor changes the number of samples
///   and this assertion fails, adjust [`OwSteppingClock`]'s script and
///   the expected count; do not weaken the boundary assertions. Nothing
///   is written and each stays pending (D22).
/// - Cancelled by its requester or rejected by another `security_admin`
///   at the expiry: 200 with `cancelled` or `rejected`, as the toggle's
///   and the tenant kind's (`revoke_steps` reads no expiry; the service
///   test `an_expired_operation_may_be_cancelled_or_rejected_not_approved`
///   pins the same for the toggle and a tenant kind), each answer theirs
///   but for the operation's ID.
#[tokio::test]
async fn a48_neg_an_expired_operator_operation_is_not_approvable_but_still_revocable() {
    use std::sync::{Arc, atomic::AtomicUsize};

    use axum::http::StatusCode;

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::{assert_wire_error, wire_error};

    let (db, pool, router) = ow_fixture().await;
    // Two of each: one to cancel, one to reject.
    let to_cancel = ow_request_all(&router, REQ, "adm_req").await;
    let to_reject = ow_request_all(&router, REQ, "adm_req").await;
    let revision = flag(&policy(&pool).await).0;
    let toggles = [
        ow_toggle(&router, REQ, "adm_req", revision).await,
        ow_toggle(&router, REQ, "adm_req", revision).await,
    ];
    let tenants = ow_tenant_operations(
        &router,
        &pool,
        &[
            ("op_ow_tk_c", "tkv_ow_c", P256_G),
            ("op_ow_tk_r", "tkv_ow_r", P256_2G),
        ],
    )
    .await;
    let expiry = OW_HOUR + DAY;
    let everything: Vec<&Value> = to_cancel
        .iter()
        .chain(&to_reject)
        .chain(&toggles)
        .chain(&tenants)
        .collect();
    for operation in &everything {
        assert_eq!(operation["expires_at"], T0 + expiry, "{}", ow_id(operation));
    }
    let late = ow_router(&pool, Arc::new(FixedClock(at(expiry))), 0x5d);
    let not_approvable = wire_error("not_approvable");

    let before = whole(&pool).await;
    let refused = ow_act(&late, &toggles[0], OwBy::Approver, "approve").await;
    assert_wire_error(&refused, &not_approvable, "toggle: approve at the expiry");
    for operation in &everything {
        let id = ow_id(operation);
        let kind = operation["kind"].as_str().unwrap();
        let what = format!("{kind} {id}: approve at the expiry");
        let answer = ow_act(&late, operation, OwBy::Approver, "approve").await;
        assert_wire_error(&answer, &not_approvable, &what);
        assert_eq!(answer, refused, "{what}: not the toggle's answer");
        if operation["tenant_id"].is_null() {
            ow_assert_no_trace(&answer, &ow_traces(operation), &what);
        }
        // Prepared a microsecond before the expiry, applied at it.
        let clock = Arc::new(OwSteppingClock {
            first: at(expiry - 1),
            then: at(expiry),
            samples: AtomicUsize::new(0),
        });
        let straddling = ow_router(&pool, clock.clone(), 0x5e);
        let what = format!("{kind} {id}: prepared before the expiry, approved at it");
        let answer = ow_act(&straddling, operation, OwBy::Approver, "approve").await;
        assert_wire_error(&answer, &not_approvable, &what);
        assert_eq!(answer, refused, "{what}: not the toggle's answer");
        assert_eq!(
            clock.samples.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "{what}: the approve's own sample was not taken"
        );
    }
    assert_unchanged("the expired approvals", &before, &whole(&pool).await);
    for operation in &everything {
        let read = ow_read(&late, operation).await;
        assert_eq!(read.json()["outcome"], "pending", "{}", ow_id(operation));
    }

    // Revoked at the expiry: the toggle's answer and the tenant kind's,
    // but for the ID.
    for (set, toggle, tenant, by, action, outcome) in [
        (
            &to_cancel,
            &toggles[0],
            &tenants[0],
            OwBy::Requester,
            "cancel",
            "cancelled",
        ),
        (
            &to_reject,
            &toggles[1],
            &tenants[1],
            OwBy::Other,
            "reject",
            "rejected",
        ),
    ] {
        let as_toggle = ow_act(&late, toggle, by, action).await;
        assert_eq!(as_toggle.status, StatusCode::OK, "{:?}", as_toggle.body);
        assert_eq!(
            as_toggle.json(),
            json!({"id": ow_id(toggle), "outcome": outcome})
        );
        let as_tenant = ow_act(&late, tenant, by, action).await;
        ow_assert_but_id(
            &as_tenant,
            &as_toggle,
            (ow_id(toggle), ow_id(tenant)),
            &format!("tenant kind: {action}"),
        );
        for operation in set {
            let id = ow_id(operation);
            let kind = operation["kind"].as_str().unwrap();
            let what = format!("{kind}: {action} at the expiry");
            let answer = ow_act(&late, operation, by, action).await;
            ow_assert_but_id(&answer, &as_toggle, (ow_id(toggle), id), &what);
            ow_assert_but_id(&answer, &as_tenant, (ow_id(tenant), id), &what);
        }
        for operation in set.iter().chain([toggle, tenant]) {
            let read = ow_read(&late, operation).await;
            assert_eq!(read.json()["outcome"], outcome, "{}", ow_id(operation));
        }
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The positive side of the expiry boundary: with the clock a microsecond
/// before the expiry (`now < expires_at`, both of the approve's checks,
/// see the test above), an operator operation of each kind requested at
/// [`OW_HOUR`] is approved by [`OW_APPROVER`] and applied (200 `applied`,
/// the read `applied`).
#[tokio::test]
async fn a48_pos_an_operator_operation_approved_a_microsecond_before_its_expiry_applies() {
    use std::sync::Arc;

    use axum::http::StatusCode;

    let (db, pool, router) = ow_fixture().await;
    let operations = ow_request_all(&router, REQ, "adm_req").await;
    let expiry = OW_HOUR + DAY;
    let edge = ow_router(&pool, Arc::new(FixedClock(at(expiry - 1))), 0x5d);
    for operation in &operations {
        let kind = operation["kind"].as_str().unwrap();
        assert_eq!(operation["expires_at"], T0 + expiry, "{kind}");
        let answer = ow_act(&edge, operation, OwBy::Approver, "approve").await;
        assert_eq!(answer.status, StatusCode::OK, "{kind}: {:?}", answer.body);
        let json = answer.json();
        assert_eq!(json["result"], "applied", "{kind}");
        assert_eq!(json["operation_id"], ow_id(operation), "{kind}");
        let read = ow_read(&edge, operation).await;
        assert_eq!(read.json()["outcome"], "applied", "{kind}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// --- trust source writes at the wire (S4-2, open task (j)) ---
//
// The trust source writes on the admin router (`POST` and `PATCH` of
// `/admin/v1/tenants/{tenant}/trust-sources`, `admin_http::sources`), a
// tenant kind beside the keyset version create probed above, on
// [`operator_fixture`]'s database (the gate on) through the same router
// and fake acceptor ([`ow_fixture`], [`ow_send`]). A source is created as
// an outsider can create it: the create of `adm_trust` ([`TRUST`]) is
// pending (every create is widening) and [`OW_APPROVER`] approves it on
// `ten_a`'s path ([`sw_source`]). What these tests add to the service tests
// (`service/tests/admin_http_sources.rs`, the `short_disable` tests, and
// `service/tests/source_approval.rs`), which pin the semantics, is the
// outsider's view: every error answer compared with the wire error
// catalogue, the whole ledger unchanged by every refusal, the operation
// lists, and the short disable's 409 compared byte for byte with the
// full replace's and with a stale approve's. The trust source reads (the
// `GET` of both paths) are served; these tests observe a source's state
// through the answers of the writes, the operation reads and, for a row
// written by raw SQL with stored `proof_bounds` the service cannot write,
// the stored row itself and its single read (the reads are probed by the
// A49 and A22 wire tests and `service/tests/admin_http_sources_read.rs`).

/// `ten_a`'s trust sources, or its source `source`.
fn sw_uri(source: Option<&str>) -> String {
    match source {
        None => "/admin/v1/tenants/ten_a/trust-sources".to_owned(),
        Some(source) => format!("/admin/v1/tenants/ten_a/trust-sources/{source}"),
    }
}

/// The create body of an `uploaded_jwks` source of `ten_a` named `name` on
/// the keyset `ks_a` ([`ow_tenant_operations`] creates it) with `status`,
/// acknowledged: no destination, so no egress entry is needed.
fn sw_create_body(name: &str, status: &str) -> String {
    json!({
        "name": name,
        "kind": "uploaded_jwks",
        "exact_issuer": "https://issuer.example",
        "discovery_url": null,
        "jwks_keyset_id": "ks_a",
        "token_review_endpoint": null,
        "ca_bundle_ref": null,
        "ca_fingerprint": null,
        "reviewer_credential_ref": null,
        "review_timeout_ms": null,
        "audiences": ["https://identity.example.com"],
        "algorithms": ["ES256"],
        "proof_bounds": {"max_ttl_s": 600},
        "assertion_profile": "reusable_jwt",
        "stale_revocation_acknowledged": null,
        "replay_mode": "reusable",
        "status": status,
        "acknowledge_widening": true,
    })
    .to_string()
}

/// The short disable (public-api API-157's exception) at
/// `expected_revision`.
fn sw_short(expected_revision: i64) -> String {
    json!({"status": "disabled", "expected_revision": expected_revision}).to_string()
}

/// The full replace that echoes the fifteen mutable members of `object` (a
/// source as a write answers it) with `changes` applied, at
/// `expected_revision`, with `acknowledge_widening` when `acknowledge`.
fn sw_replace(
    object: &Value,
    changes: &[(&str, Value)],
    expected_revision: i64,
    acknowledge: bool,
) -> String {
    let mut body = json!({"expected_revision": expected_revision});
    for member in [
        "name",
        "exact_issuer",
        "discovery_url",
        "token_review_endpoint",
        "ca_bundle_ref",
        "ca_fingerprint",
        "reviewer_credential_ref",
        "review_timeout_ms",
        "audiences",
        "algorithms",
        "proof_bounds",
        "assertion_profile",
        "stale_revocation_acknowledged",
        "replay_mode",
        "status",
    ] {
        body[member] = object[member].clone();
    }
    for (member, value) in changes {
        body[*member] = value.clone();
    }
    if acknowledge {
        body["acknowledge_widening"] = json!(true);
    }
    body.to_string()
}

/// The `PATCH` of `body` on `ten_a`'s source `source` by [`TRUST`].
async fn sw_patch(router: &axum::Router, source: &str, body: &str) -> super::wire_fixture::Answer {
    ow_send(
        router,
        TRUST,
        axum::http::Method::PATCH,
        &sw_uri(Some(source)),
        body,
    )
    .await
}

/// `object` with `status` and `revision` set: the source a write answers.
fn sw_object(object: &Value, status: &str, revision: i64) -> Value {
    let mut object = object.clone();
    object["status"] = json!(status);
    object["revision"] = json!(revision);
    object
}

/// The open operations of `ten_a` as [`OW_APPROVER`] lists them (its
/// tenant path, `GET .../operations`): `(kind, id)`, by ID.
async fn sw_open(router: &axum::Router) -> Vec<(String, String)> {
    let answer = ow_get(router, OW_APPROVER, "/admin/v1/tenants/ten_a/operations").await;
    assert_eq!(
        answer.status,
        axum::http::StatusCode::OK,
        "{:?}",
        answer.body
    );
    let page = answer.json();
    assert_eq!(page["next"], Value::Null);
    page["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|operation| {
            assert_eq!(operation["outcome"], "pending");
            (
                operation["kind"].as_str().unwrap().to_owned(),
                ow_id(operation).to_owned(),
            )
        })
        .collect()
}

/// The last audit event, but its ID.
async fn sw_last_event(pool: &PgPool) -> Event {
    let mut last = events(pool).await.pop().unwrap();
    last.0 = String::new();
    last
}

/// The `trust_source.update` event of `adm_trust` on `source` from
/// `revision` to the next, outcome `success`, at the router's clock, but
/// its ID.
fn sw_updated(source: &str, revision: i64) -> Event {
    event(
        "",
        "adm_trust",
        "trust_source.update",
        source,
        Some(revision),
        Some(revision + 1),
        "success",
        OW_HOUR,
    )
}

/// A source of `ten_a` named `name` with `status`, as an outsider creates
/// it under the gate: the create by [`TRUST`] is 202 with a pending
/// `trust_source_create` (every create is widening), listed among `ten_a`'s
/// open operations; until it is approved, the source its plan names is not
/// an object: its short disable is the 404 of a source that does not exist,
/// byte for byte, and writes nothing. [`OW_APPROVER`] then approves it on
/// `ten_a`'s path (200 `applied`), whose object, revision 1, is returned.
async fn sw_source(router: &axum::Router, pool: &PgPool, name: &str, status: &str) -> Value {
    use axum::http::{Method, StatusCode};

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::{assert_wire_error, wire_error};

    let answer = ow_send(
        router,
        TRUST,
        Method::POST,
        &sw_uri(None),
        &sw_create_body(name, status),
    )
    .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{:?}", answer.body);
    let json = answer.json();
    assert_eq!(json["result"], "pending");
    let operation = json["operation"].clone();
    assert_eq!(operation["kind"], "trust_source_create");
    assert_eq!(operation["tenant_id"], "ten_a");
    assert_eq!(operation["actor_id"], "adm_trust");
    assert_eq!(operation["outcome"], "pending");
    let id = ow_id(&operation).to_owned();
    assert!(
        sw_open(router)
            .await
            .contains(&("trust_source_create".to_owned(), id.clone())),
        "{id} is not listed"
    );
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    let planned = plan["id"].as_str().unwrap().to_owned();

    let before = whole(pool).await;
    let missing = sw_patch(router, "tsrc_sw_missing", &sw_short(1)).await;
    assert_wire_error(&missing, &wire_error("not_found"), "an unknown source");
    let answer = sw_patch(router, &planned, &sw_short(1)).await;
    assert_eq!(answer, missing, "the pending create's source is an object");
    assert_unchanged("the pending create's source", &before, &whole(pool).await);

    let answer = ow_act(router, &operation, OwBy::Approver, "approve").await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    let json = answer.json();
    assert_eq!(json["result"], "applied");
    assert_eq!(json["operation_id"], id.as_str());
    let object = json["object"].clone();
    assert_eq!(object["id"], planned.as_str());
    assert_eq!(object["tenant_id"], "ten_a");
    assert_eq!(object["status"], status);
    assert_eq!(object["revision"], 1);
    object
}

/// The short disable of a source already disabled, at the wire, under the
/// gate: a source created disabled (revision 1, [`sw_source`]) takes the
/// short disable at its revision n, 200 `{"result":"applied","object":...}`
/// with the object as created but for the revision, n + 1, never 202, with
/// one `trust_source.update` event of `adm_trust` from n to n + 1, outcome
/// `success` (the status-only short disable, `submit_disable_source`: in
/// `submit_update_steps`, with no class, the tenant row `FOR SHARE`
/// (`lock_tenant_enabled`, never refused), the source row's revision alone
/// under `FOR NO KEY UPDATE` (`lock_source_revision`), then `status` and
/// `revision` alone (`DISABLE_SOURCE`)), and no operation (`ten_a`'s open
/// list stays empty); again at n + 1, the same with n + 2. A short disable
/// at any other revision, the previous one or one ahead, is 409
/// `stale_revision` (`lock_source_revision`'s
/// `RegistryError::StaleRevision`, mapped by
/// `admin_http::error::from_source_write`), the catalogue's bytes, byte
/// for byte the answer of the full-replace disable at the same revision
/// (`lock_source`'s), writing nothing (the whole ledger). The full-replace
/// disable that echoes the disabled source at its revision, without the
/// acknowledgement, is disable-only (the class `DisableOnly` of
/// `classify_source_update`, `Mode::Apply(OUTCOME_SUCCESS)`) and answers as
/// the short disable does: the same answer but the revision, the same
/// event.
#[tokio::test]
async fn a48_pos_a_short_disable_of_a_disabled_source_applies_at_once_and_bumps_the_revision() {
    use axum::http::StatusCode;

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::{assert_wire_error, wire_error};

    let (db, pool, router) = ow_fixture().await;
    ow_tenant_operations(&router, &pool, &[]).await;
    let object = sw_source(&router, &pool, "sw-source", "disabled").await;
    let source = object["id"].as_str().unwrap().to_owned();
    assert_eq!(sw_open(&router).await, []);

    // Twice at the stored revision: applied at once, the revision one more.
    let mut applied = Vec::new();
    for revision in [1, 2] {
        let count = events(&pool).await.len();
        let answer = sw_patch(&router, &source, &sw_short(revision)).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "{revision}: {:?}",
            answer.body
        );
        assert_eq!(
            answer.json(),
            json!({"result": "applied", "object": sw_object(&object, "disabled", revision + 1)}),
            "{revision}"
        );
        assert_eq!(events(&pool).await.len(), count + 1, "{revision}");
        assert_eq!(sw_last_event(&pool).await, sw_updated(&source, revision));
        assert_eq!(sw_open(&router).await, [], "{revision}");
        applied.push(answer);
    }

    // Stored at 3: the previous revision and one ahead are stale, as the
    // full-replace disable at the same revision, and write nothing.
    let stale = wire_error("stale_revision");
    let before = whole(&pool).await;
    for revision in [2, 4] {
        let what = format!("the short disable at {revision}");
        let answer = sw_patch(&router, &source, &sw_short(revision)).await;
        assert_wire_error(&answer, &stale, &what);
        let replace = sw_replace(&object, &[], revision, false);
        let as_replace = sw_patch(&router, &source, &replace).await;
        assert_eq!(answer, as_replace, "{what}: not the full replace's answer");
    }
    assert_unchanged("the stale disables", &before, &whole(&pool).await);
    assert_eq!(sw_open(&router).await, []);

    // The full-replace disable of the disabled source at 3: the short
    // disable's answer but the revision, and the same event.
    let answer = sw_patch(&router, &source, &sw_replace(&object, &[], 3, false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(answer.headers, applied[1].headers);
    assert_eq!(
        answer.json(),
        json!({"result": "applied", "object": sw_object(&object, "disabled", 4)})
    );
    assert_eq!(sw_last_event(&pool).await, sw_updated(&source, 3));
    assert_eq!(sw_open(&router).await, []);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A short disable leaves a pending source update stale, at the wire: with
/// the gate on, two widening full updates (a rename, acknowledged) of an
/// enabled source at revision 1 are each 202 with a pending
/// `trust_source_update` at expected revision 1. The short disable at 1
/// then applies at once (200, never gated: disable-only), the source
/// disabled at revision 2 under its old name, and writes no operation:
/// `ten_a`'s open list is the two updates and two keyset version creates
/// ([`ow_tenant_operations`]), still pending. Each update's approve, by
/// [`OW_APPROVER`] and by another instance `security_admin` ([`SEC_2`]),
/// is then 409 `stale_revision`: `apply_source_update` locks the source at
/// the operation's expected revision (`lock_source`), and
/// `admin_http::error::from_approval` maps `Source(Registry(StaleRevision))`
/// through `from_applied_registry` to `stale_revision`, not to the
/// `not_approvable` of the operator kinds (tasks, S4 write router open task
/// (g), open): this assertion is the tripwire for that item, to be changed
/// with it if the two answers are ever made one. It is the catalogue's
/// bytes, byte for byte the stale short
/// disable's answer, writes nothing (the whole ledger), and leaves the
/// operation pending. The requester's cancel and another
/// `security_admin`'s reject still answer 200, each the keyset version
/// create's answer to the same revocation but for the operation's ID; the
/// open list is then empty. The source is as the short disable left it:
/// a short disable at revision 2 applies with its old name, revision 3.
#[tokio::test]
async fn a48_neg_a_short_disable_leaves_a_pending_source_update_stale_but_revocable() {
    use axum::http::StatusCode;

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::{assert_wire_error, wire_error};

    let (db, pool, router) = ow_fixture().await;
    let tenants = ow_tenant_operations(
        &router,
        &pool,
        &[
            ("op_sw_tk_c", "tkv_sw_c", P256_G),
            ("op_sw_tk_r", "tkv_sw_r", P256_2G),
        ],
    )
    .await;
    let object = sw_source(&router, &pool, "sw-source", "enabled").await;
    let source = object["id"].as_str().unwrap().to_owned();

    // Two widening updates, each pending at revision 1.
    let mut updates = Vec::new();
    for name in ["sw-renamed-1", "sw-renamed-2"] {
        let rename = sw_replace(&object, &[("name", json!(name))], 1, true);
        let answer = sw_patch(&router, &source, &rename).await;
        assert_eq!(
            answer.status,
            StatusCode::ACCEPTED,
            "{name}: {:?}",
            answer.body
        );
        let json = answer.json();
        assert_eq!(json["result"], "pending", "{name}");
        let operation = json["operation"].clone();
        assert_eq!(operation["kind"], "trust_source_update", "{name}");
        assert_eq!(operation["tenant_id"], "ten_a", "{name}");
        assert_eq!(operation["actor_id"], "adm_trust", "{name}");
        assert_eq!(operation["expected_revision"], 1, "{name}");
        updates.push(operation);
    }

    // The short disable at 1: applied at once, no operation.
    let answer = sw_patch(&router, &source, &sw_short(1)).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        answer.json(),
        json!({"result": "applied", "object": sw_object(&object, "disabled", 2)})
    );
    assert_eq!(sw_last_event(&pool).await, sw_updated(&source, 1));
    let mut open: Vec<(String, String)> = updates
        .iter()
        .chain(&tenants)
        .map(|operation| {
            (
                operation["kind"].as_str().unwrap().to_owned(),
                ow_id(operation).to_owned(),
            )
        })
        .collect();
    open.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
    assert_eq!(sw_open(&router).await, open);

    // Each update's approve: the stale short disable's 409, nothing
    // written, still pending.
    let stale = wire_error("stale_revision");
    let before = whole(&pool).await;
    let stale_short = sw_patch(&router, &source, &sw_short(1)).await;
    assert_wire_error(&stale_short, &stale, "the short disable at 1");
    for operation in &updates {
        let id = ow_id(operation);
        for by in [OwBy::Approver, OwBy::Other] {
            let what = format!("{id}: approve by {by:?}");
            let answer = ow_act(&router, operation, by, "approve").await;
            assert_wire_error(&answer, &stale, &what);
            assert_eq!(
                answer, stale_short,
                "{what}: not the stale disable's answer"
            );
        }
        let read = ow_read(&router, operation).await;
        assert_eq!(read.status, StatusCode::OK, "{id}: {:?}", read.body);
        assert_eq!(read.json()["outcome"], "pending", "{id}");
    }
    assert_unchanged("the stale approvals", &before, &whole(&pool).await);
    assert_eq!(sw_open(&router).await, open);

    // Still revocable: the requester cancels one, another security_admin
    // rejects the other, each as the keyset version create's revocation.
    for ((update, tenant), (by, action, outcome)) in updates.iter().zip(&tenants).zip([
        (OwBy::Requester, "cancel", "cancelled"),
        (OwBy::Other, "reject", "rejected"),
    ]) {
        let as_tenant = ow_act(&router, tenant, by, action).await;
        assert_eq!(as_tenant.status, StatusCode::OK, "{:?}", as_tenant.body);
        assert_eq!(
            as_tenant.json(),
            json!({"id": ow_id(tenant), "outcome": outcome})
        );
        let answer = ow_act(&router, update, by, action).await;
        ow_assert_but_id(
            &answer,
            &as_tenant,
            (ow_id(tenant), ow_id(update)),
            &format!("{}: {action}", ow_id(update)),
        );
        for operation in [update, tenant] {
            let read = ow_read(&router, operation).await;
            assert_eq!(read.json()["outcome"], outcome, "{}", ow_id(operation));
        }
    }
    assert_eq!(sw_open(&router).await, []);

    // Nothing of the updates applied: disabled at 2 under the old name.
    let answer = sw_patch(&router, &source, &sw_short(2)).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        answer.json(),
        json!({"result": "applied", "object": sw_object(&object, "disabled", 3)})
    );
    assert_eq!(object["name"], "sw-source");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// --- the short disable of stored `proof_bounds` the service cannot write ---
//
// A row written outside the service (raw SQL here, a future importer) can
// store `proof_bounds` that no service write produces: a number beyond
// `f64` range or precision, or nesting deeper than `serde_json` reads. The
// short disable is status-only (`submit_disable_source`; the module docs of
// `service/src/trust/source.rs`, "The short disable"): it never reads the
// stored bounds before its write and never writes them, and its answer
// renders them from their `jsonb` text (`rendered_bounds`). The service
// tests (`service/tests/admin_http_sources.rs`, the short disable of bounds
// beyond `f64` precision or range and of bounds too deep to render) pin the
// semantics; these pin the outsider's view on A48's fixture: the answer's
// bytes as JSON, the stored row read back raw, the audit event and the
// whole ledger, in an enabled and a disabled tenant.

/// Stored bounds beyond `f64` range, one of each sign (PostgreSQL's `jsonb`
/// keeps `1e400` exactly, as a `numeric`).
const SW_HUGE_BOUNDS: &str = "{\"max_ttl_s\": 1e400, \"skew\": -1e400}";

/// Stored bounds beyond `f64` precision but within its range: `2^64 + 1`,
/// beyond the 64-bit integers `serde_json` keeps exactly, and the 34
/// significant digits of the `f64` nearest 0.1, cut short.
const SW_PRECISE_BOUNDS: &str =
    "{\"max_ttl_s\": 18446744073709551617, \"skew\": 0.1000000000000000055511151231257827}";

/// The levels of [`sw_deep_bounds`]: PostgreSQL's `jsonb` takes them,
/// `serde_json` stops at its recursion limit of 128.
const SW_DEEP: usize = 200;

/// Stored bounds with [`SW_DEEP`] objects nested under `deep`, a number at
/// the bottom, beside a member within range.
fn sw_deep_bounds() -> String {
    format!(
        "{{\"max_ttl_s\": 600, \"deep\": {}1{}}}",
        "{\"d\": ".repeat(SW_DEEP),
        "}".repeat(SW_DEEP)
    )
}

/// Writes `text` as the stored `proof_bounds` of `ten_a`'s source `source`
/// by raw SQL, the revision one more (`trust_source_revision`): no write of
/// the service stores such bounds.
async fn sw_set_raw_bounds(pool: &PgPool, source: &str, text: &str) {
    let written = sqlx::query(
        "UPDATE trust_source SET proof_bounds = $3::jsonb, revision = revision + 1 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind("ten_a")
    .bind(source)
    .bind(text)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(written.rows_affected(), 1, "{source}");
}

/// Every column of `ten_a`'s stored source `source` but `status` and
/// `revision`, as the database's own text, and its `proof_bounds` as text:
/// read-only SQL, never through `serde_json`, which would round a number
/// beyond `f64` precision and refuse one beyond its range.
async fn sw_kept(pool: &PgPool, source: &str) -> (String, String) {
    sqlx::query_as(
        "SELECT (to_jsonb(t) - 'status' - 'revision')::text, proof_bounds::text \
         FROM trust_source t WHERE tenant_id = 'ten_a' AND id = $1",
    )
    .bind(source)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The stored `status` and `revision` of `ten_a`'s source `source`.
async fn sw_stored(pool: &PgPool, source: &str) -> (String, i64) {
    sqlx::query_as(
        "SELECT status::text, revision FROM trust_source WHERE tenant_id = 'ten_a' AND id = $1",
    )
    .bind(source)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// `before` and `after` differ in `trust_source`, `audit_event` and
/// `audit_chain_head` only, and the audit chain moved by one: an applied
/// short disable wrote its source and its one event, and nothing else.
#[track_caller]
fn sw_assert_disable_written(
    before: &super::ledger::Ledger,
    after: &super::ledger::Ledger,
    what: &str,
) {
    assert_eq!(after.head, before.head + 1, "{what}: the audit chain");
    assert_eq!(
        after.tables.len(),
        before.tables.len(),
        "{what}: the tables"
    );
    for (old, new) in before.tables.iter().zip(&after.tables) {
        assert_eq!(old.0, new.0, "{what}: the tables");
        let written = ["audit_chain_head", "audit_event", "trust_source"];
        if !written.contains(&new.0.as_str()) {
            assert!(old == new, "{what}: a write in the table {}", new.0);
        }
    }
}

/// The short disable of a source whose stored `proof_bounds` are `bounds`
/// (raw SQL), at the wire, under the gate. Two enabled sources of `ten_a`
/// ([`sw_source`]) get `bounds` (revision 2), each stored text holding each
/// of `marks`. On the first in the enabled tenant, then on the second once
/// `ten_a` is disabled (the short disable takes the tenant row
/// `FOR SHARE`, `lock_tenant_enabled`, and is never refused for its
/// status), the short disable at 2 and again, on the source it disabled,
/// at 3: each 200 `{"result":"applied","object":...}`, the object as
/// created but `status` `disabled`, the revision one more and
/// `proof_bounds` `answered`; the stored row then holds `disabled` and
/// that revision, every other column its text byte for byte, `proof_bounds`
/// included; one `trust_source.update` event of `adm_trust` from the
/// revision to the next, outcome `success` ([`sw_updated`]); and nothing
/// else in the ledger. When `read` is given, the single `GET` of the source
/// by [`TRUST`] after each is that error, the catalogue's bytes, writing
/// nothing.
async fn sw_short_disable_of_raw_bounds(
    bounds: &str,
    marks: &[&str],
    answered: &Value,
    read: Option<&super::wire_fixture::WireError>,
) {
    use axum::http::StatusCode;

    use super::ledger::{assert_unchanged, ledger as whole};
    use super::wire_fixture::assert_wire_error;

    let (db, pool, router) = ow_fixture().await;
    ow_tenant_operations(&router, &pool, &[]).await;
    let mut sources = Vec::new();
    for name in ["sw-bounds-1", "sw-bounds-2"] {
        let object = sw_source(&router, &pool, name, "enabled").await;
        let source = object["id"].as_str().unwrap().to_owned();
        sw_set_raw_bounds(&pool, &source, bounds).await;
        assert_eq!(sw_stored(&pool, &source).await, ("enabled".into(), 2));
        sources.push((object, source));
    }

    for (tenant, (object, source)) in ["enabled", "disabled"].into_iter().zip(&sources) {
        if tenant == "disabled" {
            let disabled = registry::test_support::update_tenant(
                &pool,
                "ten_a",
                1,
                &registry::TenantPatch {
                    name: None,
                    status: Some(Status::Disabled),
                },
            )
            .await
            .unwrap();
            assert_eq!(disabled.status, Status::Disabled);
        }
        let kept = sw_kept(&pool, source).await;
        for mark in marks {
            assert!(kept.1.contains(mark), "{tenant}: {mark} not in {}", kept.1);
        }
        // The enabled source, then the source it disabled.
        for revision in [2, 3] {
            let what = format!("the {tenant} tenant, the short disable at {revision}");
            let before = whole(&pool).await;
            let answer = sw_patch(&router, source, &sw_short(revision)).await;
            assert_eq!(answer.status, StatusCode::OK, "{what}: {:?}", answer.body);
            let mut expected = sw_object(object, "disabled", revision + 1);
            expected["proof_bounds"] = answered.clone();
            assert_eq!(
                answer.json(),
                json!({"result": "applied", "object": expected}),
                "{what}"
            );
            assert_eq!(sw_kept(&pool, source).await, kept, "{what}: the stored row");
            assert_eq!(
                sw_stored(&pool, source).await,
                ("disabled".into(), revision + 1),
                "{what}"
            );
            assert_eq!(
                sw_last_event(&pool).await,
                sw_updated(source, revision),
                "{what}"
            );
            let after = whole(&pool).await;
            sw_assert_disable_written(&before, &after, &what);

            if let Some(read) = read {
                let get = ow_get(&router, TRUST, &sw_uri(Some(source))).await;
                assert_wire_error(&get, read, &format!("{what}: its GET"));
                assert_unchanged(&format!("{what}: its GET"), &after, &whole(&pool).await);
            }
        }
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The short disable of stored bounds beyond `f64` range, at the wire
/// ([`sw_short_disable_of_raw_bounds`] with [`SW_HUGE_BOUNDS`]): in an
/// enabled and a disabled tenant, on an enabled source and again on the
/// source it disabled, 200 applied, the revision one more, the stored row
/// unchanged but `status` and `revision` (the stored `1e400` and `-1e400`
/// are the 401-digit integers `jsonb` writes), one `trust_source.update`
/// event with outcome `success`, nothing else written. The answer's
/// `proof_bounds` holds each number clamped to the largest finite `f64` of
/// its sign (`saturated_numbers`, `MAX_FINITE`): `max_ttl_s`
/// `1.7976931348623157e308`, `skew` `-1.7976931348623157e308`, compared as
/// JSON numbers. The single `GET` of the row is 500 `server_error`, which
/// writes nothing: its `proof_bounds` does not decode (the module docs,
/// "The short disable"; the tasks' S4 write router note (k)). That `GET`
/// answer is the documented current behaviour, to change with the reads fix
/// (the single and list `GET` of such a row answering 200): when that
/// lands, this assertion flips by a deliberate edit of this test, not by
/// surprise.
#[tokio::test]
async fn a48_pos_a_short_disable_of_stored_bounds_beyond_f64_range_applies_and_answers_them_clamped()
 {
    let digits = format!("1{}", "0".repeat(400));
    let negative = format!("-{digits}");
    sw_short_disable_of_raw_bounds(
        SW_HUGE_BOUNDS,
        &[
            &format!("\"max_ttl_s\": {digits}"),
            &format!("\"skew\": {negative}"),
        ],
        &json!({"max_ttl_s": f64::MAX, "skew": -f64::MAX}),
        Some(&super::wire_fixture::wire_error("server_error")),
    )
    .await;
}

/// The short disable of stored bounds nested deeper than `serde_json`
/// reads, at the wire ([`sw_short_disable_of_raw_bounds`] with
/// [`sw_deep_bounds`], 200 levels): in an enabled and a disabled tenant,
/// on an enabled source and again on the source it disabled, 200 applied,
/// the revision one more, the stored row unchanged but `status` and
/// `revision`, one `trust_source.update` event with outcome `success`,
/// nothing else written. The answer's `proof_bounds` is `null`: the stored
/// bounds cannot be rendered (`rendered_bounds` is `None`,
/// `DisabledSource::proof_bounds_rendered` false), and the disable stands.
/// The single `GET` of the row is 500 `server_error`, which writes nothing
/// (the module docs, "The short disable"): the documented current
/// behaviour, to change with the reads fix (200 with `proof_bounds` per its
/// scan and `null` rules), when this assertion flips by a deliberate edit.
#[tokio::test]
async fn a48_pos_a_short_disable_of_stored_bounds_too_deep_to_render_applies_and_answers_null() {
    sw_short_disable_of_raw_bounds(
        &sw_deep_bounds(),
        &[&"{\"d\": ".repeat(SW_DEEP), "\"max_ttl_s\": 600"],
        &Value::Null,
        Some(&super::wire_fixture::wire_error("server_error")),
    )
    .await;
}

/// The short disable of stored bounds beyond `f64` precision but within
/// its range, at the wire ([`sw_short_disable_of_raw_bounds`] with
/// [`SW_PRECISE_BOUNDS`]): in an enabled and a disabled tenant, on an
/// enabled source and again on the source it disabled, 200 applied, the
/// revision one more, the stored row unchanged but `status` and `revision`
/// (the stored digits kept), one `trust_source.update` event with outcome
/// `success`, nothing else written. The answer's `proof_bounds` holds each
/// number as the nearest `f64` (`2^64` and `0.1`, compared as JSON
/// numbers). Its single `GET` is not pinned here.
#[tokio::test]
async fn a48_pos_a_short_disable_of_stored_bounds_beyond_f64_precision_applies_and_answers_them_rounded()
 {
    sw_short_disable_of_raw_bounds(
        SW_PRECISE_BOUNDS,
        &[
            "\"max_ttl_s\": 18446744073709551617",
            "\"skew\": 0.1000000000000000055511151231257827",
        ],
        &json!({"max_ttl_s": 18_446_744_073_709_551_616.0_f64, "skew": 0.1}),
        None,
    )
    .await;
}
