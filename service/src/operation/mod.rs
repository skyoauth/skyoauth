//! The second-approver flow of gated writes
//! (`docs/proposals/second-approver-gated-writes.md`, PRs 3 to 5; IR-052
//! to IR-054; tasks section 2, the approve endpoints): the request digest,
//! the operation kinds, the approval ([`prepare_approval`], then
//! [`approve_operation`]), its cancel and reject ([`cancel_operation`],
//! [`reject_operation`]), the toggle of `widening_second_approver`
//! ([`submit_widening_toggle`]; D16), and the approve dispatch of the
//! keyset kinds, whose requests are [`crate::trust`]'s
//! `submit_create_version` and `submit_enable_version` (PR 4), and of the
//! trust source kinds, whose requests are its `submit_create_source` and
//! `submit_update_source` (PR 5), and of the operator kinds, whose requests
//! are the gated writes of [`crate::admin::operator`] (S5c).
//!
//! Every pick below is the proposal's (a lead pick, 2026-11-23, D1 to D29)
//! unless marked (inferred). The maintainer ratified the ADRs directionally
//! on 2026-11-24 and Gate M0 passed in #140: the lead picks stay
//! implementation choices that ordinary review can change, and a change to
//! a user ruling goes back to the user.
//!
//! # Wired to the admin router
//!
//! The admin write routes of S4-1, S4-2 and S4-3
//! ([`crate::admin_http::ADMIN_WRITE_ROUTES`], on the request layer of
//! [`crate::admin_http`]) call these functions:
//! `POST /admin/v1/operations/{operation}/approve` and
//! `POST /admin/v1/tenants/{tenant}/operations/{operation}/approve` call
//! [`prepare_approval`], then [`approve_operation`]; their `/cancel` twins
//! call [`cancel_operation`] and their `/reject` twins
//! [`reject_operation`]; `PATCH /admin/v1/instance-security-policy` calls
//! [`submit_widening_toggle`]. The router's `GET` routes call the read
//! path (the crate-private `read_operation_in` and `list_operations_in`,
//! in the router's bounded read transaction; Q1, D22, D29, and D4 of the
//! M1a lead decisions). Nothing calls them at startup. The keyset
//! version routes (`POST /admin/v1/tenants/{tenant}/keysets/{keyset}/versions`
//! and `PATCH .../versions/{version}`) call the gated keyset requests of
//! [`crate::trust`] ([`crate::trust::submit_create_version`],
//! [`crate::trust::submit_enable_version`]), and the operator routes
//! (`/admin/v1/operators`, `/admin/v1/operator-roles`; S5d) call the
//! operator writes of [`crate::admin`], whose gated forms are the four
//! operator kinds, which the approve, cancel and reject routes serve. The
//! trust source routes (`POST /admin/v1/tenants/{tenant}/trust-sources` and
//! `PATCH .../trust-sources/{source}`; S4-2) call the gated trust source
//! requests ([`crate::trust::submit_create_source`],
//! [`crate::trust::submit_update_source`]). The server
//! serves the admin router only when its admin listener is configured
//! (`SKYOAUTH_ADMIN_*`).
//!
//! [`OperationKind`] has the toggle, the two keyset kinds
//! (`trust_keyset_version_create`, `_enable`), the two trust source
//! kinds (`trust_source_create`, `_update`), the four operator kinds
//! (`operator_enroll`, `operator_credential_add`,
//! `operator_role_binding_create`, `operator_role_binding_enable`) and the
//! two egress kinds (`egress_allowlist_entry_create`,
//! `egress_allowlist_entry_enable`;
//! `docs/proposals/egress-gated-operation-kinds.md`) and the five service
//! grant kinds (`service_grant_create`, `service_grant_update`,
//! `service_grant_delete`, `service_grant_binding_add`,
//! `service_grant_audience_add`; S3c-3a of
//! `docs/proposals/workload-admin-routes.md`, tenant operations of a
//! tenant `trust_admin`) and the three principal binding kinds
//! (`principal_binding_create`, `principal_binding_update`,
//! `principal_binding_delete`; S3c-3b, tenant operations of a tenant
//! `trust_admin` too) and the two trust keyset kinds
//! (`trust_keyset_create`, `trust_keyset_enable`, whose requests are
//! [`crate::trust::submit_create_keyset`] and
//! [`crate::trust::submit_update_keyset`]'s re-enable, tenant operations of a
//! tenant `trust_admin` too); any
//! other stored kind is [`NotApprovableReason::WrongKind`] (inferred).
//! `0005` stores the kind as an open, bounded name, so a kind needs no
//! migration (`service/migrations/README.md`).
//!
//! # The pending operation
//!
//! A pending gated write is one `administrative_operation` row (section 2):
//! the requester as `actor_id`, the kind, the request digest ([`DigestEnvelope`]), the
//! target's revision as `expected_revision`, the plan, `expires_at` the
//! request's `now` plus [`PENDING_OPERATION_TTL`] floored to a whole
//! microsecond (D5), outcome `pending`, and as `audit_id` the
//! `administrative_operation.create` event, appended first. Its outcome
//! becomes `applied`, `cancelled` or `rejected`, and stays `pending` after
//! expiry (D22). Every plan holds `requester_credential_id`, the
//! credential the request was authorized with (D21); the toggle's plan holds
//! `widening_second_approver` too, and nothing else (inferred: no version
//! member, since the digest prefix carries the version). A keyset create's
//! plan holds the version's ID, keyset, window, status and provenance, its
//! canonical public projection and fingerprint, never the raw upload, and
//! the algorithms the upload was validated against (D25); a keyset
//! enable's names the version, its keyset and its stored fingerprint
//! (section 2). A source create's plan holds every member of the new
//! source; a source update's holds the source's ID, its fifteen mutable
//! members and `changed`, the sorted names of the members that differ from
//! the stored row (inferred: the member names are the registry's). An
//! operator kind's plan holds the IDs of the rows its write creates,
//! generated at the request, and what the write takes: an enrollment's the
//! identity's and the credential's IDs, the ID of the credential's event,
//! the key's public DER `SubjectPublicKeyInfo` (unpadded base64url), its
//! trust anchor reference and the identity's `created_at_us`; a rotation's
//! the operator, the credential's ID and the key; a binding create's the
//! binding's ID, operator, role and tenant; a binding enable's the binding
//! and its stored operator, role and tenant ([`crate::admin::operator`],
//! "Pending operations"). Every operator kind is an instance operation,
//! a tenant binding's included. An egress kind's plan holds the entry's
//! ID, `purpose`, `exact_destination` and `status`: a create's the new
//! entry's, its ID generated at the request, an enable's the stored
//! entry's, read at the request ([`crate::admin::egress`]); both are
//! instance operations. A trust keyset create's plan holds the new keyset's
//! ID, name and status, its tenant being the operation's; a trust keyset
//! enable's holds the keyset's ID and the name the request asks for, the
//! stored one or a new one ([`crate::trust::keyset_parent`]). No plan
//! holds a secret: a source names its CA bundle and reviewer credential by
//! reference only.
//!
//! # Approve
//!
//! [`prepare_approval`] runs outside any transaction: it authorizes first
//! (the approver's lookup, an instance `security_admin`, a miss is
//! [`ApprovalError::Unauthorized`]), then reads the operation's immutable
//! columns and state without a lock (another scope is
//! [`ApprovalError::NotFound`], the approver's own operation
//! [`ApprovalError::SelfApproval`], then the kind, consumed, revoked and
//! expired, [`ApprovalError::NotApprovable`]), and only then reads the
//! digest and the plan and parses it (D20). A plan that is not exactly its
//! kind's members is [`ApprovalError::PlanIntegrity`]. For a keyset create
//! it then parses the plan's projection in full on the Stage A pool, against
//! the plan's algorithms that the caller's `allowed` holds too (D25; a
//! refusal is [`ApprovalError::Keyset`]), and checks its fingerprint
//! ([`ApprovalError::PlanIntegrity`]). Its reads and its parse are two
//! steps, the crate-private `read_approval_in` and `ApprovalRead::prepare`:
//! [`prepare_approval`] runs the reads on one pooled connection and
//! releases it before the parse; the admin router's approve runs them in
//! its bounded read transaction instead and ends that before the parse, so
//! no connection, snapshot or lock is held while a keyset create's parse
//! waits for a Stage A worker (the S7 note, 2(c)).
//!
//! [`approve_operation`] runs in a savepoint of the caller's transaction,
//! only under `READ COMMITTED` (section 3, approve steps 2 to 7):
//!
//! 1. the transaction's isolation ([`ApprovalError::UnsupportedIsolation`]);
//! 2. without a lock: the approver's lookup, then the operation's immutable
//!    `tenant_id`, `actor_id` and `kind` (the scope, self-approval and the
//!    kind, as above), then its plan's `requester_credential_id` (a plan
//!    without it is [`ApprovalError::PlanIntegrity`]). The kind is checked
//!    here, not under the row lock: the requester's role, which the next
//!    step locks, depends on it, and the kind and the plan are immutable
//!    (section 3, approve step 2);
//! 3. both operators' rows `FOR SHARE` in the `0005` order
//!    ([`authorize_approval_locked`]): the approver, the requester's
//!    submitting credential, identity and role (Q5; D21; a refusal is
//!    [`ApprovalError::Unauthorized`], [`ApprovalError::SelfApproval`] or
//!    [`ApprovalError::RequesterNotAuthorized`]); then the requester's
//!    credential key against the policy row's signature algorithm policy,
//!    read without a lock (`docs/proposals/signature-algorithm-policy.md`,
//!    slice 4): a key whose algorithm is `blocked` is
//!    [`ApprovalError::RequesterNotAuthorized`], as a disabled credential
//!    is, after a WARN `signature_algorithm.blocked`, and a policy that
//!    cannot be read is [`ApprovalError::PolicyUnavailable`] once step 4's
//!    checks have passed (so a mismatched echo is still
//!    [`ApprovalError::EchoMismatch`]); then, for a
//!    role binding enable only, the binding the prepared plan names
//!    `FOR NO KEY UPDATE`, before the operation row in the `0005` order of
//!    the tables (`admin_role_binding` before `administrative_operation`);
//! 4. the operation row `FOR NO KEY UPDATE`: consumed or revoked is
//!    [`ApprovalError::NotApprovable`]; a stored digest or expected
//!    revision unequal to the echo, or a digest unequal to the one
//!    [`prepare_approval`] read, is [`ApprovalError::EchoMismatch`]; a
//!    digest recomputed from the stored row unequal to the stored one, a
//!    locked plan unequal to the one [`prepare_approval`] parsed, or, for a
//!    keyset create, a parsed projection that is not byte for byte the
//!    locked plan's (D24), is [`ApprovalError::PlanIntegrity`];
//! 5. the kind's post-authorization step (D26). The toggle: the policy row
//!    `FOR NO KEY UPDATE` (missing: [`ApprovalError::PolicyUnavailable`],
//!    D18), its revision against `expected_revision`
//!    ([`ApprovalError::StaleRevision`], D19), and its compare-and-set. A
//!    keyset create: the provenance check again, then the operation's
//!    tenant row `FOR SHARE`, a disabled tenant being
//!    [`KeysetWriteError::TenantDisabled`] (lead ruling, 2026-12-11: a
//!    create or an enable requested before its tenant was disabled is not
//!    applied after; the operation stays pending, and its cancel and reject
//!    read no tenant and stay allowed), then the create's steps
//!    from the plan in the operation's tenant (the parent lock, the cap,
//!    the overlap check, the insert). A keyset enable: the tenant row as for
//!    a create, then the version's keyset
//!    and fingerprint against the plan's (inferred: both immutable, so
//!    another value is [`ApprovalError::PlanIntegrity`]), then the enable's
//!    steps at `expected_revision`. A keyset write's refusal, its stale
//!    revision and a disabled tenant included, is [`ApprovalError::Keyset`].
//!    The tenant is read after steps 2 to 4, so a caller the approval
//!    refuses (an approver without the role, the requester, an operation
//!    outside the path) learns nothing of its status. A source create: a
//!    plan whose tenant is not the operation's is
//!    [`ApprovalError::PlanIntegrity`] (inferred), then the operation's
//!    tenant row `FOR SHARE`, a disabled tenant being
//!    [`SourceWriteError::TenantDisabled`] (lead ruling, 2026-12-11, as for
//!    a keyset create), then the create's steps
//!    (the syntax, the algorithm names, the egress entries `FOR SHARE`, the
//!    insert). A source
//!    update: the tenant row as for a create, unless the plan is
//!    disable-only (its `status` `disabled` and its `changed` naming no
//!    other member; the request applies such an update at once, so only a
//!    plan written outside the service is one), then the source row
//!    `FOR NO KEY UPDATE` at `expected_revision`, a
//!    plan whose `changed` is not what its changes change on that row
//!    ([`ApprovalError::PlanIntegrity`], inferred; so a plan that skipped
//!    the tenant is disable-only against the locked row, or is refused),
//!    then the update's steps
//!    (the changed destinations, the algorithm names the update adds, their
//!    entries, the compare-and-set, which
//!    takes the row `FOR UPDATE` and may wait for a token exchange's
//!    `FOR KEY SHARE`). The class (Q2) is not decided again (inferred: the
//!    revision pins the row it was read from). A source write's refusal,
//!    its stale revision and a disabled tenant included, is
//!    [`ApprovalError::Source`]. An
//!    operator kind reruns its direct write's checks and registry writes
//!    from the plan ([`crate::admin::operator`], "Pending operations"):
//!    the key's check (enrollment, rotation), the operator's existence
//!    (rotation, binding create), for a tenant binding the tenant row
//!    `FOR SHARE` after the operation row (a disabled tenant is
//!    [`AdminWriteError::TenantDisabled`], the ruling of 2026-12-11 as for
//!    a keyset create), for an enable the binding locked in step 3, which
//!    must be the plan's operator, role and tenant
//!    ([`ApprovalError::PlanIntegrity`] otherwise, inferred: all three are
//!    immutable), at `expected_revision`. Its refusal is the direct
//!    write's error in [`ApprovalError::Operator`], a stale revision
//!    included, and so is a key already registered or a binding that
//!    already exists, whether at the request already or only since: the
//!    request reads no unique key, so such an operation goes pending and
//!    stays pending until it is cancelled, rejected or expires. None of the four
//!    narrows, so no last-`security_admin` check runs. An egress kind reads
//!    no tenant row and no policy row. A create: the destination rule again
//!    ([`AdminWriteError::InvalidDestination`]), then the insert of the
//!    plan's entry, where a `(purpose, exact_destination)` pair or an ID
//!    already taken, at the request already or only since, is
//!    `AlreadyExists`. An enable: the entry row `FOR NO KEY UPDATE`, after
//!    the operation row (`egress_allowlist_entry` is a `0002` table), a
//!    missing entry being `NotFound` and another revision than
//!    `expected_revision` `StaleRevision`; then its `purpose`,
//!    `exact_destination` and `status` must be the plan's
//!    ([`ApprovalError::PlanIntegrity`] otherwise, inferred), the stored
//!    destination passes the rule again
//!    ([`AdminWriteError::InvalidStoredDestination`]), and the
//!    compare-and-set to `enabled`. Its refusal is the direct write's error
//!    in [`ApprovalError::Egress`], and the operation stays pending. A
//!    grant kind reads no policy row: the operation's tenant row
//!    `FOR SHARE` first, a disabled tenant being
//!    [`AdminWriteError::TenantDisabled`] (the ruling of 2026-12-11 as for
//!    a keyset create); then, in the `0005` order of the tables, the
//!    stored objects the plan carries. A create: the request's reads again
//!    (the assignments, the service principal, the bindings and the
//!    resource servers, each `FOR SHARE`), a reference the stored state
//!    now refuses being the direct write's error; then each object
//!    against the plan's: another revision, or one missing, is
//!    `StaleRevision`, an object unequal at the same revision
//!    [`ApprovalError::PlanIntegrity`]; then the insert. An update: the
//!    grant `FOR NO KEY UPDATE` at `expected_revision` (`NotFound`,
//!    `StaleRevision`), an impersonation grant being `Guard`, and the
//!    members the changes change on it, and their stored values, must be
//!    the plan's `changed` and `prior` ([`ApprovalError::PlanIntegrity`]
//!    otherwise); then the compare-and-set. A delete: the grant
//!    `FOR UPDATE` at `expected_revision`, read strictly, which must be the
//!    plan's ([`ApprovalError::PlanIntegrity`] otherwise), then the
//!    delete's guards on it (a grant enabled since is `Guard`; its enable
//!    moved the revision, so `StaleRevision` comes first), then the
//!    delete. A binding addition: the binding `FOR SHARE`, an addition of
//!    an audience its assignment `FOR SHARE` (in the `0005` order, before
//!    the grant), against the plan's (another revision, or none, is
//!    `StaleRevision`, the same revision with other content
//!    [`ApprovalError::PlanIntegrity`]); then the grant
//!    `FOR NO KEY UPDATE` at `expected_revision` (`NotFound`,
//!    `StaleRevision`), read strictly, which must be the plan's
//!    ([`ApprovalError::PlanIntegrity`] otherwise); then the list
//!    statement's compare-and-set, whose keys and guards refuse what the
//!    stored state now refuses. Its refusal is the direct write's error in
//!    [`ApprovalError::Grant`], and the operation stays pending. A binding
//!    kind as a grant kind: no policy row, the tenant row `FOR SHARE`
//!    first, then its domain rows in the `0005` order. A create: the
//!    workload principal, then the trust source, each `FOR SHARE`, against
//!    the plan's (another revision `StaleRevision`; one missing, or a
//!    principal no longer a workload principal, the insert's foreign-key
//!    refusal; the same revision with other content
//!    [`ApprovalError::PlanIntegrity`]),
//!    then the insert, whose predicate check, unique name and foreign keys
//!    refuse a plan the stored state now refuses. An update: the binding
//!    `FOR NO KEY UPDATE` at `expected_revision`, whose `changed` and
//!    `prior` must be the plan's, then the compare-and-set. A delete: the
//!    binding `FOR UPDATE` at `expected_revision`, which must be the
//!    plan's, then its guard (enabled since: `Guard`), then its references
//!    read again, a reference that appeared since the request being
//!    `Guard`, then the delete. Its refusal is the direct write's error in
//!    [`ApprovalError::Binding`], and the operation stays pending. A trust
//!    keyset kind reads no policy row: the operation's tenant row
//!    `FOR SHARE` first, a disabled tenant being
//!    [`KeysetWriteError::TenantDisabled`] (a create and a re-enable widen).
//!    A create: the insert of the plan's keyset in the operation's tenant,
//!    where a name or an ID already taken, at the request already or only
//!    since, is `AlreadyExists`. An enable: the keyset row
//!    `FOR NO KEY UPDATE` at `expected_revision` (`NotFound`,
//!    `StaleRevision`), which must still be disabled
//!    ([`ApprovalError::PlanIntegrity`] otherwise, inferred: the request
//!    queues only the enable of a disabled keyset, and the revision pins the
//!    row it read), then the compare-and-set to `enabled` with the plan's
//!    name, where a name taken since is `AlreadyExists`. Its refusal is
//!    [`ApprovalError::Keyset`], and the operation stays pending. Each
//!    returns the row and its domain event, unstamped (an enrollment two
//!    rows and two events);
//! 6. **the clock** (D28): the injected [`Clock`] is sampled once, after
//!    the registry write and before the first append, and floored to a
//!    whole microsecond. `now >= expires_at` is
//!    [`NotApprovableReason::Expired`], and the savepoint rollback undoes
//!    the write, so nothing is written. Every lock wait comes before the
//!    sample; only the append's own waits (the tenant row
//!    `FOR KEY SHARE` and the audit head) come after it (Limits). Then the
//!    operation's next revision: an operation at `i64::MAX` has none, which
//!    is [`ApprovalError::PlanIntegrity`] (no write leaves one there), and
//!    the same rollback undoes the write;
//! 7. through `append_audit_event`: `administrative_operation.approve`
//!    (the approver as actor, the pending operation as `object_id`, its
//!    revision and the next), the `approve` operation (the approver, the
//!    pending operation as `approves_operation_id`, its tenant, digest and
//!    expected revision copied, plan `{}`, no expiry, outcome `success`),
//!    the domain event (the requester as actor, outcome `success`; an
//!    enrollment's second event, `admin_credential.create`, next, with the
//!    plan's `credential_event_id`), then the pending row consumed at the
//!    sample with outcome `applied`.
//!
//! One clock sample is the time of both events and the `consumed_at`.
//!
//! # Cancel and reject
//!
//! Both run in a savepoint, only under `READ COMMITTED`: the actor's lookup
//! without a lock, the operation's immutable columns (the scope check as in
//! the approve), the actor's rows `FOR SHARE`
//! ([`authorize_operator_locked`]), the operation row `FOR NO KEY UPDATE`
//! (consumed or already revoked is [`ApprovalError::NotApprovable`]; an
//! expired operation may still be revoked; one at revision `i64::MAX`,
//! which has no next revision, is [`ApprovalError::PlanIntegrity`] and
//! nothing is written), then the audit head: the event
//! (`administrative_operation.cancel` or `.reject`, the actor, the pending
//! operation as `object_id`, its revision and the next), the revoking
//! operation (kind `cancel` or `reject`, its digest and expected revision
//! copied, plan `{}`, no expiry, outcome `success`, inferred as for the
//! approve), and the pending row revoked with outcome `cancelled` or
//! `rejected`.
//!
//! - **Cancel** is by the requester: the presented credential's operator
//!   must be the operation's `actor_id` and still hold the kind's role,
//!   through any enabled, unrevoked credential of that identity (section
//!   3). The role is looked up from the path before the operation is read
//!   (inferred: every kind of the flow on the instance path is an instance
//!   `security_admin` write, the toggle, the operator and the egress kinds,
//!   and on a
//!   tenant path a tenant
//!   `trust_admin` write, section 6), so a caller without it learns
//!   nothing about the operation. Another operator's operation is
//!   [`ApprovalError::NotFound`] on a tenant path, like a missing one, so
//!   one `trust_admin` learns nothing of another's (proposal, "PR 4 as
//!   implemented"); on the instance path it is
//!   [`ApprovalError::Unauthorized`] (inferred), since any instance
//!   `security_admin` may read it there anyway.
//! - **Reject** is by an instance `security_admin` who is not the
//!   requester: the requester is [`ApprovalError::SelfApproval`]
//!   (inferred: the approve's refusal, since a reject is the approver's
//!   decision).
//!
//! # The toggle
//!
//! [`submit_widening_toggle`] requests a change of
//! `widening_second_approver` (section 3, "The toggle"; D16, D19): in a
//! savepoint, only under `READ COMMITTED`, the requester's instance
//! `security_admin` rows `FOR SHARE`, then, for a request that sets it to
//! false, `acknowledge_widening` (without it,
//! [`ApprovalError::WideningNotAcknowledged`]), then the policy row
//! `FOR NO KEY UPDATE`, never `FOR SHARE`, in both branches (a missing row
//! is [`ApprovalError::PolicyUnavailable`]), and its revision against the
//! request's `expected_revision` ([`ApprovalError::StaleRevision`]). With
//! `single_actor_mode` on it applies at once: the compare-and-set and
//! `instance_security_policy.update` with outcome `success_single_actor`.
//! Otherwise it goes pending, whatever the current or the requested value,
//! for a distinct `security_admin` to approve on the instance path: turning
//! the setting on or off needs that approver (IR-052,
//! `docs/contracts/identity-registry.md:423-427`; tasks:147;
//! ADR-008:100-103). A request for the current value (a no-op) is accepted
//! like any other (inferred): applied at once it writes the same value at
//! the next revision; pending, its approval only advances the revision, so
//! every other pending toggle goes stale at its approval. Turning the
//! setting off is a widening write (the user's ruling, 2026-11-24, relayed
//! by the lead; tasks:147; ADR-008 item 12): every request that sets it to
//! false needs `acknowledge_widening`, whatever the current value (a false
//! to false request included) and under `single_actor_mode` too; a request
//! that sets it to true does not. The flag is checked where the trust
//! writes check theirs (request step 3): after the authorization, so a
//! caller without the role learns nothing from it, and before the policy
//! row's lock and any write, so a refusal writes nothing (no event, no
//! operation, no policy change). The authorization is the toggle's own,
//! instance `security_admin` through [`authorize_operator_locked`]
//! (tasks:147), not the trust writes' `authorize_trust_admin`.
//!
//! # Lock order
//!
//! As the proposal declares ("Lock order"): the operator rows `FOR SHARE`
//! in the `0005` order; a role binding enable's binding
//! `FOR NO KEY UPDATE` (its approve); the pending operation row `FOR NO KEY UPDATE`
//! (approve, cancel, reject); an egress enable's entry row
//! `FOR NO KEY UPDATE` (its approve, after the operation row and before the
//! registry write); the policy row `FOR NO KEY UPDATE` (the
//! toggle, request and approve) or `FOR SHARE` (a keyset or source
//! request; and, read again for the signature algorithm policy, the
//! approve of a keyset create or enable, a source create or update, an
//! `operator_enroll` or an `operator_credential_add`, after the operation
//! row; `docs/proposals/signature-algorithm-policy.md`, slice 2); the
//! `tenant` row `FOR SHARE` (a keyset request, after the
//! policy row, and a keyset approve, after the operation row; see
//! [`crate::trust::keyset`], "Order and locks"; a source create's or
//! update's request after the policy row, and its approve after the
//! operation and policy rows but for a disable-only update plan; see
//! [`crate::trust::source`], "Order and locks"; a tenant role binding's
//! request after the policy row and its approve after the operation row;
//! a cancel or a reject takes none); the `trust_keyset` row `FOR NO KEY UPDATE` (a keyset request
//! and approve) or the `trust_source` row `FOR NO KEY UPDATE` (a source
//! update's request and approve) and then the egress entries `FOR SHARE`;
//! the registry write; the clock sample (approve); the audit head last.
//! One operation is applied per transaction (D17). A `40001` or `40P01` is
//! [`RegistryError::Retry`] in [`ApprovalError::Registry`], or, when an
//! operator kind's write meets it, in [`ApprovalError::Operator`]
//! (`Operator(Registry(Retry))`); a caller retries both alike. The order
//! leaves one cycle open: the approve of a role binding enable holds both
//! operators' active `security_admin` bindings `FOR SHARE` (step 3) and
//! then takes its target binding `FOR NO KEY UPDATE`, so two approvers that
//! each approve the enable of the other's `security_admin` binding at once
//! deadlock, and one fails with that `40P01`, closed, its operation still
//! pending ([`crate::admin::operator`], "Order and locks").
//!
//! # Errors and rollback
//!
//! Every function but [`prepare_approval`] runs in a savepoint of the
//! caller's transaction, releases it on `Ok` and rolls it back on `Err`: an
//! `Err` leaves no operation, no event and no target change, and the
//! caller's transaction usable. Refusals are not audited. No error's
//! `Display` or `Debug` holds a digest, an ID, a revision or another value
//! of the request (section 10).
//!
//! [`authorize_approval_locked`]: crate::persistence::registry::authorize_approval_locked
//! [`authorize_operator_locked`]: crate::persistence::registry::authorize_operator_locked
//! [`RegistryError::Retry`]: crate::persistence::registry::RegistryError::Retry

mod approval;
pub(crate) mod binding_plan;
mod digest;
pub(crate) mod egress_plan;
pub(crate) mod grant_plan;
pub(crate) mod keyset_plan;
pub(crate) mod operator_plan;
#[cfg(test)]
mod pilot;
mod read;
pub(crate) mod source_plan;
mod toggle;

use std::{
    fmt,
    time::{Duration, SystemTime},
};

pub(crate) use approval::{ApprovalRead, read_approval_in};
pub use approval::{
    PreparedApproval, approve_operation, approve_operation_with_flagged_event, cancel_operation,
    prepare_approval, reject_operation,
};
pub use digest::{
    DIGEST_PREFIX, DigestEnvelope, DigestLengthError, NotCanonical, RequestDigest, canonical_plan,
};
pub(crate) use digest::{from_microseconds, microseconds_since_epoch};
pub use read::{OperationReadError, OperationRecord};
pub(crate) use read::{list_operations_in, read_operation_in};
pub use toggle::{MAX_OPERATION_BYTES, OPERATION_ANSWER_MARGIN, submit_widening_toggle};
// The operation reads' test compares its length with theirs.
#[cfg(test)]
pub(crate) use toggle::RenderedOperation;
pub(crate) use toggle::{PendingRequest, encode_error, insert_pending};
pub(crate) use toggle::{RenderedGrant, check_grant_answer_size};

use crate::admin::AdminWriteError;
use crate::persistence::registry::{
    AdminCredential, AdminIdentity, AdminRole, AdminRoleBinding, AuditActor, EgressAllowlistEntry,
    InstanceSecurityPolicy, NewAuditEvent, OperatorScope, PrincipalBinding, RegistryError,
    ServiceGrant, TrustKeyset, TrustKeysetVersion, TrustSource,
};
use crate::trust::{
    KeysetWriteError, SourceWriteError,
    write::{GatedWriteError, WriteError},
};

/// How long a pending operation stays approvable (D5; Q1, ruled by the
/// user, 2026-11-23).
pub const PENDING_OPERATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// The plan member that names the requester's submitting credential (D21).
pub const PLAN_REQUESTER_CREDENTIAL_ID: &str = "requester_credential_id";

/// The toggle's plan member: the requested value.
pub const PLAN_WIDENING_SECOND_APPROVER: &str = "widening_second_approver";

/// The outcome of a pending operation (inferred values, section 2).
pub const OUTCOME_PENDING: &str = "pending";
/// The outcome of an approved operation.
pub const OUTCOME_APPLIED: &str = "applied";
/// The outcome of an operation its requester cancelled.
pub const OUTCOME_CANCELLED: &str = "cancelled";
/// The outcome of an operation an approver rejected.
pub const OUTCOME_REJECTED: &str = "rejected";
/// The outcome of an event, and of an `approve`, `cancel` or `reject`
/// operation.
pub const OUTCOME_SUCCESS: &str = "success";
/// The outcome of the event of a write applied at once under
/// `single_actor_mode` (section 7; Q4; inferred value, as section 7's whole
/// value set).
pub const OUTCOME_SUCCESS_SINGLE_ACTOR: &str = "success_single_actor";
/// The outcome of the event of a widening write applied at once, with the
/// flag, while `widening_second_approver` is off (section 7; D23; inferred
/// value, as section 7's whole value set).
pub const OUTCOME_SUCCESS_WIDENING: &str = "success_widening";

/// A kind of gated write (section 2; inferred names). `#[non_exhaustive]`:
/// a later gated kind (Q7's grants, for one) adds a variant.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationKind {
    /// A trust keyset version create, enabled or disabled (Q3).
    TrustKeysetVersionCreate,
    /// A trust keyset version enable, a re-enable and an enable of an
    /// enabled version included.
    TrustKeysetVersionEnable,
    /// A trust source create.
    TrustSourceCreate,
    /// A trust source update other than a disable-only one (Q2).
    TrustSourceUpdate,
    /// A change of `widening_second_approver` (the toggle).
    InstanceSecurityPolicyUpdate,
    /// An operator enrollment: an identity and its first credential, one
    /// write ([`crate::admin::enroll_operator`]; S5c).
    OperatorEnroll,
    /// Another credential of an existing operator, a rotation
    /// ([`crate::admin::add_operator_credential`]).
    OperatorCredentialAdd,
    /// A role binding create, of any role and scope
    /// ([`crate::admin::create_role_binding`]).
    OperatorRoleBindingCreate,
    /// A role binding enable, a re-enable and an enable of an enabled
    /// binding included ([`crate::admin::enable_role_binding`]).
    OperatorRoleBindingEnable,
    /// An egress allowlist entry create, enabled or disabled
    /// ([`crate::admin::create_egress_entry`]).
    EgressAllowlistEntryCreate,
    /// An egress allowlist entry enable, a re-enable and an enable of an
    /// enabled entry included ([`crate::admin::enable_egress_entry`]).
    EgressAllowlistEntryEnable,
    /// A service grant create, enabled or disabled, but a dormant
    /// impersonation grant's, which applies directly
    /// ([`crate::admin::create_service_grant`]).
    ServiceGrantCreate,
    /// A service grant update that is not disable-only, an enable of an
    /// enabled grant included ([`crate::admin::update_service_grant`]).
    ServiceGrantUpdate,
    /// A service grant delete ([`crate::admin::delete_service_grant`]).
    ServiceGrantDelete,
    /// An addition of an allowed binding to a service grant
    /// ([`crate::admin::add_service_grant_binding`]).
    ServiceGrantBindingAdd,
    /// An addition of an audience to a service grant
    /// ([`crate::admin::add_service_grant_resource_server`]).
    ServiceGrantAudienceAdd,
    /// A principal binding create, enabled or disabled
    /// ([`crate::admin::create_principal_binding`]).
    PrincipalBindingCreate,
    /// A principal binding update that is not disable-only, an enable of an
    /// enabled binding included ([`crate::admin::update_principal_binding`]).
    PrincipalBindingUpdate,
    /// A principal binding delete ([`crate::admin::delete_principal_binding`]).
    PrincipalBindingDelete,
    /// A trust keyset create, enabled or disabled
    /// ([`crate::trust::submit_create_keyset`]).
    TrustKeysetCreate,
    /// A trust keyset re-enable: a disabled keyset made enabled, renamed in
    /// the same write or not ([`crate::trust::submit_update_keyset`]). No
    /// other keyset update is gated.
    TrustKeysetEnable,
}

impl OperationKind {
    /// Every kind.
    pub const ALL: &[Self] = &[
        Self::TrustKeysetVersionCreate,
        Self::TrustKeysetVersionEnable,
        Self::TrustSourceCreate,
        Self::TrustSourceUpdate,
        Self::InstanceSecurityPolicyUpdate,
        Self::OperatorEnroll,
        Self::OperatorCredentialAdd,
        Self::OperatorRoleBindingCreate,
        Self::OperatorRoleBindingEnable,
        Self::EgressAllowlistEntryCreate,
        Self::EgressAllowlistEntryEnable,
        Self::ServiceGrantCreate,
        Self::ServiceGrantUpdate,
        Self::ServiceGrantDelete,
        Self::ServiceGrantBindingAdd,
        Self::ServiceGrantAudienceAdd,
        Self::PrincipalBindingCreate,
        Self::PrincipalBindingUpdate,
        Self::PrincipalBindingDelete,
        Self::TrustKeysetCreate,
        Self::TrustKeysetEnable,
    ];

    /// The `kind` column's value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustKeysetVersionCreate => "trust_keyset_version_create",
            Self::TrustKeysetVersionEnable => "trust_keyset_version_enable",
            Self::TrustSourceCreate => "trust_source_create",
            Self::TrustSourceUpdate => "trust_source_update",
            Self::InstanceSecurityPolicyUpdate => "instance_security_policy_update",
            Self::OperatorEnroll => "operator_enroll",
            Self::OperatorCredentialAdd => "operator_credential_add",
            Self::OperatorRoleBindingCreate => "operator_role_binding_create",
            Self::OperatorRoleBindingEnable => "operator_role_binding_enable",
            Self::EgressAllowlistEntryCreate => "egress_allowlist_entry_create",
            Self::EgressAllowlistEntryEnable => "egress_allowlist_entry_enable",
            Self::ServiceGrantCreate => "service_grant_create",
            Self::ServiceGrantUpdate => "service_grant_update",
            Self::ServiceGrantDelete => "service_grant_delete",
            Self::ServiceGrantBindingAdd => "service_grant_binding_add",
            Self::ServiceGrantAudienceAdd => "service_grant_audience_add",
            Self::PrincipalBindingCreate => "principal_binding_create",
            Self::PrincipalBindingUpdate => "principal_binding_update",
            Self::PrincipalBindingDelete => "principal_binding_delete",
            Self::TrustKeysetCreate => "trust_keyset_create",
            Self::TrustKeysetEnable => "trust_keyset_enable",
        }
    }

    /// The kind whose name is exactly `name` (byte-wise), if any.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.as_str() == name)
    }

    /// The scope and role the requester of an operation of this kind in
    /// `tenant_id` holds (section 6), or `None` when the kind does not
    /// belong to that scope (a toggle, an operator or an egress write names
    /// no tenant, a trust write always names one). An operator write is an
    /// instance operation of instance `security_admin`, a tenant role
    /// binding's included (R9: the operator tables are instance authority;
    /// the binding's tenant is in its plan), and so is an egress write (the
    /// allowlist is instance-global, IR-152). A grant or a binding write is
    /// a tenant operation of the tenant's `trust_admin`, as a trust write.
    fn requester_role(self, tenant_id: Option<&str>) -> Option<(OperatorScope<'_>, AdminRole)> {
        match (self, tenant_id) {
            (
                Self::InstanceSecurityPolicyUpdate
                | Self::OperatorEnroll
                | Self::OperatorCredentialAdd
                | Self::OperatorRoleBindingCreate
                | Self::OperatorRoleBindingEnable
                | Self::EgressAllowlistEntryCreate
                | Self::EgressAllowlistEntryEnable,
                None,
            ) => Some((OperatorScope::Instance, AdminRole::SecurityAdmin)),
            (
                Self::TrustKeysetVersionCreate
                | Self::TrustKeysetVersionEnable
                | Self::TrustSourceCreate
                | Self::TrustSourceUpdate
                | Self::ServiceGrantCreate
                | Self::ServiceGrantUpdate
                | Self::ServiceGrantDelete
                | Self::ServiceGrantBindingAdd
                | Self::ServiceGrantAudienceAdd
                | Self::PrincipalBindingCreate
                | Self::PrincipalBindingUpdate
                | Self::PrincipalBindingDelete
                | Self::TrustKeysetCreate
                | Self::TrustKeysetEnable,
                Some(tenant_id),
            ) => Some((OperatorScope::Tenant(tenant_id), AdminRole::TrustAdmin)),
            (
                Self::InstanceSecurityPolicyUpdate
                | Self::OperatorEnroll
                | Self::OperatorCredentialAdd
                | Self::OperatorRoleBindingCreate
                | Self::OperatorRoleBindingEnable
                | Self::EgressAllowlistEntryCreate
                | Self::EgressAllowlistEntryEnable,
                Some(_),
            )
            | (
                Self::TrustKeysetVersionCreate
                | Self::TrustKeysetVersionEnable
                | Self::TrustSourceCreate
                | Self::TrustSourceUpdate
                | Self::ServiceGrantCreate
                | Self::ServiceGrantUpdate
                | Self::ServiceGrantDelete
                | Self::ServiceGrantBindingAdd
                | Self::ServiceGrantAudienceAdd
                | Self::PrincipalBindingCreate
                | Self::PrincipalBindingUpdate
                | Self::PrincipalBindingDelete
                | Self::TrustKeysetCreate
                | Self::TrustKeysetEnable,
                None,
            ) => None,
        }
    }
}

/// What a gated write returns: the write, or the pending operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gated<T> {
    Applied(T),
    Pending(PendingOperation),
}

/// A pending operation as its request stored it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOperation {
    pub id: String,
    pub kind: OperationKind,
    pub request_digest: RequestDigest,
    pub expected_revision: i64,
    /// Floored to a whole microsecond, as stored.
    pub expires_at: SystemTime,
}

/// The request's common input. `event_id` is the one event a request
/// appends (the domain event, or `administrative_operation.create`);
/// `operation_id` is used only when the write goes pending (T10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submission<'a> {
    /// The canonical public identity of the presented credential.
    pub public_identity: &'a str,
    /// The toggle needs it only to set `widening_second_approver` to false
    /// (see the module docs, "The toggle").
    pub acknowledge_widening: bool,
    pub operation_id: &'a str,
    pub event_id: &'a str,
    pub now: SystemTime,
}

/// The path an approve, cancel or reject is called on: an instance
/// operation is found only on the instance path and a tenant's only on its
/// tenant's path (section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalScope<'a> {
    Instance,
    Tenant(&'a str),
}

impl ApprovalScope<'_> {
    /// Whether an operation of `tenant_id` is in this scope (byte-wise).
    fn holds(self, tenant_id: Option<&str>) -> bool {
        match self {
            Self::Instance => tenant_id.is_none(),
            Self::Tenant(scope) => tenant_id == Some(scope),
        }
    }
}

/// What the approver echoes (tasks:149).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalEcho {
    pub request_digest: RequestDigest,
    pub expected_revision: i64,
}

/// The IDs an approve writes (T10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalIds<'a> {
    pub approve_operation_id: &'a str,
    pub approve_event_id: &'a str,
    pub write_event_id: &'a str,
}

/// The IDs a cancel or reject writes (T10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeIds<'a> {
    pub revoking_operation_id: &'a str,
    pub event_id: &'a str,
}

/// The server clock, sampled by the approve after its registry write and
/// before its first append (D28). Production uses [`SystemClock`]; tests
/// inject their own.
pub trait Clock: Sync {
    fn now(&self) -> SystemTime;
}

/// [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// The requester as the request authorized it, or as the approve's locked
/// lookup checked the plan's credential; the post-authorization step
/// functions take it (D26).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Requester {
    pub(crate) admin_id: String,
    pub(crate) credential_id: String,
}

/// A step function's domain event, without its ID, time and outcome; the
/// caller stamps and appends it (the request with its `now`, the approve
/// with its one clock sample; D26, D28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnstampedEvent {
    pub(crate) tenant_id: Option<String>,
    pub(crate) actor: AuditActor,
    pub(crate) action: &'static str,
    pub(crate) object_id: String,
    pub(crate) previous_revision: Option<i64>,
    pub(crate) new_revision: Option<i64>,
}

impl UnstampedEvent {
    /// The event with its ID, time and outcome.
    pub(crate) fn stamp(self, id: &str, timestamp: SystemTime, outcome: &str) -> NewAuditEvent {
        NewAuditEvent {
            id: id.into(),
            tenant_id: self.tenant_id,
            timestamp,
            actor: self.actor,
            action: self.action.into(),
            object_id: self.object_id,
            previous_revision: self.previous_revision,
            new_revision: self.new_revision,
            outcome: outcome.into(),
        }
    }

    /// The `<entity>.use_flagged_algorithm` event `action` of the write
    /// whose event this is (`docs/proposals/signature-algorithm-policy.md`,
    /// section 4): the same tenant, actor and object, and no revision,
    /// since it records a use of the row, not a change (inferred).
    pub(crate) fn flagged_use(&self, action: &'static str) -> Self {
        Self {
            tenant_id: self.tenant_id.clone(),
            actor: self.actor.clone(),
            action,
            object_id: self.object_id.clone(),
            previous_revision: None,
            new_revision: None,
        }
    }
}

/// The row an approval wrote. `#[non_exhaustive]`: a later gated kind adds
/// a variant. Not `Eq`: a keyset version's provenance and a source's proof
/// bounds are JSON.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum Applied {
    /// A keyset version created or enabled.
    KeysetVersion(TrustKeysetVersion),
    /// A trust keyset created or re-enabled.
    Keyset(TrustKeyset),
    /// A trust source created or updated.
    Source(TrustSource),
    InstanceSecurityPolicy(InstanceSecurityPolicy),
    /// An operator enrolled: its identity and its first credential.
    OperatorEnrolled {
        identity: AdminIdentity,
        credential: AdminCredential,
    },
    /// An operator credential registered (a rotation).
    OperatorCredential(AdminCredential),
    /// A role binding created or enabled.
    OperatorRoleBinding(AdminRoleBinding),
    /// An egress allowlist entry created or enabled.
    EgressAllowlistEntry(EgressAllowlistEntry),
    /// A service grant created, updated or added to (a binding or an
    /// audience), or, for a delete, the grant as it was before it was
    /// deleted.
    ServiceGrant(ServiceGrant),
    /// A principal binding created or updated, or, for a delete, the
    /// binding as it was before it was deleted.
    PrincipalBinding(PrincipalBinding),
}

/// Why an operation cannot be approved, cancelled or rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotApprovableReason {
    Consumed,
    Revoked,
    /// `now >= expires_at` (approve only: an expired operation may be
    /// cancelled or rejected).
    Expired,
    /// Not a kind of the flow, or not of the path's scope.
    WrongKind,
}

/// Why a function of this module did not succeed (section 10). On every
/// variant from a function with a savepoint, it is rolled back.
///
/// `Display` is fixed text per variant and `Debug` names the variant (and
/// the reason of [`Self::NotApprovable`]); neither holds a digest, an ID, a
/// revision or another value of the request. `source()` returns the inner
/// [`RegistryError`] only, also from inside [`Self::Keyset`] and
/// [`Self::Source`]. `#[non_exhaustive]`: a later gated kind may add a
/// variant.
#[non_exhaustive]
pub enum ApprovalError {
    /// The presented credential does not authorize this call: no instance
    /// `security_admin` (approve, reject, the toggle), or not the
    /// operation's requester holding its role (cancel).
    Unauthorized,
    /// No such operation, or not in the path's scope.
    NotFound,
    /// The operation is consumed, revoked, expired (approve only) or of a
    /// kind outside the flow.
    NotApprovable(NotApprovableReason),
    /// The approver or rejecter is the requester (IR-054).
    SelfApproval,
    /// The echoed digest or expected revision does not equal the stored
    /// one, or the stored digest is not the one the preparation read.
    EchoMismatch,
    /// The requester's identity is disabled, its submitting credential is
    /// disabled or revoked, or it no longer holds the kind's role (Q5; D21),
    /// or its submitting credential's key algorithm is `blocked` by the
    /// signature algorithm policy (slice 4).
    RequesterNotAuthorized,
    /// The stored operation does not recompute to its digest, its plan is
    /// not the kind's, or it is at revision `i64::MAX`, so an approve, a
    /// cancel or a reject has no next revision for it: a data-integrity
    /// error, not a client error.
    PlanIntegrity,
    /// There is no instance security policy row (D18), or its signature
    /// algorithm policy cannot be read where the approval needs it.
    PolicyUnavailable,
    /// The policy row is not at the expected revision (D19).
    StaleRevision,
    /// The caller's transaction does not run at `READ COMMITTED`.
    UnsupportedIsolation,
    /// A toggle that sets `widening_second_approver` to false, a widening
    /// write, without `acknowledge_widening` (the user's ruling,
    /// 2026-11-24): nothing is written.
    WideningNotAcknowledged,
    /// The keyset write of an approved keyset kind refused it, as it
    /// refuses the direct write: a moved target
    /// ([`RegistryError::StaleRevision`] inside), an overlap, the cap, a
    /// stored version that does not parse, no in-transaction worker in time
    /// ([`KeysetWriteError::ValidationBusy`], retryable), a database
    /// constraint, a tenant disabled since the request
    /// ([`KeysetWriteError::TenantDisabled`]); or, at [`prepare_approval`],
    /// the plan's projection refused against the allowed algorithms (D25).
    /// The keyset write of an approved trust keyset kind (a keyset create or
    /// re-enable) refuses it here too: a moved keyset
    /// ([`RegistryError::StaleRevision`] inside), a name or an ID already
    /// taken ([`RegistryError::AlreadyExists`]), a tenant disabled since the
    /// request. The operation stays
    /// pending (D14).
    Keyset(KeysetWriteError),
    /// The trust source write of an approved source kind refused it, as it
    /// refuses the direct write: a moved target
    /// ([`RegistryError::StaleRevision`] inside), a destination that is not
    /// canonical or whose egress entry is missing or disabled, a database
    /// constraint (the `0004` checks, the unique keys, the `0011` egress
    /// guard), a tenant disabled since the request of a create or a
    /// widening update ([`SourceWriteError::TenantDisabled`]; lead ruling,
    /// 2026-12-11). The operation stays pending (D14).
    Source(SourceWriteError),
    /// The operator write of an approved operator kind refused it, as it
    /// refuses the direct write ([`crate::admin::operator`]): a missing
    /// operator or binding, a moved binding ([`RegistryError::StaleRevision`]
    /// inside), a key already registered, a binding the operator already
    /// holds, a scope that does not fit the role, a key or trust anchor
    /// reference its check refuses, a tenant disabled since the request
    /// ([`AdminWriteError::TenantDisabled`]; lead ruling, 2026-12-11). The
    /// operation stays pending (D14).
    Operator(AdminWriteError),
    /// The egress write of an approved egress kind refused it, as it refuses
    /// the direct write ([`crate::admin::egress`]): a `(purpose,
    /// exact_destination)` pair or an entry ID already taken
    /// ([`RegistryError::AlreadyExists`] inside), a missing entry
    /// ([`RegistryError::NotFound`]), a moved entry
    /// ([`RegistryError::StaleRevision`]), a destination the rule refuses
    /// ([`AdminWriteError::InvalidDestination`],
    /// [`AdminWriteError::InvalidStoredDestination`]). Its own variant, not
    /// [`ApprovalError::Operator`], whose text says "operator write"
    /// (`docs/proposals/egress-gated-operation-kinds.md`, E6). The operation
    /// stays pending (D14).
    Egress(AdminWriteError),
    /// The grant write of an approved grant kind refused it, as it refuses
    /// the direct write ([`crate::admin`], "D3 and the grant and binding
    /// writes"), or a stored object of its plan moved since the request: a
    /// grant, a binding, a resource server, an assignment or a service
    /// principal at another revision, or a binding or an assignment an
    /// addition carries that is gone ([`RegistryError::StaleRevision`]
    /// inside), a missing grant ([`RegistryError::NotFound`]), a name or an
    /// ID already taken, or a member already listed
    /// ([`RegistryError::AlreadyExists`]), a binding gone or now another
    /// actor's, a target or an actor gone, an audience whose assignment is
    /// missing or disabled ([`RegistryError::Invariant`]), a grant enabled
    /// since a delete's request ([`RegistryError::Guard`]), a tenant
    /// disabled since the request ([`AdminWriteError::TenantDisabled`]).
    /// Its own variant, as [`Self::Egress`] is. The operation stays pending
    /// (D14).
    Grant(AdminWriteError),
    /// The binding write of an approved binding kind refused it, as it
    /// refuses the direct write ([`crate::admin`], "D3 and the grant and
    /// binding writes"), or a stored object of its plan moved since the
    /// request: a binding, a trust source or a workload principal at another
    /// revision ([`RegistryError::StaleRevision`] inside), a missing
    /// binding ([`RegistryError::NotFound`]), a name or an ID already taken
    /// ([`RegistryError::AlreadyExists`]), a create's source or principal
    /// gone, or a principal no longer a workload principal, as the insert's
    /// foreign keys refuse them ([`RegistryError::Invariant`]), a policy
    /// without a predicate its profile requires
    /// ([`RegistryError::RequiredPredicate`]), a delete's binding enabled
    /// since the request or now referenced ([`RegistryError::Guard`]), a
    /// tenant disabled since the request
    /// ([`AdminWriteError::TenantDisabled`]). Its own variant, as
    /// [`Self::Grant`] is. The operation stays pending (D14).
    Binding(AdminWriteError),
    /// A registry error: a store failure, [`RegistryError::Retry`] (retry
    /// the whole transaction), or a database refusal.
    Registry(RegistryError),
}

impl NotApprovableReason {
    const fn name(self) -> &'static str {
        match self {
            Self::Consumed => "Consumed",
            Self::Revoked => "Revoked",
            Self::Expired => "Expired",
            Self::WrongKind => "WrongKind",
        }
    }
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("the operator may not act on this operation"),
            Self::NotFound => f.write_str("no such operation in this scope"),
            Self::NotApprovable(reason) => f.write_str(match reason {
                NotApprovableReason::Consumed => "the operation was already applied",
                NotApprovableReason::Revoked => "the operation was cancelled or rejected",
                NotApprovableReason::Expired => "the operation has expired",
                NotApprovableReason::WrongKind => "the operation is not of an approvable kind",
            }),
            Self::SelfApproval => {
                f.write_str("the requester of an operation may not approve or reject it")
            }
            Self::EchoMismatch => f.write_str(
                "the echoed request digest or expected revision does not match the operation",
            ),
            Self::RequesterNotAuthorized => {
                f.write_str("the requester of the operation is no longer authorized")
            }
            Self::PlanIntegrity => {
                f.write_str("the stored operation does not match its request digest or kind")
            }
            Self::PolicyUnavailable => f.write_str("the instance security policy is unavailable"),
            Self::StaleRevision => {
                f.write_str("the instance security policy changed since the request")
            }
            Self::UnsupportedIsolation => {
                f.write_str("operation writes run only at READ COMMITTED")
            }
            Self::WideningNotAcknowledged => f.write_str(
                "the instance security policy write is widening and was not acknowledged",
            ),
            Self::Keyset(err) => write!(f, "the approved keyset write was refused: {err}"),
            Self::Source(err) => write!(f, "the approved trust source write was refused: {err}"),
            Self::Operator(err) => write!(f, "the approved operator write was refused: {err}"),
            // The admin error's own text of a registry error names the
            // operator writes; an egress refusal names its own.
            Self::Egress(AdminWriteError::Registry(err)) => write!(
                f,
                "the approved egress allowlist write was refused: \
                 egress allowlist write failed: {err}"
            ),
            Self::Egress(err) => {
                write!(f, "the approved egress allowlist write was refused: {err}")
            }
            // As for an egress refusal: never "operator write".
            Self::Grant(AdminWriteError::Registry(err)) => write!(
                f,
                "the approved service grant write was refused: service grant write failed: {err}"
            ),
            Self::Grant(err) => write!(f, "the approved service grant write was refused: {err}"),
            Self::Binding(AdminWriteError::Registry(err)) => write!(
                f,
                "the approved principal binding write was refused: \
                 principal binding write failed: {err}"
            ),
            Self::Binding(err) => {
                write!(f, "the approved principal binding write was refused: {err}")
            }
            Self::Registry(err) => write!(f, "operation write failed: {err}"),
        }
    }
}

impl fmt::Debug for ApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("Unauthorized"),
            Self::NotFound => f.write_str("NotFound"),
            Self::NotApprovable(reason) => write!(f, "NotApprovable({})", reason.name()),
            Self::SelfApproval => f.write_str("SelfApproval"),
            Self::EchoMismatch => f.write_str("EchoMismatch"),
            Self::RequesterNotAuthorized => f.write_str("RequesterNotAuthorized"),
            Self::PlanIntegrity => f.write_str("PlanIntegrity"),
            Self::PolicyUnavailable => f.write_str("PolicyUnavailable"),
            Self::StaleRevision => f.write_str("StaleRevision"),
            Self::UnsupportedIsolation => f.write_str("UnsupportedIsolation"),
            Self::WideningNotAcknowledged => f.write_str("WideningNotAcknowledged"),
            Self::Keyset(err) => f.debug_tuple("Keyset").field(err).finish(),
            Self::Source(err) => f.debug_tuple("Source").field(err).finish(),
            Self::Operator(err) => f.debug_tuple("Operator").field(err).finish(),
            Self::Egress(err) => f.debug_tuple("Egress").field(err).finish(),
            Self::Grant(err) => f.debug_tuple("Grant").field(err).finish(),
            Self::Binding(err) => f.debug_tuple("Binding").field(err).finish(),
            Self::Registry(err) => f.debug_tuple("Registry").field(err).finish(),
        }
    }
}

impl std::error::Error for ApprovalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Registry(err) => Some(err),
            Self::Keyset(err) => err.source(),
            Self::Source(err) => err.source(),
            // The registry error only, as the doc says, not an
            // `IdentityError`.
            Self::Operator(AdminWriteError::Registry(err))
            | Self::Egress(AdminWriteError::Registry(err))
            | Self::Grant(AdminWriteError::Registry(err))
            | Self::Binding(AdminWriteError::Registry(err)) => Some(err),
            _ => None,
        }
    }
}

impl From<AdminWriteError> for ApprovalError {
    fn from(err: AdminWriteError) -> Self {
        Self::Operator(err)
    }
}

impl From<KeysetWriteError> for ApprovalError {
    fn from(err: KeysetWriteError) -> Self {
        Self::Keyset(err)
    }
}

impl From<SourceWriteError> for ApprovalError {
    fn from(err: SourceWriteError) -> Self {
        Self::Source(err)
    }
}

impl From<RegistryError> for ApprovalError {
    fn from(err: RegistryError) -> Self {
        Self::Registry(err)
    }
}

impl From<sqlx::Error> for ApprovalError {
    fn from(err: sqlx::Error) -> Self {
        Self::Registry(err.into())
    }
}

impl WriteError for ApprovalError {
    const UNSUPPORTED_ISOLATION: Self = Self::UnsupportedIsolation;
    const UNAUTHORIZED: Self = Self::Unauthorized;
}

impl GatedWriteError for ApprovalError {
    const WIDENING_NOT_ACKNOWLEDGED: Self = Self::WideningNotAcknowledged;
    const POLICY_UNAVAILABLE: Self = Self::PolicyUnavailable;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_have_their_names() {
        for &kind in OperationKind::ALL {
            assert_eq!(OperationKind::from_name(kind.as_str()), Some(kind));
        }
        assert_eq!(
            OperationKind::InstanceSecurityPolicyUpdate.as_str(),
            "instance_security_policy_update"
        );
        for name in [
            "approve",
            "cancel",
            "reject",
            "operator_restoration",
            "Instance_security_policy_update",
            "instance_security_policy_update ",
            "",
        ] {
            assert_eq!(OperationKind::from_name(name), None, "{name}");
        }
        assert_eq!(
            OperationKind::InstanceSecurityPolicyUpdate.requester_role(None),
            Some((OperatorScope::Instance, AdminRole::SecurityAdmin))
        );
        assert_eq!(
            OperationKind::InstanceSecurityPolicyUpdate.requester_role(Some("ten_a")),
            None
        );
        for (kind, name) in [
            (
                OperationKind::TrustKeysetVersionCreate,
                "trust_keyset_version_create",
            ),
            (
                OperationKind::TrustKeysetVersionEnable,
                "trust_keyset_version_enable",
            ),
            (OperationKind::TrustSourceCreate, "trust_source_create"),
            (OperationKind::TrustSourceUpdate, "trust_source_update"),
            // The grant kinds: tenant operations of the tenant's
            // `trust_admin` (`docs/proposals/workload-admin-routes.md`).
            (OperationKind::ServiceGrantCreate, "service_grant_create"),
            (OperationKind::ServiceGrantUpdate, "service_grant_update"),
            (OperationKind::ServiceGrantDelete, "service_grant_delete"),
            (
                OperationKind::ServiceGrantBindingAdd,
                "service_grant_binding_add",
            ),
            (
                OperationKind::ServiceGrantAudienceAdd,
                "service_grant_audience_add",
            ),
            // The binding kinds, as the grant kinds (S3c-3b).
            (
                OperationKind::PrincipalBindingCreate,
                "principal_binding_create",
            ),
            (
                OperationKind::PrincipalBindingUpdate,
                "principal_binding_update",
            ),
            (
                OperationKind::PrincipalBindingDelete,
                "principal_binding_delete",
            ),
            // The keyset parent kinds: a create and a re-enable, tenant
            // operations of the tenant's `trust_admin`.
            (OperationKind::TrustKeysetCreate, "trust_keyset_create"),
            (OperationKind::TrustKeysetEnable, "trust_keyset_enable"),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(OperationKind::from_name(name), Some(kind));
            assert_eq!(
                kind.requester_role(Some("ten_a")),
                Some((OperatorScope::Tenant("ten_a"), AdminRole::TrustAdmin))
            );
            assert_eq!(kind.requester_role(None), None);
        }
        for (kind, name) in [
            (OperationKind::OperatorEnroll, "operator_enroll"),
            (
                OperationKind::OperatorCredentialAdd,
                "operator_credential_add",
            ),
            (
                OperationKind::OperatorRoleBindingCreate,
                "operator_role_binding_create",
            ),
            (
                OperationKind::OperatorRoleBindingEnable,
                "operator_role_binding_enable",
            ),
            // The egress kinds: instance operations too (IR-152).
            (
                OperationKind::EgressAllowlistEntryCreate,
                "egress_allowlist_entry_create",
            ),
            (
                OperationKind::EgressAllowlistEntryEnable,
                "egress_allowlist_entry_enable",
            ),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(OperationKind::from_name(name), Some(kind));
            // An instance operation, a tenant binding's included (R9).
            assert_eq!(
                kind.requester_role(None),
                Some((OperatorScope::Instance, AdminRole::SecurityAdmin))
            );
            assert_eq!(kind.requester_role(Some("ten_a")), None);
        }
        assert_eq!(OperationKind::ALL.len(), 21);
        for name in [
            // No grant enable kind (an enable is an update), and no kind of
            // a list removal (never gated).
            "service_grant_enable",
            "service_grant_binding_remove",
            "service_grant_audience_add ",
            "Service_grant_create",
            // No binding enable or disable kind: an enable is an update, a
            // disable is never gated.
            "principal_binding_enable",
            "principal_binding_disable",
            "principal_binding_create ",
            "trust_keyset_version_disable",
            "trust_keyset_version_update",
            // No keyset update or disable kind: a rename and a disable
            // apply directly, never gated.
            "trust_keyset_update",
            "trust_keyset_disable",
            "trust_keyset_create ",
            "trust_source_disable",
            "trust_source_enable",
            "trust_source_update ",
            "egress_allowlist_create",
            "egress_allowlist_entry_disable",
            "Egress_allowlist_entry_create",
        ] {
            assert_eq!(OperationKind::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn scopes_hold_their_own_operations_only() {
        assert!(ApprovalScope::Instance.holds(None));
        assert!(!ApprovalScope::Instance.holds(Some("ten_a")));
        assert!(ApprovalScope::Tenant("ten_a").holds(Some("ten_a")));
        assert!(!ApprovalScope::Tenant("ten_a").holds(Some("ten_b")));
        assert!(!ApprovalScope::Tenant("ten_a").holds(Some("TEN_A")));
        assert!(!ApprovalScope::Tenant("ten_a").holds(None));
        assert!(!ApprovalScope::Tenant("").holds(None));
    }

    #[test]
    fn the_ttl_is_24_hours() {
        assert_eq!(PENDING_OPERATION_TTL, Duration::from_secs(86_400));
    }

    /// `Display` and `Debug` hold no value of the request.
    #[test]
    fn errors_print_fixed_text_without_values() {
        let cases = [
            (
                ApprovalError::Unauthorized,
                "Unauthorized",
                "the operator may not act on this operation",
            ),
            (
                ApprovalError::NotFound,
                "NotFound",
                "no such operation in this scope",
            ),
            (
                ApprovalError::NotApprovable(NotApprovableReason::Consumed),
                "NotApprovable(Consumed)",
                "the operation was already applied",
            ),
            (
                ApprovalError::NotApprovable(NotApprovableReason::Revoked),
                "NotApprovable(Revoked)",
                "the operation was cancelled or rejected",
            ),
            (
                ApprovalError::NotApprovable(NotApprovableReason::Expired),
                "NotApprovable(Expired)",
                "the operation has expired",
            ),
            (
                ApprovalError::NotApprovable(NotApprovableReason::WrongKind),
                "NotApprovable(WrongKind)",
                "the operation is not of an approvable kind",
            ),
            (
                ApprovalError::SelfApproval,
                "SelfApproval",
                "the requester of an operation may not approve or reject it",
            ),
            (
                ApprovalError::EchoMismatch,
                "EchoMismatch",
                "the echoed request digest or expected revision does not match the operation",
            ),
            (
                ApprovalError::RequesterNotAuthorized,
                "RequesterNotAuthorized",
                "the requester of the operation is no longer authorized",
            ),
            (
                ApprovalError::PlanIntegrity,
                "PlanIntegrity",
                "the stored operation does not match its request digest or kind",
            ),
            (
                ApprovalError::PolicyUnavailable,
                "PolicyUnavailable",
                "the instance security policy is unavailable",
            ),
            (
                ApprovalError::StaleRevision,
                "StaleRevision",
                "the instance security policy changed since the request",
            ),
            (
                ApprovalError::UnsupportedIsolation,
                "UnsupportedIsolation",
                "operation writes run only at READ COMMITTED",
            ),
            (
                ApprovalError::WideningNotAcknowledged,
                "WideningNotAcknowledged",
                "the instance security policy write is widening and was not acknowledged",
            ),
        ];
        for (err, debug, display) in cases {
            assert_eq!(format!("{err:?}"), debug);
            assert_eq!(err.to_string(), display);
            assert!(std::error::Error::source(&err).is_none());
        }
        let err = ApprovalError::Registry(RegistryError::StaleRevision);
        assert_eq!(format!("{err:?}"), "Registry(StaleRevision)");
        assert!(err.to_string().starts_with("operation write failed: "));
        assert!(std::error::Error::source(&err).is_some());
    }

    /// A refused keyset write prints the keyset error's own fixed text, and
    /// its source is that error's source.
    #[test]
    fn a_refused_keyset_write_prints_the_keyset_error() {
        let err = ApprovalError::from(KeysetWriteError::ValidationBusy);
        assert_eq!(format!("{err:?}"), "Keyset(ValidationBusy)");
        assert_eq!(
            err.to_string(),
            "the approved keyset write was refused: the in-transaction validation workers \
             are busy; retry"
        );
        assert!(std::error::Error::source(&err).is_none());
        let err = ApprovalError::Keyset(KeysetWriteError::Registry(RegistryError::StaleRevision));
        assert_eq!(format!("{err:?}"), "Keyset(Registry(StaleRevision))");
        assert!(
            err.to_string()
                .starts_with("the approved keyset write was refused: trust keyset write failed: ")
        );
        assert!(std::error::Error::source(&err).is_some());
    }

    /// A refused source write prints the source error's own fixed text,
    /// naming the member and never its value, and its source is that
    /// error's source.
    #[test]
    fn a_refused_source_write_prints_the_source_error() {
        let err = ApprovalError::from(SourceWriteError::EgressNotAllowed {
            member: "discovery_url",
        });
        assert_eq!(
            format!("{err:?}"),
            "Source(EgressNotAllowed { member: \"discovery_url\" })"
        );
        assert_eq!(
            err.to_string(),
            "the approved trust source write was refused: trust source discovery_url matches \
             no enabled egress allowlist entry of its purpose"
        );
        assert!(std::error::Error::source(&err).is_none());
        let err = ApprovalError::Source(SourceWriteError::Registry(RegistryError::StaleRevision));
        assert_eq!(format!("{err:?}"), "Source(Registry(StaleRevision))");
        assert!(err.to_string().starts_with(
            "the approved trust source write was refused: trust source write failed: "
        ));
        assert!(std::error::Error::source(&err).is_some());
    }

    /// A refused operator write prints the operator error's own fixed text,
    /// and its source is the registry error inside it only.
    #[test]
    fn a_refused_operator_write_prints_the_operator_error() {
        let err = ApprovalError::from(AdminWriteError::TenantDisabled);
        assert_eq!(format!("{err:?}"), "Operator(TenantDisabled)");
        assert_eq!(
            err.to_string(),
            "the approved operator write was refused: this write is refused while its tenant \
             is disabled"
        );
        assert!(std::error::Error::source(&err).is_none());
        let err = ApprovalError::Operator(AdminWriteError::PublicKey(
            crate::identity::IdentityError::Empty,
        ));
        assert!(std::error::Error::source(&err).is_none());
        let err = ApprovalError::Operator(AdminWriteError::Registry(RegistryError::NotFound));
        assert_eq!(format!("{err:?}"), "Operator(Registry(NotFound))");
        assert!(
            err.to_string()
                .starts_with("the approved operator write was refused: operator write failed: ")
        );
        assert!(std::error::Error::source(&err).is_some());
    }

    /// A refused egress write prints its own prefix with the admin error's
    /// fixed text, never "operator", and its source is the registry error
    /// inside it only.
    #[test]
    fn a_refused_egress_write_prints_the_egress_error() {
        let err = ApprovalError::Egress(AdminWriteError::InvalidStoredDestination);
        assert_eq!(format!("{err:?}"), "Egress(InvalidStoredDestination)");
        assert!(
            err.to_string()
                .starts_with("the approved egress allowlist write was refused: "),
            "{err}"
        );
        assert!(std::error::Error::source(&err).is_none());
        let err = ApprovalError::Egress(AdminWriteError::Registry(RegistryError::AlreadyExists {
            constraint: "egress_allowlist_entry_purpose_exact_destination_key",
        }));
        assert!(format!("{err:?}").starts_with("Egress(Registry(AlreadyExists"));
        assert!(
            err.to_string().starts_with(
                "the approved egress allowlist write was refused: egress allowlist write failed: "
            ),
            "{err}"
        );
        assert!(!err.to_string().contains("operator"), "{err}");
        assert!(std::error::Error::source(&err).is_some());
    }

    /// A refused grant write prints its own prefix with the admin error's
    /// fixed text, and its source is the registry error inside it only.
    #[test]
    fn a_refused_grant_write_prints_the_grant_error() {
        let err = ApprovalError::Grant(AdminWriteError::TenantDisabled);
        assert_eq!(format!("{err:?}"), "Grant(TenantDisabled)");
        assert!(
            err.to_string()
                .starts_with("the approved service grant write was refused: "),
            "{err}"
        );
        assert!(std::error::Error::source(&err).is_none());
        let err = ApprovalError::Grant(AdminWriteError::Registry(RegistryError::StaleRevision));
        assert_eq!(format!("{err:?}"), "Grant(Registry(StaleRevision))");
        assert!(
            err.to_string().starts_with(
                "the approved service grant write was refused: service grant write failed: "
            ),
            "{err}"
        );
        assert!(!err.to_string().contains("operator"), "{err}");
        assert!(!err.to_string().contains("egress"), "{err}");
        assert!(std::error::Error::source(&err).is_some());
    }

    /// A refused binding write prints its own prefix with the admin error's
    /// fixed text, and its source is the registry error inside it only.
    #[test]
    fn a_refused_binding_write_prints_the_binding_error() {
        let err = ApprovalError::Binding(AdminWriteError::TenantDisabled);
        assert_eq!(format!("{err:?}"), "Binding(TenantDisabled)");
        assert!(
            err.to_string()
                .starts_with("the approved principal binding write was refused: "),
            "{err}"
        );
        assert!(std::error::Error::source(&err).is_none());
        let err = ApprovalError::Binding(AdminWriteError::Registry(RegistryError::Guard));
        assert_eq!(format!("{err:?}"), "Binding(Registry(Guard))");
        assert!(
            err.to_string().starts_with(
                "the approved principal binding write was refused: \
                 principal binding write failed: "
            ),
            "{err}"
        );
        for other in ["operator", "egress", "grant"] {
            assert!(!err.to_string().contains(other), "{err}");
        }
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn an_unstamped_event_takes_its_id_time_and_outcome() {
        let event = UnstampedEvent {
            tenant_id: None,
            actor: AuditActor::Operator("adm_1".into()),
            action: "instance_security_policy.update",
            object_id: "inst".into(),
            previous_revision: Some(1),
            new_revision: Some(2),
        };
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(5);
        assert_eq!(
            event.stamp("evt_1", at, OUTCOME_SUCCESS),
            NewAuditEvent {
                id: "evt_1".into(),
                tenant_id: None,
                timestamp: at,
                actor: AuditActor::Operator("adm_1".into()),
                action: "instance_security_policy.update".into(),
                object_id: "inst".into(),
                previous_revision: Some(1),
                new_revision: Some(2),
                outcome: "success".into(),
            }
        );
    }
}
