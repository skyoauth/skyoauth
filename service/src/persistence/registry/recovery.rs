//! Break-glass operator restoration at the registry level (design section
//! 7.2; ADR-013 item 8; identity-registry section 5.2; lifetimes LT-107;
//! T13.5; `docs/proposals/recovery-verified-response.md`):
//! [`get_recovery_state`] reads the recovery key and its epoch,
//! [`issue_recovery_challenge`] records an expiring challenge and returns
//! the bytes the recovery key signs, [`preview_recovery_response`] checks a
//! signed response without locks or writes, and [`restore_operator`]
//! verifies the signature, consumes the challenge once and, in the same
//! savepoint, enrolls the replacement `security_admin` the challenge names,
//! revokes every operator credential, rotates the recovery key and records
//! the audit events. [`read_recovery_status`] reports, without writing,
//! the recovery state (and the policy row's instance ID), a challenge's
//! state and an mTLS key's enrollment for the reconcile of an uncertain
//! commit, and [`revoked_by_restoration`]
//! the credentials a restoration revoked (see "Reading the state").
//!
//! The maintainer ratified the ADRs directionally on 2026-11-24. The lead
//! picks and inferred rulings below stay implementation choices that
//! ordinary review can change; a change to a user ruling goes back to the
//! user.
//!
//! # Flow
//!
//! 1. The service binary's recovery subcommand (T13.3; not built yet)
//!    builds the restoration plan the deployment operator asks for and
//!    calls [`issue_recovery_challenge`] in a transaction of its own, which
//!    computes the request digest and the challenge hash, records the
//!    challenge as an `administrative_operation` row with its audit event,
//!    and returns `M` (see "What is signed"); the binary commits.
//! 2. The binary hands `M` to the portable workstation, which checks and
//!    displays it and signs it with the offline recovery key
//!    (`skyoauth-operator` only signs); the signed response comes back over
//!    the deployment-local channel. The binary holds no private key and
//!    verifies nothing.
//! 3. In one transaction the binary calls [`restore_operator`] with the
//!    response, optionally after [`preview_recovery_response`], and commits.
//!    **The restore verifies the signature itself**, by the stored key's
//!    algorithm (both halves for the pair), against the
//!    recovery state and the challenge row it has locked (the user's
//!    ruling, 2026-11-24, the combined shape: no value that stands for
//!    "verified" crosses a call boundary), then consumes the challenge and
//!    restores inside one savepoint. Any failure is an `Err` with the
//!    savepoint rolled back, the consume included: the challenge is then
//!    still unconsumed, and nothing of the restore is left, even if the
//!    caller commits; the caller still rolls back on `Err`. (inferred: the
//!    restore consumes itself, so that one savepoint covers the consume and
//!    the restoration.)
//!
//! The consume is not a function of its own (lead ruling): only
//! [`restore_operator`] consumes a challenge. It is the only thing that
//! makes a challenge single-use (LT-107). It sets `consumed_at` in one
//! `UPDATE` whose `WHERE` holds every condition; the database backs it:
//! the set-once guard `administrative_operation_set_once` refuses a second
//! `consumed_at`, the `administrative_operation_no_consume_after_revoke`
//! guard refuses to consume a revoked challenge (both `SK001`), and
//! `administrative_operation_consumed_before_expiry_check` refuses a
//! consumption at or after `expires_at` (`23514`), even when a statement
//! leaves the predicate out.
//!
//! # What is signed
//!
//! The signed bytes reuse the canonical request `C` of the second-approver
//! flow ([`DigestEnvelope`](crate::operation::DigestEnvelope)) under a
//! prefix of their own (provisional lead pick, 2026-11-24):
//!
//! ```text
//! C              = canonical JSON of {"actor_id": "deployment_operator",
//!                    "expected_revision", "expires_at" (µs, as bound), "id",
//!                    "kind": "operator_restoration", "plan", "tenant_id": null}
//! request_digest = SHA-256("skyoauth.administrative_operation.v1\n" || C)
//! M              = "skyoauth.recovery_challenge.v2\n" || C
//! challenge_hash = SHA-256(M)
//! signature      = the stored key's algorithm over M: the pair's 4729 bytes
//!                  (`recovery_pair`), or Ed25519 (pure, RFC 8032; 64 bytes)
//! ```
//!
//! `C` binds the instance and the key epoch (plan), the signing key and
//! the replacement (plan), the recovery state's revision and the expiry.
//! The prefix separates `M` from the request digest and from any other use
//! of the key; the signature is over `M`, not its hash. The library
//! computes both `request_digest` and `challenge_hash` (provisional lead
//! pick, 2026-11-24; `0005`'s "the service computes it"). The issue writes
//! the format v2 only (`docs/proposals/recovery-hybrid-key.md`, section 4);
//! a row of the format v1, which only a database from before the cutover
//! holds, is `NotLibraryEncoding` at the restore and the preview.
//!
//! # Keys
//!
//! A recovery public key is of the algorithm stored with it
//! (`docs/proposals/recovery-hybrid-key.md`, sections 2 and 5):
//! `mldsa87+p384`, the 2695-byte pair encoding that
//! [`PairPublicKey`](super::PairPublicKey) parses (its checks, the
//! ML-DSA-87 weak-key rule included), or `ed25519`, the raw 32-byte key,
//! only in a build with the `ed25519-recovery` feature. At every
//! enrollment point, the bootstrap key ([`bootstrap_instance`]), the plan's
//! `new_recovery_public_key` at the issue and again at the restore, a key
//! is refused unless it passes its algorithm's checks; an Ed25519 key must
//! be 32 bytes that decode to a curve point, encode that point canonically
//! (decoded and re-encoded, the bytes are the same: the crate's decoding
//! accepts non-canonical encodings), and not be of small order
//! (provisional lead pick, 2026-11-24). The current key is checked the
//! same way when a response is verified ([`NotRestorableReason::WeakKey`]),
//! and the signature is checked by its algorithm: both halves of the pair,
//! or `ed25519-dalek`'s `verify_strict`, which also refuses an `S` not
//! below the group order, a non-canonical `R` and a small-order `R` or key.
//!
//! A key once enrolled is never enrolled again: `recovery_key_history`
//! holds every key enrolled, and a new key that is in it, by its identity
//! or, for a pair, by either half inside another pair, is refused, as is
//! an Ed25519 key after a pair (no downgrade). The issue refuses them with
//! [`ChallengeError::RecoveryKeyRetired`] and
//! [`ChallengeError::RecoveryKeyAlgorithm`], the restore and the preview
//! with [`RestoreError::RecoveryKeyRefused`] (a row written by other
//! means); the history's unique indexes back it.
//!
//! # Issue
//!
//! [`issue_recovery_challenge`] checks its input before any statement (see
//! "Validation"), then, in the caller's [`Transaction`]:
//!
//! 1. reads the `recovery_state` row `FOR SHARE`. No row, or one whose
//!    `bootstrap_closed` is false, is [`ChallengeError::NotIssuable`]; so is
//!    a plan whose `instance_id` or `recovery_key_epoch` is not the row's,
//!    or whose new key is the current one (a restore of it could only meet
//!    [`RestoreError::RecoveryKeyUnchanged`]), or that names a current key
//!    other than the row's; a new key that is a downgrade is
//!    [`ChallengeError::RecoveryKeyAlgorithm`] and one in the history
//!    [`ChallengeError::RecoveryKeyRetired`] (see "Keys"). The plan stored
//!    and signed is the format v2: the caller's, with the row's key and
//!    algorithm added (see "The plan"). `expected_revision` is the
//!    row's `revision`, read here; `C` is computed from exactly the values
//!    the insert binds (the ID, the revision, `expires_at` floored to the
//!    microsecond, the plan), since both hashes are immutable once
//!    inserted;
//! 2. appends the audit event FIRST, because `administrative_operation.audit_id`
//!    is an immediate foreign key (migrations README, "What 0005 adds",
//!    steps 2 and 3): instance scope, actor
//!    `{"type": "operator", "id": "deployment_operator"}` (the local
//!    deployment operator records it; nobody has signed yet; inferred),
//!    action `administrative_operation.create`, `object_id` the operation
//!    ID, `previous_revision` none, `new_revision` 1, outcome `success`;
//! 3. inserts the operation: no tenant, `actor_id` `deployment_operator`,
//!    the kind, the computed digest, the plan and the computed challenge
//!    hash, `expected_revision`, `expires_at = now + ttl`, `audit_id` the
//!    event, outcome `issued`, revision 1, unconsumed and unrevoked, and
//!    `credential_key_algorithm` the replacement key's algorithm (see "The
//!    replacement key's algorithm"). A taken operation ID is the insert's
//!    `23505`, [`RegistryError::AlreadyExists`] naming
//!    `administrative_operation_pkey`.
//!
//! The action name `administrative_operation.create` (inferred) is the
//! `create` verb of any operation insert: the T13.3 operations (an IR-054
//! approval, say) will write the same name, so a consumer that needs the
//! challenge issues joins the event's `object_id` to the operation row and
//! reads its `kind`.
//!
//! `FOR SHARE` (inferred) lets concurrent issues proceed together and makes
//! an issue and a restore wait for each other on the one row, so a
//! challenge is never issued against an epoch a restore is retiring: an
//! issue that waited sees the advanced epoch and is `NotIssuable`. No
//! deadlock: an issue holds the row and then takes the audit head; a
//! restore takes the head last (see "Locks").
//!
//! # The plan
//!
//! The caller builds the plan but the replacement's `public_identity` and
//! the current key, which the issue adds (below). As stored, it is a JSON
//! object with exactly eleven members (the format v2, closed;
//! `docs/proposals/recovery-hybrid-key.md`, section 4): the string
//! `instance_id`, the integer `recovery_key_epoch` (no column), the
//! signing key, `recovery_key_algorithm` and `recovery_public_key` (lowercase
//! hexadecimal digits), copied from the state row, and the replacement the
//! signer approves: the strings `admin_id`, `credential_id`, `binding_id`,
//! `public_identity` and `trust_anchor_ref`, `new_recovery_key_algorithm`
//! (stated by the caller) and `new_recovery_public_key`, the new key as
//! lowercase hexadecimal digits. A caller's plan that names the current
//! key must name the state row's. A plan with any
//! other member is refused, so the issue never stores a challenge that the
//! workstation would not sign or that no restore could use: a reserved
//! `admin_id`, a `trust_anchor_ref` that
//! [`is_valid_trust_anchor_ref`](super::is_valid_trust_anchor_ref) refuses
//! (the one format check of every enrollment: empty, over 2048 bytes, or
//! with a space or a control character), and a new key refused under
//! "Keys" are refused at the issue too. The plan is kept for the life of
//! the row.
//!
//! The issue takes the replacement's DER key ([`ChallengeIssue`]), derives
//! `public_identity` with
//! [`canonical_public_identity`](crate::identity::canonical_public_identity)
//! and adds it, refusing a key it refuses or a plan with an identity; the
//! restore, which has no key, enrolls the signed identity as given
//! (`insert_admin_credential`). The test-only `IssueChallenge` takes a string.
//!
//! # The replacement key's algorithm
//!
//! The issue records the replacement key's algorithm, `ed25519` or `p256`,
//! in `administrative_operation.credential_key_algorithm`
//! (`docs/proposals/signature-algorithm-policy.md`, slice 1b): the one
//! [`canonical_public_identity_with_algorithm`](crate::identity::canonical_public_identity_with_algorithm)
//! derives from the DER key; the test-only `IssueChallenge`, which has no
//! key, records `ed25519`. The column is outside the plan and outside `C`
//! and `M`: the workstation signs what it signed before, and the plan keeps
//! its eleven members. It is `NULL` on every other kind of operation (a
//! check of `0005`), canonical text (another check) and named in the row's
//! immutability trigger, and the runtime role may insert it but not update
//! it.
//!
//! The restore never derives the algorithm (it has no key): step 5 reads
//! the column from the challenge row it locked, and the credential it
//! enrolls records that value. A `NULL`, or text that is not a value of
//! [`KeyAlgorithm`] (only a row written with the check dropped), is
//! [`RestoreError::NotRestorable`] with
//! [`NotRestorableReason::KeyAlgorithm`] (`not_restorable` on the wire), and
//! the savepoint rollback writes nothing; a challenge this module issued
//! always records a value.
//!
//! The deployment's signature algorithm policy, in the policy row, refuses
//! or flags the algorithm (`docs/proposals/signature-algorithm-policy.md`,
//! slice 2; the recovery key itself is exempt). The issue reads the row
//! `FOR SHARE` at the end of its step 1: a refused algorithm is
//! [`ChallengeError::AlgorithmRefused`] (`invalid_request` on the socket)
//! and nothing is written; a flagged one is a WARN
//! `signature_algorithm.flagged` only, since no credential exists yet. The
//! restore reads the row `FOR SHARE` at its step 5, after the operation
//! row, so a narrowing since the issue applies: a refused algorithm is
//! [`NotRestorableReason::KeyAlgorithm`], as a `NULL` is; a flagged one is
//! restored with one more event, `admin_credential.use_flagged_algorithm`,
//! after the two of step 10, and a WARN. The preview reads the row without
//! a lock and refuses the same.
//!
//! # Restore
//!
//! [`restore_operator`] checks its input before any statement, then, inside
//! a savepoint of its own:
//!
//! 0. reads the transaction's `transaction_isolation` and refuses any
//!    value but `read committed` with
//!    [`RestoreError::UnsupportedIsolation`] (lead ruling; see "Locks",
//!    "READ COMMITTED only");
//! 1. locks every unrevoked `admin_credential` row
//!    `FOR NO KEY UPDATE`, in key order, in one statement;
//! 2. locks the `recovery_state` row `FOR NO KEY UPDATE` and reads it; it
//!    must exist and be closed ([`NotRestorableReason::NoRecoveryState`]);
//! 3. reads the challenge row by the response's operation ID
//!    `FOR NO KEY UPDATE` (the lock the consume takes anyway, so the `0005`
//!    order holds) with a query of its own: no registry getter returns the
//!    row (lead ruling). Then, against the locked rows, in this order, each
//!    miss a [`NotRestorableReason`]: the row exists (`NotFound`); it is an
//!    `operator_restoration` of no tenant by `deployment_operator` with
//!    `challenge_hash` and `expires_at` set (`WrongKind`; `0005` allows a
//!    row without either, every approve, cancel and reject row of the
//!    second-approver flow); unconsumed (`Consumed`), unrevoked
//!    (`Revoked`), outcome `issued` (`WrongKind`); `now < expires_at`
//!    (`Expired`); its plan's `instance_id` and `recovery_key_epoch` and its
//!    `expected_revision` are the state's (`NotBound`); `C` and `M` of the
//!    format v2, rebuilt from the row, hash to its stored `request_digest`
//!    and `challenge_hash`, so a row whose stored digest or hash is not the
//!    library's encoding of that row, a row of the format v1 included, is
//!    refused (`NotLibraryEncoding`); the state's algorithm is known and its
//!    key passes the checks of "Keys" (`WeakKey`); the plan's
//!    `recovery_key_algorithm` and `recovery_public_key` are the state's
//!    (`NotBound`); the signature is of the algorithm's length and verifies
//!    over `M` with the state's key (`BadSignature`). The stored key is
//!    parsed before the plan's key is compared with it, so a stored key that
//!    does not parse is `WeakKey` whatever key the plan names
//!    (`docs/proposals/recovery-hybrid-key.md`, section 4). An Ed25519 key
//!    in a build without the `ed25519-recovery` feature, with the plan the
//!    issue wrote, fails earlier: the plan names that Ed25519 key, which the
//!    v2 plan checks of the rebuild of `M` refuse, so it is
//!    `NotLibraryEncoding`; only a plan that names a pair (a row written by
//!    other means) reaches `WeakKey`. Both are `not_restorable` on the
//!    wire;
//! 4. consumes the challenge (see "Consume"), at `now`, bound to the row's
//!    own values, against the state it holds;
//! 5. takes the replacement from the consumed plan and checks it as the
//!    issue does (see "The plan"; an error of "Validation"), and refuses a
//!    new recovery key equal to the current one,
//!    [`RestoreError::RecoveryKeyUnchanged`]: neither can happen to a
//!    challenge this module issued (its issue refuses both, and the key can
//!    become equal only through a rotation, which advances the epoch and so
//!    retires the challenge), so both stay as defence against a row written
//!    by other means (inferred); then refuses a new key that is a downgrade
//!    (an Ed25519 key after a pair) or in the history
//!    ([`RestoreError::RecoveryKeyRefused`]; see "Keys"); then reads
//!    `credential_key_algorithm` from the locked row and refuses a `NULL`
//!    or an unknown value,
//!    [`NotRestorableReason::KeyAlgorithm`], then reads the policy row
//!    `FOR SHARE` and refuses an algorithm its signature algorithm policy
//!    refuses the same way (see "The replacement key's algorithm");
//! 6. revokes every credential still unrevoked, in one statement: sets
//!    `revoked_at = now` and `status = 'disabled'` on every `admin_credential`
//!    row whose `revoked_at` is `NULL`, enabled or not, the credential of the
//!    operator being replaced included. The replacement credential is
//!    created after this statement, so it is not among them. A credential
//!    revoked before keeps its first `revoked_at`;
//! 7. enrolls the replacement with
//!    [`create_admin_identity`](super::create_admin_identity),
//!    `insert_admin_credential` (the plan's `public_identity` as signed; see
//!    "The plan"; the `key_algorithm` step 5 read) and
//!    [`create_admin_role_binding`](super::create_admin_role_binding), as
//!    bootstrap does: an enabled identity created at `now`, an enabled
//!    unrevoked credential and an enabled instance `security_admin`
//!    binding. A taken key is the insert's `23505`,
//!    [`RegistryError::AlreadyExists`] naming `admin_identity_pkey`,
//!    `admin_credential_pkey`, `admin_credential_public_identity_key` (a key
//!    registered before, revoked or not) or `admin_role_binding_pkey`;
//! 8. rotates the key: `recovery_key_algorithm` and `recovery_public_key`
//!    the new key's, `recovery_key_epoch` and `revision` one more, so the
//!    used key is retired (OQ-TM-8; the `0005` trigger
//!    `skyoauth_check_recovery_key_rotation` requires the epoch to advance
//!    exactly when the key changes), and inserts the new key's
//!    `recovery_key_history` row at the new epoch (a `23505` on one of the
//!    history's unique indexes, which step 5's check leaves to a write by
//!    other means, is [`RegistryError::AlreadyExists`] naming it). No other
//!    path replaces the key
//!    (OQ-TM-15). The statement is bound to the state step 2 locked; under
//!    that lock it cannot miss, and a miss is still `NotRestorable`
//!    ([`NotRestorableReason::NotBound`], inferred);
//! 9. sets the operation's `outcome` to `restored` and advances its
//!    revision; `consumed_at` stays as the consume set it (`outcome` and
//!    `revision` are the only plain mutable columns of the row);
//! 10. appends two audit events LAST (lead ruling), as for every write that
//!     inserts no operation (the audit-before-operation order applies only
//!     to an operation insert; this operation exists already and has the
//!     issue event), both at instance scope, with the actor
//!     `{"type": "operator", "id": "recovery_key:<epoch>"}`, the epoch of
//!     the key whose signature authorized the restore (the old one), and
//!     outcome `success`: first `admin_identity.restore`, `object_id` the
//!     new operator's ID, revisions none (an identity has no revision);
//!     then `recovery_state.rotate_key`, `object_id` the `instance_id`,
//!     `previous_revision` and `new_revision` the recovery state's before
//!     and after the rotation. The envelope has no member for the
//!     operation's ID, so neither event records it (the operation row's
//!     `consumed_at` equals the events' timestamp). They are last but the
//!     flagged-use event: when the policy flags the replacement key's
//!     algorithm, `admin_credential.use_flagged_algorithm`, `object_id` the
//!     new credential's ID, same actor, follows them, with the ID
//!     [`restore_operator_with_flagged_event`] brings, or one from the
//!     production generator through [`restore_operator`].
//!
//! The key that verifies the signature is the one the restore then
//! rotates, read under the same lock in the same database, so no key
//! comparison between two calls is needed. Every refusal of steps 2 and 3
//! is [`RestoreError::NotRestorable`] with its reason, whose `Display` is
//! fixed text and whose `Debug` names the variant and the reason only; the
//! savepoint rollback leaves the challenge unconsumed and nothing written.
//! As for [`select_grant`](super::select_grant), no claim is made about
//! timing.
//!
//! [`preview_recovery_response`] runs steps 2, 3 and 5 without locks, in a
//! savepoint it always rolls back, and returns a [`RecoveryPreview`] for the
//! binary to show the deployment operator. It grants nothing: the restore
//! checks everything again (provisional lead pick, 2026-11-24). Its step 5
//! refuses a missing algorithm as the restore does; the preview does not
//! report the algorithm (inferred: the proposal adds no member to it).
//!
//! It touches no identity or role binding but the new ones, and no
//! workload, trust, grant, audience or token state. It does only what T13.5
//! permits M1a: enroll a replacement `security_admin` credential and revoke
//! operator credentials.
//!
//! # Consume
//!
//! Step 4 of a restore runs one statement, unchanged from before the
//! library verified: `UPDATE administrative_operation SET consumed_at =
//! $now` (and the revision by one) where the ID matches, there is no
//! tenant, the kind is `operator_restoration`, `challenge_hash` is set,
//! `consumed_at` and `revoked_at` are unset, the outcome is still `issued`,
//! `$now < expires_at`, `request_digest`, `challenge_hash` and
//! `expected_revision` equal the row's as step 3 read them, the plan's
//! `instance_id` is a JSON string equal byte-wise (`COLLATE "C"`) to the
//! state's and its `recovery_key_epoch` a JSON number whose text is the
//! state's epoch in decimal, and the `recovery_state` row is closed
//! (`bootstrap_closed`) and has that `instance_id`, that epoch and the
//! row's `expected_revision` as its `revision` (inferred: the challenge is
//! bound to the revision of the state it rotates). Under the locks of steps
//! 2 and 3 it cannot miss after step 3 passed; a miss is still
//! `NotRestorable` ([`NotRestorableReason::Consumed`]), as a missed
//! rotation at step 8 is ([`NotRestorableReason::NotBound`]). It writes no
//! audit event of its own: the restore's events, in the same savepoint,
//! record it (inferred).
//!
//! # Locks
//!
//! Restore takes its locks in the `0005` order of the migrations README
//! (credentials, the recovery state, then the operation row, at step 3),
//! the policy row `FOR SHARE` at step 5, and the audit head last. An issue
//! takes the recovery state `FOR SHARE`, the policy row `FOR SHARE` and
//! then the head. A restore waits for an
//! issue holding the row, which does not wait for the restore; an issue
//! waits for a restore holding the row, which does not wait for the issue.
//! Two restores wait on the credentials or the recovery state, and the
//! second then finds the challenge consumed or the epoch advanced:
//! `NotRestorable`. An issue may run at any isolation level: under
//! `REPEATABLE READ` or `SERIALIZABLE`, an issue that waited for a restore
//! fails with `40001` ([`RegistryError::Retry`]) only when the awaited row
//! changed after its snapshot (the restore rotated the key and committed).
//! A wait for a lock alone, on a row nobody changed, ends without `40001`.
//!
//! Step 1 waits for every transaction that holds a credential
//! `FOR SHARE`, the locks of
//! [`authorize_operator_locked`](super::authorize_operator_locked), and
//! step 2 for every operator write that holds the recovery state
//! `FOR SHARE`: the writes that can add operator access lock it (see the
//! operator module, "Writes and a restoration"). Such a write commits
//! before step 6, whose statement, under `READ COMMITTED`, then sees what
//! it enrolled and revokes it; a write that starts after step 2 waits for
//! the restore to commit, and its caller's lookup after the write, under
//! `READ COMMITTED`, then sees the revocation.
//!
//! ## READ COMMITTED only
//!
//! The revocation of step 6 must see a credential that a write committed
//! while the restore waited at step 1 or 2. Under `READ COMMITTED` each
//! statement reads the rows committed before it starts, so it does. Under
//! `REPEATABLE READ` or `SERIALIZABLE` the restore reads its transaction's
//! older snapshot: the write only locked the `recovery_state` row and did
//! not change it, so the restore's lock is granted without `40001`, and the
//! revocation misses the enrolled credential, which stays active (only
//! `SERIALIZABLE` against a `SERIALIZABLE` writer fails with `40001`). So a
//! restore runs only under `READ COMMITTED` (lead ruling): inside its
//! savepoint, before step 1, it reads `transaction_isolation` and refuses
//! any other value with [`RestoreError::UnsupportedIsolation`], which is
//! not retryable as is: the caller retries in a `READ COMMITTED`
//! transaction. `READ UNCOMMITTED`, which PostgreSQL runs as
//! `READ COMMITTED`, is refused as well, since the check compares the
//! setting by name. The refusal writes nothing and leaves the challenge
//! unconsumed and the caller's transaction usable.
//!
//! ## A deadlock that fails closed
//!
//! One cycle of waits remains (accepted, lead ruling): a write that commits
//! after step 1 and before step 2 enrolled a credential that step 1 did not
//! lock. A caller that then follows the documented order on that
//! credential, [`authorize_operator_locked`](super::authorize_operator_locked)
//! (`FOR SHARE`) and then a write (the `recovery_state` row `FOR SHARE`),
//! waits for the restore, which holds the recovery state from step 2, while
//! step 6 waits for the credential the caller holds. PostgreSQL fails one of
//! the two with `40P01` ([`RegistryError::Retry`]), either one. If the
//! restore is the victim, its savepoint is rolled back: nothing of it
//! persists and the challenge stays unconsumed, and its caller retries the
//! whole transaction. If the writer is, its caller denies and rolls back,
//! and the restore revokes the credential. Locking before the authorization
//! would close the cycle but changes the `0005` order; it is a follow-up of
//! the migrations README.
//!
//! # Validation
//!
//! Before any statement, as an encode error ([`RegistryError::Other`] in
//! `Store`, naming no value), as in [`bootstrap_instance`]:
//!
//! - issue: a kind other than `operator_restoration` (the M1a set,
//!   inferred); a plan without a string `instance_id` or an integer
//!   `recovery_key_epoch` (a JSON number that is an `i64`: a fraction or an
//!   integer above `i64::MAX` is refused here, so a plan that passes has a
//!   canonical form), without the five replacement strings, without a
//!   `new_recovery_public_key` of 64 lowercase hexadecimal digits, or with
//!   a member other than the eight; a reserved `admin_id`
//!   ([`RegistryError::ReservedActorId`]); a plan that has a
//!   `public_identity` already, and then a replacement key that
//!   [`canonical_public_identity`](crate::identity::canonical_public_identity)
//!   refuses (its `IdentityError`), both before every other check here, in
//!   that order (for the test-only string, a `public_identity` empty or
//!   over 2048 bytes, with the plan's checks); a refused
//!   `trust_anchor_ref` or new key (see "The plan"); a `ttl` below
//!   [`MIN_CHALLENGE_TTL`] or above [`MAX_CHALLENGE_TTL`];
//! - all three: a `now` outside the `0007` range, or outside the years
//!   `0000` to `9999` the audit event can carry.
//!
//! Such a failure runs no statement and leaves the transaction usable. The
//! restore's step 5 refuses a stored plan with the same errors, after
//! statements, inside its savepoint.
//!
//! # Time
//!
//! `now` is always the caller's, never the database's `now()`. Expiry is
//! checked against that `now`, at step 3 and again in the consume. The TTL
//! defaults to [`DEFAULT_CHALLENGE_TTL`], 5 minutes, and may be at most
//! [`MAX_CHALLENGE_TTL`], 15 minutes (LT-107; OQ-LT-17, Decided, lead
//! decision 2026-11-19), and at least [`MIN_CHALLENGE_TTL`], 1 second
//! (lead ruling). `expires_at` is `now + ttl`, truncated to the microsecond
//! as every stored time. A restore uses its one `now` for the consume, the
//! revocations, the new operator and its audit events.
//!
//! A restore that waits for a lock still compares the expiry with the `now`
//! it was given, so it can consume a challenge that expired in wall time
//! while it waited (inferred pick). The caller therefore takes `now`
//! immediately before the call and sets `lock_timeout` and
//! `statement_timeout` on its transaction: the overshoot past the expiry is
//! then at most the time the restore's statements may wait, which those
//! two settings bound.
//!
//! The expiry binds only an honest caller's clock: a library caller holding
//! a captured response can pass any `now`. Against such a caller the
//! restore rests on the signature, the single consume and the binding of
//! `C` to the instance, the key epoch and the recovery state revision. A
//! replay of a consumed response fails at step 3 (`Consumed`); after a
//! rotation it fails at step 3 too (`NotBound`), since the epoch and
//! revision in `C` are no longer the state's. Residual (TM-15, an old
//! database backup): on a backup taken after an issue and before its
//! restore, the captured response restores again, and on one taken before
//! the issue, a library caller can issue an identical challenge (same ID,
//! plan and `now`) and replay; a library-generated nonce in the plan would
//! close the second case and is recorded as an option, not built (the
//! user's ruling, 2026-11-24).
//!
//! # Errors and rollback
//!
//! None of these functions commits or rolls back the caller's transaction.
//! Each runs its statements inside a savepoint of its own
//! (`Transaction::begin` on the caller's transaction), releases it on `Ok`
//! and rolls it back on every `Err` (the preview always rolls it back): a
//! refusal, a failed statement, or an error the audit writer returns in
//! Rust after the head lock (a sequence above `2^53 - 1`, say). A caller
//! that commits after an `Err` therefore commits none of the function's
//! rows, and its transaction stays usable. The caller must still roll back
//! on `Err`: a failed savepoint rollback leaves the rows in place. A
//! `23505` of a caller-supplied event ID (`audit_event_pkey`, from the
//! audit writer), of a taken operation ID (`administrative_operation_pkey`)
//! and of the replacement's keys (step 7 of "Restore") is the ordinary
//! [`RegistryError::AlreadyExists`] in `Store`, naming only the
//! constraint. A [`RegistryError::Retry`] in `Store` (`40001`, or `40P01`
//! from the cycle of "Locks") means retrying the whole transaction;
//! [`RestoreError::UnsupportedIsolation`] means retrying it at
//! `READ COMMITTED`.
//!
//! When the commit's outcome is unknown, for example because the
//! connection failed during `COMMIT`, the uncertain-commit rule of
//! [`bootstrap_instance`] applies to [`restore_operator`] too: the caller
//! keeps the response (the operation ID and the signature) and the event
//! IDs until it has reconnected and reconciled the durable state: whether
//! the operation is `restored` and the recovery state is at the new epoch
//! with the new key, or the challenge is still unconsumed. It then retries
//! the same request. A retry of a restoration that committed is
//! [`RestoreError::NotRestorable`] (its challenge is consumed), which with
//! that state means the restoration happened; one that did not commit
//! restores, unless the challenge expired meanwhile: the retry's `now` is
//! later, so it is `NotRestorable` too, with the challenge still
//! unconsumed, and the binary issues a new challenge. A retry of an issue
//! that committed fails with `AlreadyExists` on `audit_event_pkey`.
//!
//! # Reading the state
//!
//! [`read_recovery_status`] backs the local transport's `status` operation
//! (`docs/proposals/local-read-operation.md`, lead rulings of 2026-11-27):
//! it changes no row, appends no audit event, and returns only the closed
//! [`ChallengeStatus`] and the projection of [`RecoveryStatus`], never the
//! operation row. In the caller's `READ COMMITTED` transaction:
//!
//! 1. **the barrier**: in a savepoint, the `recovery_state` row
//!    `FOR SHARE`, then the savepoint rolled back, which releases the lock.
//!    `FOR SHARE` conflicts with the `FOR NO KEY UPDATE` a restore holds
//!    from its step 2 to its commit, so the read waits for any restore that
//!    has locked the state, from any process, and sees its outcome; held
//!    for the whole read instead, overlapping reads could starve a restore.
//!    The wait is bounded by the caller's `lock_timeout`. A row lock needs
//!    a read-write transaction (never `READ ONLY`, never a standby);
//! 2. the caller's clock, read after the barrier: the reply's
//!    `server_time`, against which the expiry is compared;
//! 3. **one plain statement**, one snapshot, with no lock: the state row,
//!    the policy row's `instance_id`, the challenge row by ID, the
//!    credential by public identity, and the count and a page of the
//!    revoked credentials. No lock after the barrier: a restore locks
//!    every unrevoked credential at its step 1 before it waits for the
//!    state at its step 2, so a read that held the state and then locked a
//!    credential would close a cycle (`40P01`). The policy row is read
//!    without a lock either: its `instance_id` is immutable (`0002`), so
//!    the only change a read can miss is the row's creation, by the
//!    startup mirror or by a bootstrap, which a later read sees.
//!
//! The policy row's `instance_id` is reported apart from the state
//! ([`RecoveryStatus::policy_instance_id`]): before bootstrap, with no
//! state row, it is the instance ID a bootstrap must name, since bootstrap
//! adopts a row it finds and refuses another ID
//! (`docs/proposals/local-socket-binding.md`, section 6, the lead's
//! decision of 2026-12-03); after it, bootstrap has made the two equal. It
//! decides nothing here: the challenge's state is the state row's alone.
//!
//! The challenge's state is decided in this order: asked against a state
//! row whose `bootstrap_closed` is false, [`StatusError::Inconsistent`];
//! no row, or one that fails the filter of step 3 of "Restore" (an
//! `operator_restoration` of no tenant by `deployment_operator` with
//! `challenge_hash` and `expires_at` set, one helper for both),
//! [`ChallengeStatus::NotFound`]; consumed with outcome `restored`
//! (whatever `revoked_at` holds: `0005` lets a consumed row be revoked
//! later), [`ChallengeStatus::Restored`]; unconsumed and revoked,
//! [`ChallengeStatus::Revoked`]; unconsumed, unrevoked, outcome `issued`
//! and no longer bound to the state's instance, epoch or revision,
//! [`ChallengeStatus::Retired`]; else by the caller's time:
//! [`ChallengeStatus::Issued`] before `expires_at`,
//! [`ChallengeStatus::Expiring`] until `expires_at` plus the caller's
//! `settle` (its transaction timeout: a restore that took its `now` before
//! the expiry has ended by then), [`ChallengeStatus::Expired`] after.
//! Anything else (a recovery challenge, whatever its own state, with no
//! state row to bind to; a consumed row whose outcome is not `restored`;
//! an unconsumed one whose outcome is not `issued`) is
//! [`StatusError::Inconsistent`]: with no state row, only an ID that is no
//! recovery challenge is `NotFound`. Only `NotFound`, `Restored`, `Revoked`
//! and `Retired` are final; `Expired` is not (a later call with an earlier
//! `now` can still consume, "Time").
//!
//! **Membership by timestamp** (lead ruling (a), F5): the credentials a
//! restoration revoked are those whose `revoked_at` equals the operation's
//! `consumed_at`, which the restore writes from its one `now`. The count is
//! exact and the pages stable absent a tie: a clock that repeats a
//! microsecond can add another revocation's credentials (over-inclusion
//! only). A page holds at most [`REVOKED_IDS_PAGE_SIZE`] IDs in byte order
//! (`COLLATE "C"`), after the caller's `revoked_after`.
//! [`revoked_by_restoration`] runs the same statement, without the
//! barrier, in the restore's own transaction after [`restore_operator`],
//! so the restore's reply and a later read agree by construction.
//!
//! [`bootstrap_instance`]: super::bootstrap_instance

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{SIGNATURE_LENGTH, Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::{
    Connection, FromRow, PgExecutor, Postgres, Row, Transaction,
    postgres::{PgRow, types::PgInterval},
    types::Json,
};

use super::{
    AdminRole, AuditActor, AuditEvent, DEPLOYMENT_OPERATOR_ACTOR, ED25519_RECOVERY, JsonObject,
    KeyAlgorithm, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewAuditEvent,
    RECOVERY_PUBLIC_KEY_LENGTH, RegistryError, Status, append_audit_event, create_admin_identity,
    create_admin_role_binding,
    events::{YEAR_OUT_OF_RANGE, in_envelope_years},
    get_signature_algorithm_policy, insert_admin_credential, is_reserved_actor_id, micros,
    model::{Origin, json, required_timestamp, since_epoch, timestamp},
    operator::{check_trust_anchor_ref, derive_public_identity},
    recovery_key_actor,
    recovery_pair::{ED25519_ALGORITHM, PAIR_PUBLIC_KEY_LENGTH, RecoveryKeyAlgorithm},
    recovery_v2::{
        PLAN_NEW_RECOVERY_KEY_ALGORITHM, PLAN_RECOVERY_KEY_ALGORITHM, PLAN_RECOVERY_PUBLIC_KEY,
        RecoveryKey, encode_challenge_v2, lowercase_hex, verify_recovery_response_v2,
    },
    share_signature_algorithm_policy,
};
use crate::algorithm_enforcement::{
    ADMIN_CREDENTIAL_FLAGGED, Refused, check_new_use, flagged_use_id, warn_flagged,
};
use crate::algorithm_policy::AlgorithmPolicy;
use crate::hex::lowercase;
use crate::identity::{Ed25519PointError, ed25519_point};

/// The TTL of a challenge when the caller has no other: 5 minutes (LT-107;
/// OQ-LT-17, Decided, lead decision 2026-11-19).
pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);

/// The longest TTL of a challenge: 15 minutes (LT-107; OQ-LT-17, Decided,
/// lead decision 2026-11-19).
pub const MAX_CHALLENGE_TTL: Duration = Duration::from_secs(15 * 60);

/// The shortest TTL of a challenge: 1 second (lead ruling, provisional).
pub const MIN_CHALLENGE_TTL: Duration = Duration::from_secs(1);

/// The one challenge kind of M1a (T13.5; inferred name).
pub const OPERATOR_RESTORATION: &str = "operator_restoration";

/// The plan member that names the instance.
pub const PLAN_INSTANCE_ID: &str = "instance_id";

/// The plan member that names the epoch of the key that must sign.
pub const PLAN_RECOVERY_KEY_EPOCH: &str = "recovery_key_epoch";

/// The plan member that names the replacement operator.
pub const PLAN_ADMIN_ID: &str = "admin_id";

/// The plan member that names the replacement's credential.
pub const PLAN_CREDENTIAL_ID: &str = "credential_id";

/// The plan member that names the replacement's role binding.
pub const PLAN_BINDING_ID: &str = "binding_id";

/// The plan member that holds the replacement credential's
/// `public_identity`.
pub const PLAN_PUBLIC_IDENTITY: &str = "public_identity";

/// The plan member that holds the replacement credential's
/// `trust_anchor_ref`.
pub const PLAN_TRUST_ANCHOR_REF: &str = "trust_anchor_ref";

/// The plan member that holds the new recovery public key, 64 lowercase
/// hexadecimal digits.
pub const PLAN_NEW_RECOVERY_PUBLIC_KEY: &str = "new_recovery_public_key";

/// The action of the issue event (inferred; see the module docs).
const ISSUE_ACTION: &str = "administrative_operation.create";

/// The action of the first restore event (identity-registry IR-059).
const RESTORE_ACTION: &str = "admin_identity.restore";

/// The action of the second restore event (identity-registry IR-059).
const ROTATE_ACTION: &str = "recovery_state.rotate_key";

/// The outcome of an issued challenge (inferred).
const ISSUED: &str = "issued";

/// The outcome of a challenge whose restore ran (inferred).
const RESTORED: &str = "restored";

/// The outcome of the events (inferred, as for bootstrap).
const SUCCESS: &str = "success";

/// The revision of a new operation row (`0005`).
const FIRST_REVISION: i64 = 1;

/// The longest `public_identity`, in bytes (`0005`); `trust_anchor_ref` has
/// the shared check of the operator module.
const MAX_EXACT_STRING: usize = 2048;

/// The most revoked credential IDs one page holds: the local transport's
/// restore reply and each `status` reply (pinned by the wire fixture as
/// `framing.max_revoked_ids_per_reply`; lead ruling F8).
pub const REVOKED_IDS_PAGE_SIZE: usize = 1000;

/// The encode error of a key that is not 32 bytes.
const KEY_LENGTH: &str = "recovery public key is not a 32-byte Ed25519 key";

/// The encode error of 32 bytes that decode to no curve point.
const KEY_UNDECODABLE: &str = "recovery public key is not an Ed25519 point";

/// The encode error of a point encoded non-canonically.
const KEY_NOT_CANONICAL: &str = "recovery public key is not canonically encoded";

/// The encode error of a point of small order (a weak key).
const KEY_SMALL_ORDER: &str = "recovery public key is a small-order Ed25519 point";

/// The recovery state row: its columns.
macro_rules! state_columns {
    () => {
        "SELECT instance_id, bootstrap_closed, recovery_key_algorithm, recovery_public_key, \
         recovery_key_identity, recovery_key_epoch, revision \
         FROM recovery_state"
    };
}

const READ_RECOVERY_STATE: &str = state_columns!();

/// Step 1 of an issue: the row, shared (see the module docs).
const SHARE_RECOVERY_STATE: &str = concat!(state_columns!(), " FOR SHARE");

/// Step 2 of a restore: the row, locked for the rotation.
const LOCK_RECOVERY_STATE: &str = concat!(state_columns!(), " FOR NO KEY UPDATE");

/// The challenge row step 3 of a restore checks: its columns, by ID.
macro_rules! challenge_columns {
    () => {
        concat!(
            "SELECT id, tenant_id, actor_id, kind, request_digest, expected_revision, \
             immutable_plan, challenge_hash, consumed_at IS NOT NULL AS consumed, \
             revoked_at IS NOT NULL AS revoked, outcome, credential_key_algorithm, ",
            micros!("expires_at"),
            " FROM administrative_operation WHERE id = $1"
        )
    };
}

/// The preview's read of the challenge row: no lock.
const READ_CHALLENGE: &str = challenge_columns!();

/// Step 3 of a restore: the challenge row, locked as the consume locks it.
const LOCK_CHALLENGE: &str = concat!(challenge_columns!(), " FOR NO KEY UPDATE");

const INSERT_CHALLENGE: &str = concat!(
    "INSERT INTO administrative_operation (id, tenant_id, actor_id, kind, request_digest, \
     expected_revision, immutable_plan, challenge_hash, expires_at, outcome, audit_id, \
     credential_key_algorithm) \
     VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, timestamptz 'epoch' + $8::interval, $9, $10, \
     $11) \
     RETURNING id, expected_revision, ",
    micros!("expires_at")
);

/// Step 4 of a restore. `$1` the ID, `$2` `now`, `$3` the digest, `$4` the
/// expected revision, `$5` the instance, `$6` the epoch and `$7` the
/// challenge hash.
const CONSUME_CHALLENGE: &str = "UPDATE administrative_operation \
     SET consumed_at = timestamptz 'epoch' + $2::interval, revision = revision + 1 \
     WHERE id = $1 \
       AND tenant_id IS NULL \
       AND kind = 'operator_restoration' \
       AND challenge_hash IS NOT NULL \
       AND consumed_at IS NULL \
       AND revoked_at IS NULL \
       AND outcome = 'issued' \
       AND timestamptz 'epoch' + $2::interval < expires_at \
       AND request_digest = $3 \
       AND challenge_hash = $7 \
       AND expected_revision = $4 \
       AND jsonb_typeof(immutable_plan -> 'instance_id') = 'string' \
       AND immutable_plan ->> 'instance_id' = $5 COLLATE \"C\" \
       AND jsonb_typeof(immutable_plan -> 'recovery_key_epoch') = 'number' \
       AND immutable_plan ->> 'recovery_key_epoch' = $6::bigint::text \
       AND EXISTS (SELECT FROM recovery_state r WHERE r.bootstrap_closed \
         AND r.instance_id = $5 AND r.recovery_key_epoch = $6 AND r.revision = $4) \
     RETURNING immutable_plan";

/// Step 0 of a restore: the transaction's isolation level.
const TRANSACTION_ISOLATION: &str = "SELECT current_setting('transaction_isolation')";

/// The one isolation level a restore runs at, as `transaction_isolation`
/// names it.
const READ_COMMITTED: &str = "read committed";

/// Step 1 of a restore: every unrevoked credential, in key order.
const LOCK_CREDENTIALS: &str = "SELECT id FROM admin_credential WHERE revoked_at IS NULL \
     ORDER BY id COLLATE \"C\" FOR NO KEY UPDATE";

/// Step 6 of a restore: one statement for every unrevoked credential.
const REVOKE_ALL_CREDENTIALS: &str = "UPDATE admin_credential \
     SET status = 'disabled', revoked_at = timestamptz 'epoch' + $1::interval \
     WHERE revoked_at IS NULL RETURNING id";

/// Step 8 of a restore. `$1` the instance, `$2` the new key, `$3` the
/// current epoch, `$4` the new key's algorithm.
const ROTATE_RECOVERY_KEY: &str = "UPDATE recovery_state \
     SET recovery_public_key = $2, recovery_key_algorithm = $4, \
         recovery_key_epoch = recovery_key_epoch + 1, revision = revision + 1 \
     WHERE instance_id = $1 AND recovery_key_epoch = $3 \
     RETURNING recovery_key_epoch, revision";

/// The history row of a key enrolled at bootstrap or by step 8 of a
/// restore, written after the state row (`0005`). `$1` the epoch, `$2` the
/// algorithm, `$3` the key. Shared with bootstrap.
pub(super) const INSERT_RECOVERY_KEY_HISTORY: &str = "INSERT INTO recovery_key_history \
     (epoch, recovery_key_algorithm, recovery_public_key) VALUES ($1, $2, $3)";

/// Whether a key is in the recovery key history: its identity `$1`, or,
/// for a pair, its ML-DSA-87 half `$2` or its P-384 half `$3` (`NULL` for
/// an Ed25519 key) inside a stored pair. The expressions are those of the
/// history's unique indexes.
const RECOVERY_KEY_IN_HISTORY: &str = "SELECT EXISTS (SELECT FROM recovery_key_history h \
     WHERE h.recovery_key_identity = $1 \
        OR (h.recovery_key_algorithm = 'mldsa87+p384' \
            AND (sha384(substring(h.recovery_public_key FROM 5 FOR 2592)) = sha384($2::bytea) \
              OR sha384(substring(h.recovery_public_key FROM 2599 FOR 97)) = sha384($3::bytea))))";

/// Step 9 of a restore.
const MARK_RESTORED: &str = "UPDATE administrative_operation \
     SET outcome = $2, revision = revision + 1 WHERE id = $1 RETURNING revision";

/// The barrier of a status read, in a savepoint rolled back right after
/// (see the module docs, "Reading the state").
const STATUS_BARRIER: &str = "SELECT FROM recovery_state FOR SHARE";

/// The one statement of a status read, no lock: the state row, the policy
/// row's `instance_id`, the operation row `$1`, the credential of public
/// identity `$2`, and, when the operation is consumed and of kind `$5`
/// ([`OPERATOR_RESTORATION`]), the count of the credentials revoked at its
/// `consumed_at` and the page of their IDs after `$3` (none: from the
/// first), at most `$4`, in byte order. The kind gate is only a cheap
/// pre-filter, so that no other consumed row runs the two aggregates:
/// [`is_restoration_challenge`] alone decides what is a recovery
/// challenge. Each of the four tables has at most one row here
/// (`recovery_state`'s and `instance_security_policy`'s unique indexes on
/// `true`, the operation's key, `public_identity`'s unique key), so the
/// statement returns exactly one row. The policy row is read by a scalar
/// subquery, run once, not joined: the planner, without statistics on
/// these small tables, would estimate the extra join as a cross product
/// and pass the JIT thresholds, which costs more than a short statement
/// timeout allows.
const READ_STATUS: &str = concat!(
    "SELECT s.instance_id AS state_instance_id, s.bootstrap_closed, s.recovery_public_key, \
     s.recovery_key_algorithm, s.recovery_key_identity, \
     s.recovery_key_epoch, s.revision AS state_revision, \
     (SELECT p.instance_id FROM instance_security_policy p) AS policy_instance_id, \
     o.id, o.tenant_id, o.actor_id, o.kind, o.expected_revision, o.immutable_plan, \
     o.has_challenge_hash, o.consumed, o.revoked, o.outcome, o.expires_at_us, \
     o.consumed_at_us, \
     c.id AS enrolled_credential_id, c.admin_id AS enrolled_admin_id, \
     c.status AS enrolled_status, c.revoked_at IS NOT NULL AS enrolled_revoked, \
     c.trust_anchor_ref AS enrolled_trust_anchor_ref, \
     CASE WHEN o.consumed AND o.kind = $5::text THEN (SELECT count(*) \
       FROM admin_credential r WHERE r.revoked_at = o.consumed_at) END AS revoked_count, \
     CASE WHEN o.consumed AND o.kind = $5::text THEN ARRAY(SELECT r.id \
       FROM admin_credential r \
       WHERE r.revoked_at = o.consumed_at \
         AND ($3::text IS NULL OR r.id > $3::text COLLATE \"C\") \
       ORDER BY r.id COLLATE \"C\" LIMIT $4) END AS revoked_page \
     FROM (SELECT) AS one \
     LEFT JOIN recovery_state s ON true \
     LEFT JOIN (SELECT id, tenant_id, actor_id, kind, expected_revision, immutable_plan, \
       challenge_hash IS NOT NULL AS has_challenge_hash, \
       consumed_at IS NOT NULL AS consumed, revoked_at IS NOT NULL AS revoked, outcome, \
       consumed_at, ",
    micros!("expires_at"),
    ", ",
    micros!("consumed_at"),
    " FROM administrative_operation WHERE id = $1::text) AS o ON true \
     LEFT JOIN admin_credential c ON c.public_identity = $2::text"
);

/// The `recovery_state` row (`0005`), written by bootstrap and rotated by
/// [`restore_operator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryState {
    pub instance_id: String,
    pub bootstrap_closed: bool,
    /// The current recovery key's algorithm, as stored:
    /// [`ED25519_ALGORITHM`](super::ED25519_ALGORITHM) or
    /// [`PAIR_ALGORITHM`](super::PAIR_ALGORITHM) (`0005` checks it).
    pub recovery_key_algorithm: String,
    /// The current recovery public key in its algorithm's encoding: the raw
    /// 32-byte Ed25519 key, or the 2695-byte pair encoding.
    pub recovery_public_key: Vec<u8>,
    /// The key's recovery identity, as the database generates it
    /// ([`recovery_key_identity`](super::recovery_key_identity)).
    pub recovery_key_identity: String,
    /// The epoch of that key; 1 for the bootstrap key.
    pub recovery_key_epoch: i64,
    pub revision: i64,
}

impl FromRow<'_, PgRow> for RecoveryState {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            instance_id: row.try_get("instance_id")?,
            bootstrap_closed: row.try_get("bootstrap_closed")?,
            recovery_key_algorithm: row.try_get("recovery_key_algorithm")?,
            recovery_public_key: row.try_get("recovery_public_key")?,
            recovery_key_identity: row.try_get("recovery_key_identity")?,
            recovery_key_epoch: row.try_get("recovery_key_epoch")?,
            revision: row.try_get("revision")?,
        })
    }
}

impl RecoveryState {
    /// The stored key, if it passes its stored algorithm's checks (and, for
    /// `ed25519`, only in a build with the `ed25519-recovery` feature).
    fn key(&self) -> Option<RecoveryKey> {
        RecoveryKeyAlgorithm::from_name(&self.recovery_key_algorithm)
            .and_then(|algorithm| RecoveryKey::from_bytes(algorithm, &self.recovery_public_key))
    }
}

/// The input of [`issue_recovery_challenge`]. Every value is the caller's
/// but the replacement credential's `public_identity`, which the registry
/// derives from the DER key and adds to the plan; the registry also
/// computes the request digest and the challenge hash.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChallengeIssue<'a> {
    pub operation_id: &'a str,
    /// [`OPERATOR_RESTORATION`], the only kind of M1a.
    pub kind: &'a str,
    /// A JSON object with the members of a restoration but
    /// [`PLAN_PUBLIC_IDENTITY`]: the string [`PLAN_INSTANCE_ID`], the
    /// integer [`PLAN_RECOVERY_KEY_EPOCH`] and the rest of the replacement,
    /// [`PLAN_NEW_RECOVERY_KEY_ALGORITHM`] included, and, optionally, the
    /// state's key ([`PLAN_RECOVERY_KEY_ALGORITHM`] and
    /// [`PLAN_RECOVERY_PUBLIC_KEY`], which the issue adds otherwise; see the
    /// module docs, "The plan"); no secrets. A plan that has a
    /// `public_identity` member is refused: the registry derives it.
    pub plan: &'a JsonObject,
    /// The DER `SubjectPublicKeyInfo` of the replacement credential's mTLS
    /// key, a valid Ed25519 or ECDSA P-256 key in its one accepted form;
    /// the plan's `public_identity` and the operation row's
    /// `credential_key_algorithm` are derived from it
    /// ([`canonical_public_identity_with_algorithm`](crate::identity::canonical_public_identity_with_algorithm)).
    pub credential_public_key_der: &'a [u8],
    /// [`MIN_CHALLENGE_TTL`] to [`MAX_CHALLENGE_TTL`];
    /// [`DEFAULT_CHALLENGE_TTL`] unless the caller has a reason.
    pub ttl: Duration,
    pub now: SystemTime,
    pub audit_event_id: &'a str,
}

/// Test only (the `test-support` feature): an input of
/// [`issue_recovery_challenge`] whose plan carries the replacement's
/// `public_identity` as an identity string, stored as given after a
/// 1-to-2048-byte bound check, so that the workspace's tests can issue a
/// challenge for any identity string. Every other value is checked as for
/// [`ChallengeIssue`]. A string has no key, so the operation row's
/// `credential_key_algorithm` is recorded as `ed25519` (a test that needs
/// another value, or `NULL`, writes the row by other means). A normal
/// build has no such type, so its only issue input is the DER key.
#[cfg(feature = "test-support")]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IssueChallenge<'a> {
    pub operation_id: &'a str,
    /// As [`ChallengeIssue::kind`].
    pub kind: &'a str,
    /// A JSON object with the members of a restoration: the string
    /// [`PLAN_INSTANCE_ID`], the integer [`PLAN_RECOVERY_KEY_EPOCH`] and the
    /// replacement, its [`PLAN_PUBLIC_IDENTITY`] included, and, optionally,
    /// the state's key, as for [`ChallengeIssue::plan`]; no secrets. Test
    /// only, [`PLAN_NEW_RECOVERY_KEY_ALGORITHM`] may be left out, and is then
    /// inferred from the new key's length (the recovery-hybrid-key
    /// proposal, section 5).
    pub immutable_plan: &'a JsonObject,
    /// As [`ChallengeIssue::ttl`].
    pub ttl: Duration,
    pub now: SystemTime,
    pub audit_event_id: &'a str,
}

/// What [`issue_recovery_challenge`] takes: a [`ChallengeIssue`], and, in a
/// build with the `test-support` feature, the test-only `IssueChallenge`.
/// Sealed: no other crate can implement it.
pub trait IssueInput: sealed::Sealed {
    /// The request's values, for [`issue_recovery_challenge`] only.
    #[doc(hidden)]
    fn issue_fields(&self) -> sealed::IssueFields<'_>;
}

/// The seal of [`IssueInput`] and the values it gives.
mod sealed {
    use std::time::{Duration, SystemTime};

    use super::JsonObject;

    pub trait Sealed {}

    /// The values of an issue input, its credential as given.
    pub struct IssueFields<'a> {
        pub(super) operation_id: &'a str,
        pub(super) kind: &'a str,
        /// The caller's plan: without `public_identity` for a
        /// [`Credential::Key`](super::Credential::Key), the whole plan
        /// otherwise.
        pub(super) plan: &'a JsonObject,
        pub(super) credential: super::Credential<'a>,
        pub(super) ttl: Duration,
        pub(super) now: SystemTime,
        pub(super) audit_event_id: &'a str,
    }
}

/// The replacement credential of an issue input.
#[derive(Clone, Copy)]
enum Credential<'a> {
    /// The DER key of a [`ChallengeIssue`], from which the plan's identity
    /// and the operation row's `credential_key_algorithm` are derived. Kept
    /// to the issue, so the key is in hand there.
    Key(&'a [u8]),
    /// The identity string in the plan of the test-only `IssueChallenge`
    /// (or of the unit tests' input). A string has no key, so the
    /// operation row records `ed25519`.
    #[cfg(any(test, feature = "test-support"))]
    InPlan,
}

impl Credential<'_> {
    /// Whether the plan's new key's algorithm may be inferred from its
    /// length when the plan does not state it: for the test-only input
    /// only (the proposal, section 5).
    const fn infers_algorithm(self) -> bool {
        match self {
            Self::Key(_) => false,
            #[cfg(any(test, feature = "test-support"))]
            Self::InPlan => true,
        }
    }
}

impl sealed::Sealed for ChallengeIssue<'_> {}

impl IssueInput for ChallengeIssue<'_> {
    fn issue_fields(&self) -> sealed::IssueFields<'_> {
        sealed::IssueFields {
            operation_id: self.operation_id,
            kind: self.kind,
            plan: self.plan,
            credential: Credential::Key(self.credential_public_key_der),
            ttl: self.ttl,
            now: self.now,
            audit_event_id: self.audit_event_id,
        }
    }
}

#[cfg(feature = "test-support")]
impl sealed::Sealed for IssueChallenge<'_> {}

#[cfg(feature = "test-support")]
impl IssueInput for IssueChallenge<'_> {
    fn issue_fields(&self) -> sealed::IssueFields<'_> {
        sealed::IssueFields {
            operation_id: self.operation_id,
            kind: self.kind,
            plan: self.immutable_plan,
            credential: Credential::InPlan,
            ttl: self.ttl,
            now: self.now,
            audit_event_id: self.audit_event_id,
        }
    }
}

/// What [`issue_recovery_challenge`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryChallenge {
    pub operation_id: String,
    /// `now + ttl`, as stored (truncated to the microsecond).
    pub expires_at: SystemTime,
    /// The `recovery_state` revision read in the transaction.
    pub expected_revision: i64,
    /// `M`, the bytes the workstation displays and signs with the recovery
    /// key (see the module docs, "What is signed"). Public: it holds the
    /// plan, the ID, the revision and the expiry, no secret.
    pub challenge: Vec<u8>,
    /// The `administrative_operation.create` event.
    pub audit_event: AuditEvent,
}

/// Why a challenge was not issued.
///
/// Values compare equal when they are the same unit variant; a `Store`
/// value never compares equal, since [`RegistryError`] has no equality.
#[derive(Debug)]
pub enum ChallengeError {
    /// No closed recovery state, the plan names another instance or epoch,
    /// or its new key is the current one. No detail.
    NotIssuable,
    /// The replacement key's algorithm is one the signature algorithm
    /// policy of the policy row refuses
    /// (`docs/proposals/signature-algorithm-policy.md`, section 5; slice
    /// 2), checked after step 1; the server logs a WARN
    /// `signature_algorithm.refused` naming the algorithm. No detail.
    AlgorithmRefused,
    /// The new recovery key's algorithm is not acceptable: a downgrade
    /// (`ed25519` replacing a pair), or `ed25519` in a build without the
    /// `ed25519-recovery` feature (`docs/proposals/recovery-hybrid-key.md`,
    /// section 7). No detail.
    RecoveryKeyAlgorithm,
    /// The new recovery key, or one of its halves, is in the recovery key
    /// history: a retired key is never enrolled again. No detail.
    RecoveryKeyRetired,
    /// Invalid input or a store failure. [`RegistryError::Retry`] means
    /// retry the whole transaction.
    Store(RegistryError),
}

impl PartialEq for ChallengeError {
    fn eq(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::NotIssuable, Self::NotIssuable)
                | (Self::AlgorithmRefused, Self::AlgorithmRefused)
                | (Self::RecoveryKeyAlgorithm, Self::RecoveryKeyAlgorithm)
                | (Self::RecoveryKeyRetired, Self::RecoveryKeyRetired)
        )
    }
}

impl fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotIssuable => f.write_str("a recovery challenge cannot be issued"),
            Self::AlgorithmRefused => f.write_str(
                "the replacement key's algorithm is refused by the signature algorithm policy",
            ),
            Self::RecoveryKeyAlgorithm => {
                f.write_str("the new recovery key's algorithm is not accepted")
            }
            Self::RecoveryKeyRetired => f.write_str("the new recovery key was enrolled before"),
            Self::Store(err) => write!(f, "recovery challenge failed: {err}"),
        }
    }
}

impl std::error::Error for ChallengeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotIssuable
            | Self::AlgorithmRefused
            | Self::RecoveryKeyAlgorithm
            | Self::RecoveryKeyRetired => None,
            Self::Store(err) => Some(err),
        }
    }
}

impl From<RegistryError> for ChallengeError {
    fn from(err: RegistryError) -> Self {
        Self::Store(err)
    }
}

impl From<sqlx::Error> for ChallengeError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

/// A signed recovery response, as the workstation returned it: untrusted
/// input. `Debug` prints neither the ID nor the signature.
#[derive(Clone, Copy)]
pub struct SignedRecoveryResponse<'a> {
    /// The restoration challenge the signature answers.
    pub operation_id: &'a str,
    /// The signature over the challenge's `M` by the current recovery key,
    /// of its stored algorithm: 64 bytes for `ed25519`, 4729 for
    /// `mldsa87+p384`; any other length is
    /// [`NotRestorableReason::BadSignature`] at step 3.
    pub signature: &'a [u8],
}

impl fmt::Debug for SignedRecoveryResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRecoveryResponse")
            .finish_non_exhaustive()
    }
}

/// The input of [`restore_operator`] besides the response: the event IDs
/// (T10.2) and the time. The replacement is the challenge's plan's, never
/// the caller's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreRequest<'a> {
    /// The ID of the `admin_identity.restore` event.
    pub audit_event_id: &'a str,
    /// The ID of the `recovery_state.rotate_key` event.
    pub rotation_audit_event_id: &'a str,
    /// The time of the consume, the revocations, the new operator and the
    /// audit events, taken immediately before the call (see the module
    /// docs, "Time").
    pub now: SystemTime,
}

/// What [`restore_operator`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    /// The credentials step 6 revoked, sorted byte-wise.
    pub revoked_credential_ids: Vec<String>,
    /// The new epoch, one more than the used key's.
    pub recovery_key_epoch: i64,
    /// The recovery state's new revision.
    pub recovery_state_revision: i64,
    /// The `admin_identity.restore` event.
    pub audit_event: AuditEvent,
    /// The `recovery_state.rotate_key` event, right after it.
    pub rotation_audit_event: AuditEvent,
    /// The `admin_credential.use_flagged_algorithm` event, last, when the
    /// signature algorithm policy flags the replacement key's algorithm
    /// (`docs/proposals/signature-algorithm-policy.md`, section 4; slice
    /// 2); `None` otherwise.
    pub flagged_audit_event: Option<AuditEvent>,
}

/// What [`preview_recovery_response`] found: a plain summary for the
/// binary to show the deployment operator. It grants nothing. `Debug`
/// prints none of its values.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryPreview {
    /// The replacement operator the plan names.
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    /// The epoch the new recovery key would have, one more than the
    /// current one.
    pub new_recovery_key_epoch: i64,
    /// The challenge's expiry, as stored.
    pub expires_at: SystemTime,
}

impl fmt::Debug for RecoveryPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryPreview").finish_non_exhaustive()
    }
}

/// Why a response does not authorize a restoration (see the module docs,
/// "Restore", step 3). `Debug` names the variant only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotRestorableReason {
    /// There is no closed recovery state.
    NoRecoveryState,
    /// No operation has the response's ID.
    NotFound,
    /// The challenge was already consumed.
    Consumed,
    /// The challenge was revoked.
    Revoked,
    /// `now >= expires_at`.
    Expired,
    /// Not an issued `operator_restoration` challenge of no tenant by
    /// `deployment_operator`.
    WrongKind,
    /// The plan's instance, epoch, recovery key or its algorithm, or the
    /// expected revision, is not the recovery state's.
    NotBound,
    /// The stored request digest or challenge hash is not the library's
    /// encoding of the row, or the row is a challenge of the format v1,
    /// issued before the cutover (it is issued again), or its plan fails
    /// the v2 plan checks (a plan naming an Ed25519 key in a build without
    /// the `ed25519-recovery` feature among them).
    NotLibraryEncoding,
    /// The current recovery key does not pass its stored algorithm's
    /// checks (for `ed25519`: not 32 bytes, not a canonically encoded
    /// point, or of small order, or a build without the `ed25519-recovery`
    /// feature when the plan names a pair; for a pair, the proposal's
    /// section 2).
    WeakKey,
    /// The signature is not of the stored algorithm's length and encoding,
    /// or does not verify over the challenge with the current recovery key
    /// (for a pair: either half, or both).
    BadSignature,
    /// The challenge row records no algorithm of the replacement key
    /// (`credential_key_algorithm` is `NULL`, or not `ed25519` or `p256`),
    /// refused whatever the policy, or records one the instance security
    /// policy row's signature algorithm policy refuses (slice 2), at step 5
    /// (`docs/proposals/signature-algorithm-policy.md`, section 5,
    /// "Restore: the replacement key's algorithm"). The operator issues a
    /// new challenge with an allowed key.
    KeyAlgorithm,
}

/// Why [`restore_operator`] or [`preview_recovery_response`] did not
/// succeed. On every variant the savepoint is rolled back; the caller rolls
/// back too.
///
/// `Display` is fixed text per variant (and per reason of
/// [`Self::NotRestorable`]) and `Debug` names the variant and the reason;
/// neither holds an ID, a public identity, the plan, a digest or the
/// signature. Values compare equal when they are the same unit variant or
/// `NotRestorable` with the same reason; a `Store` value never compares
/// equal.
#[derive(Debug)]
pub enum RestoreError {
    /// The response does not authorize a restoration: see the reason.
    NotRestorable(NotRestorableReason),
    /// The new recovery key is the current one, which must be retired.
    RecoveryKeyUnchanged,
    /// The new recovery key is no longer acceptable: a downgrade, an
    /// algorithm this build does not enroll, or a key or half in the
    /// recovery key history (re-checked at the restore, since the binary
    /// may change between the issue and the restore). No detail.
    RecoveryKeyRefused,
    /// The caller's transaction does not run at `READ COMMITTED`, the only
    /// level at which a restore sees every enrolled credential (see the
    /// module docs, "READ COMMITTED only"). Not retryable as is: the caller
    /// retries in a `READ COMMITTED` transaction. No detail.
    UnsupportedIsolation,
    /// Invalid input or a store failure; see the module docs.
    Store(RegistryError),
}

impl PartialEq for RestoreError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NotRestorable(a), Self::NotRestorable(b)) => a == b,
            (Self::RecoveryKeyUnchanged, Self::RecoveryKeyUnchanged)
            | (Self::RecoveryKeyRefused, Self::RecoveryKeyRefused)
            | (Self::UnsupportedIsolation, Self::UnsupportedIsolation) => true,
            _ => false,
        }
    }
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRestorable(reason) => f.write_str(match reason {
                NotRestorableReason::NoRecoveryState => "there is no closed recovery state",
                NotRestorableReason::NotFound => "no such recovery challenge",
                NotRestorableReason::Consumed => "the recovery challenge was already used",
                NotRestorableReason::Revoked => "the recovery challenge was revoked",
                NotRestorableReason::Expired => "the recovery challenge has expired",
                NotRestorableReason::WrongKind => {
                    "the operation is not an issued operator restoration challenge"
                }
                NotRestorableReason::NotBound => {
                    "the recovery challenge is not bound to the current recovery state"
                }
                NotRestorableReason::NotLibraryEncoding => {
                    "the recovery challenge's stored digest or hash is not its encoding"
                }
                NotRestorableReason::WeakKey => "the current recovery public key is not usable",
                NotRestorableReason::BadSignature => {
                    "the signature does not verify with the current recovery key"
                }
                NotRestorableReason::KeyAlgorithm => {
                    "the recovery challenge records no replacement key algorithm the policy accepts"
                }
            }),
            Self::RecoveryKeyUnchanged => {
                f.write_str("the new recovery public key is the current one")
            }
            Self::RecoveryKeyRefused => {
                f.write_str("the new recovery public key is no longer accepted")
            }
            Self::UnsupportedIsolation => {
                f.write_str("operator restoration runs only at READ COMMITTED")
            }
            Self::Store(err) => write!(f, "operator restoration failed: {err}"),
        }
    }
}

impl std::error::Error for RestoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotRestorable(_)
            | Self::RecoveryKeyUnchanged
            | Self::RecoveryKeyRefused
            | Self::UnsupportedIsolation => None,
            Self::Store(err) => Some(err),
        }
    }
}

impl From<RegistryError> for RestoreError {
    fn from(err: RegistryError) -> Self {
        Self::Store(err)
    }
}

impl From<sqlx::Error> for RestoreError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

impl From<NotRestorableReason> for RestoreError {
    fn from(reason: NotRestorableReason) -> Self {
        Self::NotRestorable(reason)
    }
}

/// The input of [`read_recovery_status`]: what the caller asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusQuery<'a> {
    /// The recovery challenge to report; `None`: none.
    pub operation_id: Option<&'a str>,
    /// The public identity of the mTLS key to report; `None`: none.
    pub public_identity: Option<&'a str>,
    /// The last revoked credential ID the caller holds: the page starts
    /// after it, in byte order; `None`: from the first. Ignored unless the
    /// challenge is [`ChallengeStatus::Restored`].
    pub revoked_after: Option<&'a str>,
    /// How long after `expires_at` a restore that took its `now` before it
    /// may still commit: the caller's transaction timeout (see the module
    /// docs, "Reading the state").
    pub settle: Duration,
}

/// What [`read_recovery_status`] read, in one snapshot after the barrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryStatus {
    /// The caller's clock, read after the barrier and truncated to the
    /// microsecond.
    pub server_time: SystemTime,
    /// The `recovery_state` row, closed or not; `None` before bootstrap.
    pub state: Option<RecoveryState>,
    /// The `instance_security_policy` row's `instance_id`, read in the same
    /// snapshot; `None` when there is no row. Before bootstrap it is the
    /// instance ID a bootstrap must name (the startup mirror generates it,
    /// and bootstrap adopts it).
    pub policy_instance_id: Option<String>,
    /// The state of [`StatusQuery::operation_id`]; `None` when none was
    /// asked.
    pub challenge: Option<ChallengeStatus>,
    /// The credential of [`StatusQuery::public_identity`]; `None` when none
    /// was asked.
    pub enrolled: Option<Enrollment>,
}

/// The state of a recovery challenge (see the module docs, "Reading the
/// state"): a closed set, and the members each state reports. `NotFound`,
/// `Restored`, `Revoked` and `Retired` are final.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeStatus {
    /// No row with that ID, or one that is no recovery challenge.
    NotFound,
    /// Consumed with outcome `restored`, whether revoked since or not.
    Restored {
        expires_at: SystemTime,
        restoration: Restoration,
    },
    /// Unconsumed and revoked: never consumed afterwards.
    Revoked { expires_at: SystemTime },
    /// Unconsumed and unrevoked, but no longer bound to the state's
    /// instance, epoch or revision: the consume never matches again.
    Retired { expires_at: SystemTime },
    /// Bound, before `expires_at`.
    Issued { expires_at: SystemTime },
    /// Bound, from `expires_at` until `settles_at` (`expires_at` plus
    /// [`StatusQuery::settle`]): a restore may still be running.
    Expiring {
        expires_at: SystemTime,
        settles_at: SystemTime,
    },
    /// Bound, from `settles_at` on. Not final: a later call with an earlier
    /// `now` can still consume.
    Expired { expires_at: SystemTime },
}

/// What a restoration enrolled and revoked, as [`ChallengeStatus::Restored`]
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restoration {
    /// The challenge's `consumed_at`.
    pub restored_at: SystemTime,
    /// The replacement the consumed plan names.
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    /// The credentials it revoked: their count and a page of their IDs.
    pub revoked: RevokedPage,
}

/// The credentials whose `revoked_at` equals a restoration's
/// `consumed_at` (see the module docs, "Membership by timestamp").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedPage {
    /// How many there are, in all.
    pub count: i64,
    /// At most [`REVOKED_IDS_PAGE_SIZE`] of their IDs, in byte order, after
    /// the caller's `revoked_after`.
    pub ids: Vec<String>,
}

/// The credential with a public identity, as [`read_recovery_status`]
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrollment {
    /// No credential has that public identity.
    NotFound,
    /// The credential that has it.
    Found(EnrolledCredential),
}

/// A credential found by its public identity. Neither the operator's
/// status nor its role is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledCredential {
    pub state: EnrolledState,
    pub admin_id: String,
    pub credential_id: String,
    /// The SHA-256 of the exact UTF-8 bytes of the stored
    /// `trust_anchor_ref`, computed at read time.
    pub trust_anchor_sha256: [u8; 32],
}

/// A found credential's state: `Revoked` when `revoked_at` is set (which
/// `0005` makes imply `disabled`), else its `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolledState {
    Enabled,
    Disabled,
    Revoked,
}

/// Why [`read_recovery_status`] or [`revoked_by_restoration`] did not
/// answer. Never a missing row: that is a state.
///
/// `Display` is fixed text and holds no ID. A `Store` value never compares
/// equal.
#[derive(Debug)]
pub enum StatusError {
    /// The rows are in no state of the module docs: an operation asked
    /// against a state row whose `bootstrap_closed` is false, a consumed
    /// challenge whose outcome is not `restored`, an unconsumed one whose
    /// outcome is not `issued`, a challenge with no state row to bind to,
    /// a restored plan without the replacement's IDs, or, after a restore,
    /// no consumed challenge.
    Inconsistent,
    /// Invalid input (a time out of range, say) or a store failure, the
    /// barrier's `lock_timeout` included. [`RegistryError::Retry`] means
    /// retry the whole transaction.
    Store(RegistryError),
}

impl PartialEq for StatusError {
    fn eq(&self, other: &Self) -> bool {
        matches!((self, other), (Self::Inconsistent, Self::Inconsistent))
    }
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inconsistent => f.write_str("the recovery rows are in no reportable state"),
            Self::Store(err) => write!(f, "recovery status read failed: {err}"),
        }
    }
}

impl std::error::Error for StatusError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inconsistent => None,
            Self::Store(err) => Some(err),
        }
    }
}

impl From<RegistryError> for StatusError {
    fn from(err: RegistryError) -> Self {
        Self::Store(err)
    }
}

impl From<sqlx::Error> for StatusError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

fn encode_error(message: &'static str) -> RegistryError {
    sqlx::Error::Encode(message.into()).into()
}

/// `now` as the interval a statement adds to `timestamptz 'epoch'`, when it
/// lies in the years the audit event carries.
fn audit_time(now: SystemTime) -> Result<PgInterval, RegistryError> {
    let interval = since_epoch(now)?;
    if !in_envelope_years(interval.microseconds) {
        return Err(encode_error(YEAR_OUT_OF_RANGE));
    }
    Ok(interval)
}

/// The time `microseconds` after the Unix epoch (before it when
/// negative), or `None` when `SystemTime` cannot hold it.
fn from_micros(microseconds: i64) -> Option<SystemTime> {
    let magnitude = Duration::from_micros(microseconds.unsigned_abs());
    if microseconds >= 0 {
        UNIX_EPOCH.checked_add(magnitude)
    } else {
        UNIX_EPOCH.checked_sub(magnitude)
    }
}

/// Whether `value` is 1 to 2048 bytes. Shared with `super::recovery_v2`.
pub(super) fn bounded(value: &str) -> bool {
    (1..=MAX_EXACT_STRING).contains(&value.len())
}

/// The recovery key in `bytes`, if it passes the checks of the module
/// docs, "Keys": 32 bytes, a point, canonically encoded, not of small
/// order. Otherwise the fixed message of the first check it fails. Shared
/// with `super::recovery_v2`, whose [`RecoveryKey::from_bytes`] checks an
/// `ed25519` key with it. The point checks are
/// [`ed25519_point`](crate::identity::ed25519_point)'s.
pub(super) fn recovery_key(bytes: &[u8]) -> Result<VerifyingKey, &'static str> {
    let bytes: &[u8; RECOVERY_PUBLIC_KEY_LENGTH] = bytes.try_into().map_err(|_| KEY_LENGTH)?;
    ed25519_point(bytes).map_err(|err| match err {
        Ed25519PointError::Undecodable => KEY_UNDECODABLE,
        Ed25519PointError::NotCanonical => KEY_NOT_CANONICAL,
        Ed25519PointError::SmallOrder => KEY_SMALL_ORDER,
    })
}

/// Whether `signature` verifies over `message` with the recovery key
/// `key` (step 3 of a restore): [`NotRestorableReason::WeakKey`] for a key
/// [`recovery_key`] refuses, then [`NotRestorableReason::BadSignature`]
/// for a signature that is not 64 bytes or that `verify_strict` refuses.
/// Shared with `super::recovery_v2`, which verifies an Ed25519 signature
/// of the format v2 with it.
pub(super) fn verify_signature(
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), NotRestorableReason> {
    let key = recovery_key(key).map_err(|_| NotRestorableReason::WeakKey)?;
    let signature: &[u8; SIGNATURE_LENGTH] = signature
        .try_into()
        .map_err(|_| NotRestorableReason::BadSignature)?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| NotRestorableReason::BadSignature)
}

/// The eight members every restoration plan has; the caller also gives
/// [`PLAN_NEW_RECOVERY_KEY_ALGORITHM`] (see the module docs, "The plan").
const PLAN_MEMBERS: [&str; 8] = [
    PLAN_INSTANCE_ID,
    PLAN_RECOVERY_KEY_EPOCH,
    PLAN_ADMIN_ID,
    PLAN_CREDENTIAL_ID,
    PLAN_BINDING_ID,
    PLAN_PUBLIC_IDENTITY,
    PLAN_TRUST_ANCHOR_REF,
    PLAN_NEW_RECOVERY_PUBLIC_KEY,
];

/// The three members of the format v2 beside [`PLAN_MEMBERS`]: the issue
/// copies the first two from the recovery state row.
#[cfg(test)]
const PLAN_MEMBERS_V2: [&str; 3] = [
    PLAN_RECOVERY_KEY_ALGORITHM,
    PLAN_RECOVERY_PUBLIC_KEY,
    PLAN_NEW_RECOVERY_KEY_ALGORITHM,
];

/// A plan that passed [`parse_plan`].
#[derive(Debug, PartialEq, Eq)]
struct Plan<'a> {
    instance_id: &'a str,
    recovery_key_epoch: i64,
    admin_id: &'a str,
    credential_id: &'a str,
    binding_id: &'a str,
    public_identity: &'a str,
    trust_anchor_ref: &'a str,
    /// The new key, of the plan's `new_recovery_key_algorithm`.
    new_recovery_public_key: RecoveryKey,
    /// The plan's `recovery_key_algorithm` and `recovery_public_key`, when
    /// it has them (a plan as stored; the issue fills them in from the
    /// state row and refuses a plan whose values are not the row's).
    recovery_key: Option<(&'a str, &'a str)>,
}

/// The plan's instance and epoch: a string and an `i64` JSON integer.
fn plan_binding(plan: &JsonObject) -> Option<(&str, i64)> {
    let instance_id = plan.get(PLAN_INSTANCE_ID).and_then(Value::as_str)?;
    let epoch = plan.get(PLAN_RECOVERY_KEY_EPOCH).and_then(Value::as_i64)?;
    Some((instance_id, epoch))
}

/// The string member `name` of `plan`.
fn plan_text<'a>(plan: &'a JsonObject, name: &str) -> Option<&'a str> {
    plan.get(name).and_then(Value::as_str)
}

/// The value of one lowercase hexadecimal digit. Shared with
/// `super::recovery_v2`.
pub(super) fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// The algorithm of a key whose encoding has `length` bytes: 32 bytes
/// `ed25519`, 2695 `mldsa87+p384`. Only the test-only inputs infer it
/// (`docs/proposals/recovery-hybrid-key.md`, section 5, ruled 2026-12-19);
/// a production input states it.
pub(super) fn inferred_algorithm(key: &[u8]) -> Option<RecoveryKeyAlgorithm> {
    match key.len() {
        RECOVERY_PUBLIC_KEY_LENGTH => Some(RecoveryKeyAlgorithm::Ed25519),
        PAIR_PUBLIC_KEY_LENGTH => Some(RecoveryKeyAlgorithm::MlDsa87P384),
        _ => None,
    }
}

/// The algorithm of the plan's new key: its
/// [`PLAN_NEW_RECOVERY_KEY_ALGORITHM`], or, when `infer` (the test-only
/// input) and the member is absent, the one [`inferred_algorithm`] gives
/// for the key's length. `None` when neither names a known algorithm.
fn new_key_algorithm(plan: &JsonObject, infer: bool) -> Option<RecoveryKeyAlgorithm> {
    match plan.get(PLAN_NEW_RECOVERY_KEY_ALGORITHM) {
        Some(value) => value.as_str().and_then(RecoveryKeyAlgorithm::from_name),
        None if infer => plan_text(plan, PLAN_NEW_RECOVERY_PUBLIC_KEY)
            .and_then(lowercase_hex)
            .and_then(|key| inferred_algorithm(&key)),
        None => None,
    }
}

/// The checks of a restoration plan (see the module docs, "The plan" and
/// "Validation"), at the issue, the preview and step 5 of the restore:
/// the eight members of [`PLAN_MEMBERS`] and the new key's algorithm
/// ([`new_key_algorithm`], inferred only when `infer`), and, optionally,
/// the state's key as the format v2 stores it; no other member.
fn parse_plan(plan: &JsonObject, infer: bool) -> Result<Plan<'_>, RegistryError> {
    let Some((instance_id, recovery_key_epoch)) = plan_binding(plan) else {
        return Err(encode_error(
            "plan lacks a string instance_id or an integer recovery_key_epoch",
        ));
    };
    let text = |name| plan_text(plan, name);
    let (
        Some(admin_id),
        Some(credential_id),
        Some(binding_id),
        Some(public_identity),
        Some(trust_anchor_ref),
    ) = (
        text(PLAN_ADMIN_ID),
        text(PLAN_CREDENTIAL_ID),
        text(PLAN_BINDING_ID),
        text(PLAN_PUBLIC_IDENTITY),
        text(PLAN_TRUST_ANCHOR_REF),
    )
    else {
        return Err(encode_error(
            "plan lacks a string admin_id, credential_id, binding_id, public_identity or \
             trust_anchor_ref",
        ));
    };
    let Some(new_algorithm) = new_key_algorithm(plan, infer) else {
        return Err(encode_error(
            "plan new_recovery_key_algorithm is not a recovery key algorithm",
        ));
    };
    let Some(new_key) = text(PLAN_NEW_RECOVERY_PUBLIC_KEY).and_then(lowercase_hex) else {
        return Err(encode_error(
            "plan new_recovery_public_key is not lowercase hexadecimal digits",
        ));
    };
    let recovery_key = match (
        plan.get(PLAN_RECOVERY_KEY_ALGORITHM),
        plan.get(PLAN_RECOVERY_PUBLIC_KEY),
    ) {
        (None, None) => None,
        (Some(Value::String(algorithm)), Some(Value::String(key))) => {
            Some((&algorithm[..], &key[..]))
        }
        _ => {
            return Err(encode_error(
                "plan recovery_key_algorithm and recovery_public_key are not two strings",
            ));
        }
    };
    // The members read are present, so any other member makes the plan
    // longer.
    let read = PLAN_MEMBERS.len()
        + usize::from(plan.contains_key(PLAN_NEW_RECOVERY_KEY_ALGORITHM))
        + if recovery_key.is_some() { 2 } else { 0 };
    if plan.len() != read {
        return Err(encode_error(
            "plan has a member other than those of an operator restoration",
        ));
    }
    if is_reserved_actor_id(admin_id) {
        return Err(RegistryError::ReservedActorId);
    }
    if !bounded(public_identity) {
        return Err(encode_error("public identity is empty or over 2048 bytes"));
    }
    check_trust_anchor_ref(trust_anchor_ref)?;
    let Some(new_recovery_public_key) = RecoveryKey::from_bytes(new_algorithm, &new_key) else {
        return Err(encode_error(
            "plan new_recovery_public_key is not a valid key of its algorithm",
        ));
    };
    Ok(Plan {
        instance_id,
        recovery_key_epoch,
        admin_id,
        credential_id,
        binding_id,
        public_identity,
        trust_anchor_ref,
        new_recovery_public_key,
        recovery_key,
    })
}

/// The plan an issue stores and the replacement key's algorithm, before
/// any statement: for a [`ChallengeIssue`], the caller's plan with the
/// `public_identity` derived from its DER key added (a plan that has one
/// already is refused, and a key [`derive_public_identity`] refuses is its
/// encode error, as in bootstrap) and the algorithm derived with it; for
/// the test-only `IssueChallenge`, the plan as given and `ed25519`. The
/// algorithm goes to `credential_key_algorithm`, never into the plan: the
/// plan is signed (see the module docs, "The replacement key's
/// algorithm").
fn issued_plan<'a>(
    request: &sealed::IssueFields<'a>,
) -> Result<(std::borrow::Cow<'a, JsonObject>, KeyAlgorithm), RegistryError> {
    match request.credential {
        Credential::Key(der) => {
            if request.plan.contains_key(PLAN_PUBLIC_IDENTITY) {
                return Err(encode_error(
                    "plan has a public_identity; the registry derives it from the credential key",
                ));
            }
            let (public_identity, key_algorithm) = derive_public_identity(der)?;
            let mut plan = request.plan.clone();
            plan.insert(PLAN_PUBLIC_IDENTITY.into(), Value::String(public_identity));
            Ok((std::borrow::Cow::Owned(plan), key_algorithm))
        }
        #[cfg(any(test, feature = "test-support"))]
        Credential::InPlan => Ok((
            std::borrow::Cow::Borrowed(request.plan),
            KeyAlgorithm::Ed25519,
        )),
    }
}

/// The checks of an issue that run before any statement, on the plan
/// [`issued_plan`] gave: `expires_at` as an interval, and the plan.
fn validate_issue<'p>(
    request: &sealed::IssueFields<'_>,
    plan: &'p JsonObject,
) -> Result<(PgInterval, Plan<'p>), ChallengeError> {
    if request.kind != OPERATOR_RESTORATION {
        return Err(encode_error("recovery challenge kind is not operator_restoration").into());
    }
    // An Ed25519 replacement in a build without the Ed25519 switch is the
    // issue's own refusal, not a malformed plan (the proposal, section 7).
    let infer = request.credential.infers_algorithm();
    if new_key_algorithm(plan, infer) == Some(RecoveryKeyAlgorithm::Ed25519) && !ED25519_RECOVERY {
        return Err(ChallengeError::RecoveryKeyAlgorithm);
    }
    let plan = parse_plan(plan, infer)?;
    if request.ttl < MIN_CHALLENGE_TTL || request.ttl > MAX_CHALLENGE_TTL {
        return Err(encode_error("challenge TTL is not 1 second to 15 minutes").into());
    }
    audit_time(request.now)?;
    let expires_at = request
        .now
        .checked_add(request.ttl)
        .ok_or_else(|| encode_error("timestamp out of range"))?;
    Ok((since_epoch(expires_at).map_err(RegistryError::from)?, plan))
}

/// Reads the recovery state, or `None` before bootstrap. Takes no lock.
pub async fn get_recovery_state<'e>(
    executor: impl PgExecutor<'e>,
) -> Result<Option<RecoveryState>, RegistryError> {
    Ok(sqlx::query_as(READ_RECOVERY_STATE)
        .fetch_optional(executor)
        .await?)
}

/// Records a recovery challenge in `transaction`: the audit event, then the
/// operation (see the module docs), and returns `M` for the workstation.
/// `request` is a [`ChallengeIssue`]: the plan's `public_identity` is
/// derived from its DER key, never taken from the caller. Never commits or
/// rolls back the caller's transaction, only its own savepoint, which it
/// rolls back on every `Err`.
pub async fn issue_recovery_challenge<R: IssueInput>(
    transaction: &mut Transaction<'_, Postgres>,
    request: &R,
) -> Result<RecoveryChallenge, ChallengeError> {
    let request = request.issue_fields();
    let (plan, key_algorithm) = issued_plan(&request)?;
    let (expires_at, parsed) = validate_issue(&request, &plan)?;
    let mut savepoint = transaction.begin().await?;
    let issued = (&*plan, &parsed, key_algorithm);
    match issue_steps(&mut savepoint, &request, expires_at, issued).await {
        Ok(challenge) => {
            savepoint.commit().await?;
            Ok(challenge)
        }
        Err(err) => {
            // The step's error says more than a failed savepoint rollback.
            let _ = savepoint.rollback().await;
            Err(err)
        }
    }
}

/// Steps 1 to 3 of an issue, in the savepoint of
/// [`issue_recovery_challenge`]: `plan` and `key_algorithm` are what
/// [`issued_plan`] gave, `parsed` the plan's values.
async fn issue_steps(
    transaction: &mut Transaction<'_, Postgres>,
    request: &sealed::IssueFields<'_>,
    expires_at: PgInterval,
    (plan, parsed, key_algorithm): (&JsonObject, &Plan<'_>, KeyAlgorithm),
) -> Result<RecoveryChallenge, ChallengeError> {
    // Step 1: the closed recovery state, shared.
    let state: Option<RecoveryState> = sqlx::query_as(SHARE_RECOVERY_STATE)
        .fetch_optional(&mut **transaction)
        .await?;
    let Some(state) = state.filter(|state| state.bootstrap_closed) else {
        return Err(ChallengeError::NotIssuable);
    };
    if state.instance_id != parsed.instance_id
        || state.recovery_key_epoch != parsed.recovery_key_epoch
    {
        return Err(ChallengeError::NotIssuable);
    }
    // The key that signs: the stored one. An Ed25519 key in a build without
    // the Ed25519 switch signs no challenge; a stored key that fails its
    // checks (only a row written by other means) none either.
    let Some(current) = state.key() else {
        return Err(
            if state.recovery_key_algorithm == ED25519_ALGORITHM && !ED25519_RECOVERY {
                ChallengeError::RecoveryKeyAlgorithm
            } else {
                ChallengeError::NotIssuable
            },
        );
    };
    let current_hex = lowercase(current.encoding());
    // A plan that names the state's key already must name it exactly.
    if parsed.recovery_key.is_some_and(|(algorithm, key)| {
        algorithm != current.algorithm().name() || key != current_hex
    }) {
        return Err(ChallengeError::NotIssuable);
    }
    let new = &parsed.new_recovery_public_key;
    // The new key is not the current one (a restore of it could only meet
    // `RecoveryKeyUnchanged`), not a downgrade, and not in the history.
    if *new == current {
        return Err(ChallengeError::NotIssuable);
    }
    if !accepted_replacement(Some(current.algorithm()), new.algorithm()) {
        return Err(ChallengeError::RecoveryKeyAlgorithm);
    }
    if in_history(&mut **transaction, new).await? {
        return Err(ChallengeError::RecoveryKeyRetired);
    }
    // Step 1, continued: the policy row `FOR SHARE` and the replacement
    // key's algorithm against its signature algorithm policy (slice 2).
    let policy = share_signature_algorithm_policy(transaction).await?;
    let flagged = check_new_use(&policy, ISSUE_SURFACE, key_algorithm.policy_key())
        .map_err(|Refused| ChallengeError::AlgorithmRefused)?;
    // The plan of the format v2: the caller's, with the state's key and
    // both algorithms, as stored and signed.
    let mut plan = plan.clone();
    plan.insert(
        PLAN_RECOVERY_KEY_ALGORITHM.into(),
        Value::String(current.algorithm().name().into()),
    );
    plan.insert(PLAN_RECOVERY_PUBLIC_KEY.into(), Value::String(current_hex));
    plan.insert(
        PLAN_NEW_RECOVERY_KEY_ALGORITHM.into(),
        Value::String(new.algorithm().name().into()),
    );
    // `C` from exactly the values the insert binds.
    let encoded = encode_challenge_v2(
        request.operation_id,
        state.revision,
        expires_at.microseconds,
        &plan,
    )
    .map_err(|_| encode_error("plan is not a restoration plan of the format v2"))?;
    let plan = &plan;

    // Step 2: the event, before the operation that references it.
    let audit_event = append_audit_event(
        transaction,
        &NewAuditEvent {
            id: request.audit_event_id.into(),
            tenant_id: None,
            timestamp: request.now,
            actor: AuditActor::Operator(DEPLOYMENT_OPERATOR_ACTOR.into()),
            action: ISSUE_ACTION.into(),
            object_id: request.operation_id.into(),
            previous_revision: None,
            new_revision: Some(FIRST_REVISION),
            outcome: SUCCESS.into(),
        },
    )
    .await?;

    // Step 3: the operation.
    let row = sqlx::query(INSERT_CHALLENGE)
        .bind(request.operation_id)
        .bind(DEPLOYMENT_OPERATOR_ACTOR)
        .bind(request.kind)
        .bind(&encoded.request_digest()[..])
        .bind(state.revision)
        .bind(Json(plan))
        .bind(&encoded.challenge_hash()[..])
        .bind(expires_at)
        .bind(ISSUED)
        .bind(&audit_event.id)
        .bind(key_algorithm.as_str())
        .fetch_one(&mut **transaction)
        .await?;
    // A flagged key: the WARN only, no event (no credential exists yet).
    if flagged {
        warn_flagged(
            ISSUE_SURFACE,
            request.operation_id,
            key_algorithm.policy_key(),
        );
    }
    Ok(RecoveryChallenge {
        operation_id: row.try_get("id")?,
        expires_at: required_timestamp(
            &row,
            Origin::new("administrative_operation"),
            "expires_at",
        )?,
        expected_revision: row.try_get("expected_revision")?,
        challenge: encoded.message().to_vec(),
        audit_event,
    })
}

/// The challenge row step 3 of a restore checks.
struct ChallengeRow {
    id: String,
    tenant_id: Option<String>,
    actor_id: String,
    kind: String,
    request_digest: Vec<u8>,
    expected_revision: i64,
    immutable_plan: JsonObject,
    challenge_hash: Option<Vec<u8>>,
    consumed: bool,
    revoked: bool,
    outcome: String,
    /// The replacement key's algorithm as the issue recorded it, outside
    /// the plan, as stored: read as text, so that a value that is no
    /// [`KeyAlgorithm`] (its `CHECK` dropped) is refused at step 5 like a
    /// `NULL`, not a decode error.
    credential_key_algorithm: Option<String>,
    /// The stored expiry in whole microseconds, as `C` carries it; `None`
    /// for a row without one, which `0005` allows when `challenge_hash` is
    /// NULL (every approve, cancel and reject row of the second-approver
    /// flow).
    expires_at_us: Option<i64>,
}

impl FromRow<'_, PgRow> for ChallengeRow {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            actor_id: row.try_get("actor_id")?,
            kind: row.try_get("kind")?,
            request_digest: row.try_get("request_digest")?,
            expected_revision: row.try_get("expected_revision")?,
            immutable_plan: json(row, "immutable_plan")?,
            challenge_hash: row.try_get("challenge_hash")?,
            consumed: row.try_get("consumed")?,
            revoked: row.try_get("revoked")?,
            outcome: row.try_get("outcome")?,
            credential_key_algorithm: row.try_get("credential_key_algorithm")?,
            expires_at_us: row.try_get("expires_at_us")?,
        })
    }
}

/// Part of step 5, shared by the restore and the preview: the
/// replacement key's algorithm the challenge row recorded at its issue
/// (see the module docs, "The replacement key's algorithm"). `NULL`, or a
/// value that is no [`KeyAlgorithm`], is always
/// [`NotRestorableReason::KeyAlgorithm`], whatever the policy (slice 1).
fn recorded_key_algorithm(row: &ChallengeRow) -> Result<KeyAlgorithm, NotRestorableReason> {
    row.credential_key_algorithm
        .as_deref()
        .and_then(|stored| stored.parse().ok())
        .ok_or(NotRestorableReason::KeyAlgorithm)
}

/// The surface an issue names in its WARN lines.
const ISSUE_SURFACE: &str = "issue_challenge";

/// The surface a restore names in its WARN lines.
const RESTORE_SURFACE: &str = "restore";

/// The surface a preview names in its WARN lines.
const PREVIEW_SURFACE: &str = "preview";

/// The rest of step 5, shared by the restore and the preview: the recorded
/// algorithm against the row's signature algorithm policy (see the module
/// docs, "The replacement key's algorithm"; slice 2). A `refused` one is
/// [`NotRestorableReason::KeyAlgorithm`], as a `NULL` is, after a WARN on
/// `surface`; otherwise whether it is `flagged`. This catches a narrowing
/// applied by any start between the issue and the restore.
fn check_restore_algorithm(
    policy: &AlgorithmPolicy,
    surface: &'static str,
    key_algorithm: KeyAlgorithm,
) -> Result<bool, NotRestorableReason> {
    check_new_use(policy, surface, key_algorithm.policy_key())
        .map_err(|Refused| NotRestorableReason::KeyAlgorithm)
}

/// The filter of step 3: whether an operation row is a recovery
/// challenge at all, an `operator_restoration` of no tenant by
/// `deployment_operator` with a challenge hash and an expiry (`0005`
/// requires an expiry with a challenge hash; a row without one is no
/// challenge either). Shared by the restore, the preview and
/// [`read_recovery_status`], which reports any other row as
/// [`ChallengeStatus::NotFound`].
fn is_restoration_challenge(
    kind: &str,
    tenant_id: Option<&str>,
    actor_id: &str,
    has_challenge_hash: bool,
    has_expiry: bool,
) -> bool {
    has_challenge_hash
        && has_expiry
        && kind == OPERATOR_RESTORATION
        && tenant_id.is_none()
        && actor_id == DEPLOYMENT_OPERATOR_ACTOR
}

/// The checks of step 3 against the state and the challenge row, in the
/// order of the module docs; shared by the restore and the preview. Returns
/// the checked expiry, in whole microseconds.
fn check_challenge(
    state: &RecoveryState,
    row: &ChallengeRow,
    signature: &[u8],
    now: PgInterval,
) -> Result<i64, NotRestorableReason> {
    let (Some(challenge_hash), Some(expires_at_us)) =
        (row.challenge_hash.as_deref(), row.expires_at_us)
    else {
        return Err(NotRestorableReason::WrongKind);
    };
    if !is_restoration_challenge(
        &row.kind,
        row.tenant_id.as_deref(),
        &row.actor_id,
        true,
        true,
    ) {
        return Err(NotRestorableReason::WrongKind);
    }
    if row.consumed {
        return Err(NotRestorableReason::Consumed);
    }
    if row.revoked {
        return Err(NotRestorableReason::Revoked);
    }
    if row.outcome != ISSUED {
        return Err(NotRestorableReason::WrongKind);
    }
    if now.microseconds >= expires_at_us {
        return Err(NotRestorableReason::Expired);
    }
    if plan_binding(&row.immutable_plan) != Some((&state.instance_id[..], state.recovery_key_epoch))
        || row.expected_revision != state.revision
    {
        return Err(NotRestorableReason::NotBound);
    }
    // A row of the format v1 (issued before the cutover) has no v2 plan:
    // it is refused here, and the operator issues a new challenge.
    let challenge = encode_challenge_v2(
        &row.id,
        row.expected_revision,
        expires_at_us,
        &row.immutable_plan,
    )
    .map_err(|_| NotRestorableReason::NotLibraryEncoding)?;
    if row.request_digest[..] != challenge.request_digest()[..]
        || challenge_hash != &challenge.challenge_hash()[..]
    {
        return Err(NotRestorableReason::NotLibraryEncoding);
    }
    // By the STORED algorithm only, never the signature's length: the
    // stored key parsed first (`WeakKey`), then the plan's key and
    // algorithm against it (`NotBound`), then the signature
    // (`BadSignature`).
    let algorithm = RecoveryKeyAlgorithm::from_name(&state.recovery_key_algorithm)
        .ok_or(NotRestorableReason::WeakKey)?;
    verify_recovery_response_v2(algorithm, &state.recovery_public_key, &challenge, signature)?;
    Ok(expires_at_us)
}

/// Whether `new` may replace the current recovery key of `state` (the
/// restore's step 5, and the preview's): not the current key
/// ([`RestoreError::RecoveryKeyUnchanged`]); not a downgrade nor an
/// algorithm this build does not enroll, and neither the key nor a half of
/// it in the recovery key history ([`RestoreError::RecoveryKeyRefused`]).
/// The issue refused all of these already; they are checked again since
/// the binary may change between the issue and the restore.
async fn check_replacement(
    transaction: &mut Transaction<'_, Postgres>,
    state: &RecoveryState,
    new: &RecoveryKey,
) -> Result<(), RestoreError> {
    if new.algorithm().name() == state.recovery_key_algorithm
        && new.encoding() == &state.recovery_public_key[..]
    {
        return Err(RestoreError::RecoveryKeyUnchanged);
    }
    let current = RecoveryKeyAlgorithm::from_name(&state.recovery_key_algorithm);
    if !accepted_replacement(current, new.algorithm())
        || in_history(&mut **transaction, new).await?
    {
        return Err(RestoreError::RecoveryKeyRefused);
    }
    Ok(())
}

/// Whether a new key of `new` may replace a current key of `current`: a
/// pair always; an Ed25519 key only in a build with the `ed25519-recovery`
/// feature and only while the current key is Ed25519 (no downgrade; the
/// proposal, section 6).
fn accepted_replacement(current: Option<RecoveryKeyAlgorithm>, new: RecoveryKeyAlgorithm) -> bool {
    match new {
        RecoveryKeyAlgorithm::MlDsa87P384 => true,
        RecoveryKeyAlgorithm::Ed25519 => {
            ED25519_RECOVERY && current == Some(RecoveryKeyAlgorithm::Ed25519)
        }
    }
}

/// Whether `key`, or a half of it when it is a pair, is in the recovery key
/// history ([`RECOVERY_KEY_IN_HISTORY`]).
async fn in_history<'e>(
    executor: impl PgExecutor<'e>,
    key: &RecoveryKey,
) -> Result<bool, sqlx::Error> {
    let (mldsa87, p384) = match key {
        RecoveryKey::Ed25519(_) => (None, None),
        RecoveryKey::Pair(pair) => {
            let encoding = &pair.as_bytes()[..];
            (Some(&encoding[4..2596]), Some(&encoding[2598..]))
        }
    };
    sqlx::query_scalar(RECOVERY_KEY_IN_HISTORY)
        .bind(key.identity())
        .bind(mldsa87)
        .bind(p384)
        .fetch_one(executor)
        .await
}

/// Reports the recovery state, the state of [`StatusQuery::operation_id`]
/// and the credential of [`StatusQuery::public_identity`], without
/// writing (see the module docs, "Reading the state"): the barrier in a
/// savepoint rolled back at once, then `now`, then one plain statement.
/// Never commits or rolls back the caller's transaction, which must be a
/// read-write `READ COMMITTED` one; the caller rolls it back.
pub async fn read_recovery_status(
    transaction: &mut Transaction<'_, Postgres>,
    query: &StatusQuery<'_>,
    now: impl FnOnce() -> SystemTime,
) -> Result<RecoveryStatus, StatusError> {
    let settle_us = i64::try_from(query.settle.as_micros())
        .map_err(|_| encode_error("settle time out of range"))?;
    // 1. The barrier: waits for any restore holding the state, then
    // releases the shared lock with the savepoint. The wait's error says
    // more than a failed savepoint rollback.
    let mut barrier = transaction.begin().await?;
    let waited = sqlx::query(STATUS_BARRIER).execute(&mut *barrier).await;
    let released = barrier.rollback().await;
    waited?;
    released?;
    // 2. The clock, after the barrier.
    let server_us = since_epoch(now())?.microseconds;
    let server_time =
        from_micros(server_us).ok_or_else(|| encode_error("timestamp out of range"))?;
    // 3. One plain statement, no lock.
    let row = read_status_row(
        transaction,
        query.operation_id,
        query.public_identity,
        query.revoked_after,
    )
    .await?;
    let state = recovery_state_of(&row)?;
    let policy_instance_id = row.try_get("policy_instance_id")?;
    let challenge = match query.operation_id {
        None => None,
        Some(_) => Some(challenge_status(
            &row,
            state.as_ref(),
            server_us,
            settle_us,
        )?),
    };
    let enrolled = match query.public_identity {
        None => None,
        Some(_) => Some(enrollment_of(&row)?),
    };
    Ok(RecoveryStatus {
        server_time,
        state,
        policy_instance_id,
        challenge,
        enrolled,
    })
}

/// The count of the credentials the restoration `operation_id` revoked and
/// the first page of their IDs, by the predicate of [`read_recovery_status`]
/// (see the module docs, "Membership by timestamp"). For the restore's own
/// transaction, after [`restore_operator`] returned: a plain statement, no
/// barrier. [`StatusError::Inconsistent`] unless the operation is consumed.
pub async fn revoked_by_restoration(
    transaction: &mut Transaction<'_, Postgres>,
    operation_id: &str,
) -> Result<RevokedPage, StatusError> {
    let row = read_status_row(transaction, Some(operation_id), None, None).await?;
    if row.try_get::<Option<bool>, _>("consumed")? != Some(true) {
        return Err(StatusError::Inconsistent);
    }
    revoked_page_of(&row)
}

/// Runs [`READ_STATUS`], which returns exactly one row.
async fn read_status_row(
    transaction: &mut Transaction<'_, Postgres>,
    operation_id: Option<&str>,
    public_identity: Option<&str>,
    revoked_after: Option<&str>,
) -> Result<PgRow, sqlx::Error> {
    // A small constant: the conversion never saturates.
    let page_size = i64::try_from(REVOKED_IDS_PAGE_SIZE).unwrap_or(i64::MAX);
    sqlx::query(READ_STATUS)
        .bind(operation_id)
        .bind(public_identity)
        .bind(revoked_after)
        .bind(page_size)
        .bind(OPERATOR_RESTORATION)
        .fetch_one(&mut **transaction)
        .await
}

/// The `recovery_state` columns of a [`READ_STATUS`] row.
fn recovery_state_of(row: &PgRow) -> Result<Option<RecoveryState>, sqlx::Error> {
    let Some(instance_id) = row.try_get::<Option<String>, _>("state_instance_id")? else {
        return Ok(None);
    };
    Ok(Some(RecoveryState {
        instance_id,
        bootstrap_closed: row.try_get("bootstrap_closed")?,
        recovery_key_algorithm: row.try_get("recovery_key_algorithm")?,
        recovery_public_key: row.try_get("recovery_public_key")?,
        recovery_key_identity: row.try_get("recovery_key_identity")?,
        recovery_key_epoch: row.try_get("recovery_key_epoch")?,
        revision: row.try_get("state_revision")?,
    }))
}

/// The count and page columns of a [`READ_STATUS`] row of a consumed
/// operation.
fn revoked_page_of(row: &PgRow) -> Result<RevokedPage, StatusError> {
    let (Some(count), Some(ids)) = (
        row.try_get::<Option<i64>, _>("revoked_count")?,
        row.try_get::<Option<Vec<String>>, _>("revoked_page")?,
    ) else {
        return Err(StatusError::Inconsistent);
    };
    Ok(RevokedPage { count, ids })
}

/// The state of the operation of a [`READ_STATUS`] row, in the order of
/// the module docs, at `server_us`.
fn challenge_status(
    row: &PgRow,
    state: Option<&RecoveryState>,
    server_us: i64,
    settle_us: i64,
) -> Result<ChallengeStatus, StatusError> {
    if state.is_some_and(|state| !state.bootstrap_closed) {
        return Err(StatusError::Inconsistent);
    }
    if row.try_get::<Option<String>, _>("id")?.is_none() {
        return Ok(ChallengeStatus::NotFound);
    }
    let tenant_id: Option<String> = row.try_get("tenant_id")?;
    let actor_id: String = row.try_get("actor_id")?;
    let kind: String = row.try_get("kind")?;
    let has_challenge_hash: bool = row.try_get("has_challenge_hash")?;
    let expires_at_us: Option<i64> = row.try_get("expires_at_us")?;
    if !is_restoration_challenge(
        &kind,
        tenant_id.as_deref(),
        &actor_id,
        has_challenge_hash,
        expires_at_us.is_some(),
    ) {
        return Ok(ChallengeStatus::NotFound);
    }
    // A recovery challenge without a state row to bind to, whatever its
    // own state.
    let Some(state) = state else {
        return Err(StatusError::Inconsistent);
    };
    let origin = Origin::new("administrative_operation");
    let (Some(expires_us), Some(expires_at)) =
        (expires_at_us, timestamp(row, origin, "expires_at")?)
    else {
        return Err(StatusError::Inconsistent);
    };
    let outcome: String = row.try_get("outcome")?;
    let plan: JsonObject = json(row, "immutable_plan")?;
    // Consumed before revoked: `0005` lets a consumed row be revoked later.
    if row.try_get::<bool, _>("consumed")? {
        if outcome != RESTORED {
            return Err(StatusError::Inconsistent);
        }
        let (Some(admin_id), Some(credential_id), Some(binding_id), Some(restored_at)) = (
            plan_text(&plan, PLAN_ADMIN_ID),
            plan_text(&plan, PLAN_CREDENTIAL_ID),
            plan_text(&plan, PLAN_BINDING_ID),
            timestamp(row, origin, "consumed_at")?,
        ) else {
            return Err(StatusError::Inconsistent);
        };
        return Ok(ChallengeStatus::Restored {
            expires_at,
            restoration: Restoration {
                restored_at,
                admin_id: admin_id.into(),
                credential_id: credential_id.into(),
                binding_id: binding_id.into(),
                revoked: revoked_page_of(row)?,
            },
        });
    }
    if row.try_get::<bool, _>("revoked")? {
        return Ok(ChallengeStatus::Revoked { expires_at });
    }
    if outcome != ISSUED {
        return Err(StatusError::Inconsistent);
    }
    let expected_revision: i64 = row.try_get("expected_revision")?;
    if plan_binding(&plan) != Some((&state.instance_id[..], state.recovery_key_epoch))
        || expected_revision != state.revision
    {
        return Ok(ChallengeStatus::Retired { expires_at });
    }
    if server_us < expires_us {
        return Ok(ChallengeStatus::Issued { expires_at });
    }
    let settles_us = expires_us
        .checked_add(settle_us)
        .ok_or_else(|| encode_error("timestamp out of range"))?;
    if server_us < settles_us {
        let settles_at =
            from_micros(settles_us).ok_or_else(|| encode_error("timestamp out of range"))?;
        Ok(ChallengeStatus::Expiring {
            expires_at,
            settles_at,
        })
    } else {
        Ok(ChallengeStatus::Expired { expires_at })
    }
}

/// The credential columns of a [`READ_STATUS`] row.
fn enrollment_of(row: &PgRow) -> Result<Enrollment, StatusError> {
    let Some(credential_id) = row.try_get::<Option<String>, _>("enrolled_credential_id")? else {
        return Ok(Enrollment::NotFound);
    };
    let status: String = row.try_get("enrolled_status")?;
    let state = if row.try_get::<bool, _>("enrolled_revoked")? {
        EnrolledState::Revoked
    } else {
        match status.parse::<Status>() {
            Ok(Status::Enabled) => EnrolledState::Enabled,
            Ok(Status::Disabled) => EnrolledState::Disabled,
            Err(_) => return Err(StatusError::Inconsistent),
        }
    };
    let trust_anchor_ref: String = row.try_get("enrolled_trust_anchor_ref")?;
    Ok(Enrollment::Found(EnrolledCredential {
        state,
        admin_id: row.try_get("enrolled_admin_id")?,
        credential_id,
        trust_anchor_sha256: Sha256::digest(trust_anchor_ref.as_bytes()).into(),
    }))
}

/// Checks a signed response as [`restore_operator`] would, at `now`,
/// without locks or writes (see the module docs, "Restore"), and returns
/// what a restore would enroll. It grants nothing: the restore checks
/// everything again. Its statements run in a savepoint it always rolls
/// back; it never commits or rolls back the caller's transaction.
pub async fn preview_recovery_response(
    transaction: &mut Transaction<'_, Postgres>,
    response: &SignedRecoveryResponse<'_>,
    now: SystemTime,
) -> Result<RecoveryPreview, RestoreError> {
    // Before any statement: `now` as an interval.
    let now = audit_time(now)?;
    let mut savepoint = transaction.begin().await?;
    let preview = preview_steps(&mut savepoint, response, now).await;
    // Read-only: nothing to keep. The step's error says more than a failed
    // rollback.
    let rolled_back = savepoint.rollback().await;
    let preview = preview?;
    rolled_back?;
    Ok(preview)
}

/// Steps 2, 3 and 5 of a restore without locks, in the savepoint of
/// [`preview_recovery_response`].
async fn preview_steps(
    transaction: &mut Transaction<'_, Postgres>,
    response: &SignedRecoveryResponse<'_>,
    now: PgInterval,
) -> Result<RecoveryPreview, RestoreError> {
    let state: Option<RecoveryState> = sqlx::query_as(READ_RECOVERY_STATE)
        .fetch_optional(&mut **transaction)
        .await?;
    let Some(state) = state.filter(|state| state.bootstrap_closed) else {
        return Err(NotRestorableReason::NoRecoveryState.into());
    };
    let row: Option<ChallengeRow> = sqlx::query_as(READ_CHALLENGE)
        .bind(response.operation_id)
        .fetch_optional(&mut **transaction)
        .await?;
    let Some(row) = row else {
        return Err(NotRestorableReason::NotFound.into());
    };
    let expires_at_us = check_challenge(&state, &row, response.signature, now)?;
    let plan = parse_plan(&row.immutable_plan, false)?;
    check_replacement(transaction, &state, &plan.new_recovery_public_key).await?;
    let key_algorithm = recorded_key_algorithm(&row)?;
    // The policy row read as the rest, without a lock.
    let policy = get_signature_algorithm_policy(&mut **transaction).await?;
    check_restore_algorithm(&policy, PREVIEW_SURFACE, key_algorithm)?;
    let new_recovery_key_epoch = state
        .recovery_key_epoch
        .checked_add(1)
        .ok_or_else(|| encode_error("recovery key epoch out of range"))?;
    let expires_at =
        from_micros(expires_at_us).ok_or_else(|| encode_error("timestamp out of range"))?;
    Ok(RecoveryPreview {
        admin_id: plan.admin_id.into(),
        credential_id: plan.credential_id.into(),
        binding_id: plan.binding_id.into(),
        new_recovery_key_epoch,
        expires_at,
    })
}

/// The consume statement, bound to the checked row and the locked state:
/// the consumed challenge's plan, or `None` on any miss (see the module
/// docs, "Consume").
async fn consume(
    transaction: &mut Transaction<'_, Postgres>,
    state: &RecoveryState,
    row: &ChallengeRow,
    now: PgInterval,
) -> Result<Option<JsonObject>, sqlx::Error> {
    let consumed = sqlx::query(CONSUME_CHALLENGE)
        .bind(&row.id)
        .bind(now)
        .bind(&row.request_digest)
        .bind(row.expected_revision)
        .bind(&state.instance_id)
        .bind(state.recovery_key_epoch)
        .bind(&row.challenge_hash)
        .fetch_optional(&mut **transaction)
        .await?;
    consumed.map(|row| json(&row, "immutable_plan")).transpose()
}

/// Verifies the signed response against the challenge and the recovery
/// key, consumes the challenge and restores operator authority in
/// `transaction` (see the module docs for the steps). Never commits or
/// rolls back the caller's transaction, only its own savepoint, which it
/// rolls back on every `Err`, the consume included: the caller commits on
/// `Ok` and rolls back on `Err`. A restore whose replacement key's
/// algorithm the policy flags draws the ID of its
/// `admin_credential.use_flagged_algorithm` event from the production
/// generator; [`restore_operator_with_flagged_event`] takes it from the
/// caller instead.
pub async fn restore_operator(
    transaction: &mut Transaction<'_, Postgres>,
    response: &SignedRecoveryResponse<'_>,
    request: &RestoreRequest<'_>,
) -> Result<Restored, RestoreError> {
    restore_with(transaction, response, request, None).await
}

/// [`restore_operator`] with the ID of the signature algorithm policy's
/// flagged-use event (`docs/proposals/signature-algorithm-policy.md`,
/// section 4; slice 2): a restore whose replacement key's algorithm the
/// policy flags appends `admin_credential.use_flagged_algorithm` last,
/// after its two events, with `flagged_event_id`. It exists so a caller
/// (the local socket, which draws the ID with the restore's others, and
/// tests) names that event; the entry point above draws one itself.
pub async fn restore_operator_with_flagged_event(
    transaction: &mut Transaction<'_, Postgres>,
    response: &SignedRecoveryResponse<'_>,
    request: &RestoreRequest<'_>,
    flagged_event_id: &str,
) -> Result<Restored, RestoreError> {
    restore_with(transaction, response, request, Some(flagged_event_id)).await
}

/// [`restore_operator`] with an optional flagged-use event ID.
async fn restore_with(
    transaction: &mut Transaction<'_, Postgres>,
    response: &SignedRecoveryResponse<'_>,
    request: &RestoreRequest<'_>,
    flagged_event_id: Option<&str>,
) -> Result<Restored, RestoreError> {
    // Before any statement: `now` as an interval.
    let now = audit_time(request.now)?;
    let mut savepoint = transaction.begin().await?;
    let restore = (request, flagged_event_id);
    match restore_steps(&mut savepoint, response, restore, now).await {
        Ok(restored) => {
            savepoint.commit().await?;
            Ok(restored)
        }
        Err(err) => {
            // The step's error says more than a failed savepoint rollback.
            let _ = savepoint.rollback().await;
            Err(err)
        }
    }
}

/// Steps 0 to 10 of a restore, in the savepoint of [`restore_operator`].
async fn restore_steps(
    transaction: &mut Transaction<'_, Postgres>,
    response: &SignedRecoveryResponse<'_>,
    (request, flagged_event_id): (&RestoreRequest<'_>, Option<&str>),
    now: PgInterval,
) -> Result<Restored, RestoreError> {
    // Step 0: READ COMMITTED only.
    let isolation: String = sqlx::query_scalar(TRANSACTION_ISOLATION)
        .fetch_one(&mut **transaction)
        .await?;
    if isolation != READ_COMMITTED {
        return Err(RestoreError::UnsupportedIsolation);
    }
    // Step 1: every unrevoked credential, in key order.
    sqlx::query(LOCK_CREDENTIALS)
        .execute(&mut **transaction)
        .await?;
    // Step 2: the closed recovery state.
    let state: Option<RecoveryState> = sqlx::query_as(LOCK_RECOVERY_STATE)
        .fetch_optional(&mut **transaction)
        .await?;
    let Some(state) = state.filter(|state| state.bootstrap_closed) else {
        return Err(NotRestorableReason::NoRecoveryState.into());
    };
    // Step 3: the challenge row, locked, and the signature over it.
    let row: Option<ChallengeRow> = sqlx::query_as(LOCK_CHALLENGE)
        .bind(response.operation_id)
        .fetch_optional(&mut **transaction)
        .await?;
    let Some(row) = row else {
        return Err(NotRestorableReason::NotFound.into());
    };
    check_challenge(&state, &row, response.signature, now)?;
    // Step 4: consume it, bound to the row's own values.
    let Some(consumed_plan) = consume(transaction, &state, &row, now).await? else {
        return Err(NotRestorableReason::Consumed.into());
    };
    // Step 5: the replacement the signer approved; the used key is retired,
    // and the replacement is still acceptable; the replacement key's
    // algorithm, from the locked row, outside the plan.
    let plan = parse_plan(&consumed_plan, false)?;
    check_replacement(transaction, &state, &plan.new_recovery_public_key).await?;
    let key_algorithm = recorded_key_algorithm(&row)?;
    // The policy row `FOR SHARE`, after the operation row (slice 2).
    let policy = share_signature_algorithm_policy(transaction).await?;
    let flagged = check_restore_algorithm(&policy, RESTORE_SURFACE, key_algorithm)?;

    // Step 6: revoke every unrevoked credential, before the new one exists.
    let mut revoked_credential_ids: Vec<String> = sqlx::query_scalar(REVOKE_ALL_CREDENTIALS)
        .bind(now)
        .fetch_all(&mut **transaction)
        .await?;
    revoked_credential_ids.sort_unstable();

    // Step 7: the replacement security_admin, as bootstrap enrolls one.
    let identity = create_admin_identity(
        &mut **transaction,
        &NewAdminIdentity {
            id: plan.admin_id.into(),
            status: Status::Enabled,
            created_at: request.now,
        },
    )
    .await?;
    // The plan's identity as signed: the issue derived it from the
    // replacement's DER key and wrote it into the plan; no key is here. Its
    // algorithm is the one the issue recorded on the row.
    let credential = insert_admin_credential(
        &mut **transaction,
        &NewAdminCredential {
            id: plan.credential_id.into(),
            admin_id: identity.id.clone(),
            public_identity: plan.public_identity.into(),
            trust_anchor_ref: plan.trust_anchor_ref.into(),
            status: Status::Enabled,
        },
        key_algorithm,
    )
    .await?;
    let binding = create_admin_role_binding(
        &mut **transaction,
        &NewAdminRoleBinding {
            id: plan.binding_id.into(),
            admin_id: identity.id.clone(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await?;

    // Step 8: rotate the recovery key, then the new key's history row (the
    // state first, as bootstrap; the foreign key is checked at commit).
    let new_key = &plan.new_recovery_public_key;
    let rotated = sqlx::query(ROTATE_RECOVERY_KEY)
        .bind(&state.instance_id)
        .bind(new_key.encoding())
        .bind(state.recovery_key_epoch)
        .bind(new_key.algorithm().name())
        .fetch_optional(&mut **transaction)
        .await?;
    let Some(rotated) = rotated else {
        return Err(NotRestorableReason::NotBound.into());
    };
    let recovery_key_epoch: i64 = rotated.try_get("recovery_key_epoch")?;
    let recovery_state_revision: i64 = rotated.try_get("revision")?;
    sqlx::query(INSERT_RECOVERY_KEY_HISTORY)
        .bind(recovery_key_epoch)
        .bind(new_key.algorithm().name())
        .bind(new_key.encoding())
        .execute(&mut **transaction)
        .await?;

    // Step 9: the operation's outcome.
    sqlx::query(MARK_RESTORED)
        .bind(&row.id)
        .bind(RESTORED)
        .fetch_one(&mut **transaction)
        .await?;

    // Step 10, last: the events, by the key that signed.
    let actor = AuditActor::Operator(recovery_key_actor(state.recovery_key_epoch));
    let audit_event = append_audit_event(
        transaction,
        &NewAuditEvent {
            id: request.audit_event_id.into(),
            tenant_id: None,
            timestamp: request.now,
            actor: actor.clone(),
            action: RESTORE_ACTION.into(),
            object_id: identity.id.clone(),
            previous_revision: None,
            new_revision: None,
            outcome: SUCCESS.into(),
        },
    )
    .await?;
    let rotation_audit_event = append_audit_event(
        transaction,
        &NewAuditEvent {
            id: request.rotation_audit_event_id.into(),
            tenant_id: None,
            timestamp: request.now,
            actor,
            action: ROTATE_ACTION.into(),
            object_id: state.instance_id,
            previous_revision: Some(state.revision),
            new_revision: Some(recovery_state_revision),
            outcome: SUCCESS.into(),
        },
    )
    .await?;
    // Last, a flagged key's `admin_credential.use_flagged_algorithm` event,
    // by the same key (`docs/proposals/signature-algorithm-policy.md`,
    // section 4), and its WARN.
    // Without an injected ID ([`restore_operator`]), one from the
    // production generator.
    let flagged_audit_event = if flagged {
        let event_id = flagged_use_id(flagged_event_id).map_err(|_| {
            encode_error("the ID generator gave no ID for the use_flagged_algorithm event")
        })?;
        warn_flagged(RESTORE_SURFACE, &credential.id, key_algorithm.policy_key());
        let event = append_audit_event(
            transaction,
            &NewAuditEvent {
                id: event_id,
                tenant_id: None,
                timestamp: request.now,
                actor: AuditActor::Operator(recovery_key_actor(state.recovery_key_epoch)),
                action: ADMIN_CREDENTIAL_FLAGGED.into(),
                object_id: credential.id.clone(),
                previous_revision: None,
                new_revision: None,
                outcome: SUCCESS.into(),
            },
        )
        .await?;
        Some(event)
    } else {
        None
    };

    Ok(Restored {
        admin_id: identity.id,
        credential_id: credential.id,
        binding_id: binding.id,
        revoked_credential_ids,
        recovery_key_epoch,
        recovery_state_revision,
        audit_event,
        rotation_audit_event,
        flagged_audit_event,
    })
}

// With the Ed25519 switch only: the plans here name Ed25519 keys; the
// build without it has its own test (`tests/ed25519_recovery_off.rs`).
#[cfg(all(test, feature = "ed25519-recovery"))]
mod tests {
    use std::{error::Error as _, time::UNIX_EPOCH};

    use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
    use serde_json::json;

    use super::super::PAIR_ALGORITHM;
    use super::*;

    /// RFC 8032 section 7.1, test 1: the secret key, the public key and the
    /// signature of the empty message.
    const RFC_SECRET: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const RFC_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RFC_SIGNATURE: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    /// The eight small-order points, canonically encoded.
    const SMALL_ORDER: [&str; 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];

    /// Non-canonical encodings that the crate's decoding accepts: the
    /// identity as `y = p + 1`, the order-4 point `y = 0` as `y = p`, the
    /// identity with the sign bit of a zero `x`, and a point of large order
    /// as `y = p + 3`.
    const NON_CANONICAL: [&str; 4] = [
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    /// 32 bytes that decode to no point.
    const UNDECODABLE: [[u8; 32]; 2] = [[7; 32], [0xa3; 32]];

    fn bytes<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), 2 * N, "{hex}");
        let mut out = [0; N];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap();
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_790_000_000)
    }

    fn plan(value: serde_json::Value) -> JsonObject {
        match value {
            Value::Object(map) => map,
            other => panic!("not an object: {other}"),
        }
    }

    /// `value` with the replacement of [`good_plan`] added where absent.
    fn full(value: serde_json::Value) -> JsonObject {
        let mut plan = plan(value);
        for (name, member) in [
            (PLAN_ADMIN_ID, "adm_new"),
            (PLAN_CREDENTIAL_ID, "crd_new"),
            (PLAN_BINDING_ID, "rb_new"),
            (PLAN_PUBLIC_IDENTITY, "spki-sha256:new"),
            (PLAN_TRUST_ANCHOR_REF, "deployment/operator-ca"),
            (PLAN_NEW_RECOVERY_KEY_ALGORITHM, ED25519_ALGORITHM),
            (PLAN_NEW_RECOVERY_PUBLIC_KEY, RFC_PUBLIC),
        ] {
            plan.entry(name).or_insert_with(|| json!(member));
        }
        plan
    }

    fn good_plan() -> JsonObject {
        full(json!({
            "instance_id": "01936f4e-8a2b-7c3d-9e4f-0123456789ab",
            "recovery_key_epoch": 1,
        }))
    }

    /// An input whose plan carries its identity string, as the test-only
    /// `IssueChallenge` gives it, without the feature.
    fn issue(plan: &JsonObject) -> sealed::IssueFields<'_> {
        sealed::IssueFields {
            operation_id: "op_1",
            kind: OPERATOR_RESTORATION,
            plan,
            credential: Credential::InPlan,
            ttl: DEFAULT_CHALLENGE_TTL,
            now: now(),
            audit_event_id: "aud_1",
        }
    }

    /// The checks before any statement, on the plan [`issued_plan`] gives;
    /// a refusal other than a store error panics.
    fn validate_issue<'a>(
        request: &sealed::IssueFields<'a>,
    ) -> Result<(PgInterval, Plan<'a>), RegistryError> {
        let result = match issued_plan(request)? {
            (std::borrow::Cow::Borrowed(plan), _) => super::validate_issue(request, plan),
            (std::borrow::Cow::Owned(_), _) => panic!("a plan of a DER key: use issued_plan"),
        };
        result.map_err(|err| match err {
            ChallengeError::Store(err) => err,
            other => panic!("not a store error: {other:?}"),
        })
    }

    /// An Ed25519 key of the plan, as [`parse_plan`] reads it.
    fn ed25519(hex: &str) -> RecoveryKey {
        RecoveryKey::from_bytes(RecoveryKeyAlgorithm::Ed25519, &bytes::<32>(hex)).unwrap()
    }

    #[track_caller]
    fn encode<T: fmt::Debug>(result: Result<T, RegistryError>) -> String {
        match result {
            Err(RegistryError::Other(sqlx::Error::Encode(err))) => err.to_string(),
            other => panic!("expected an encode error: {other:?}"),
        }
    }

    #[test]
    fn the_ttl_defaults_to_five_minutes_and_is_one_second_to_fifteen_minutes() {
        assert_eq!(DEFAULT_CHALLENGE_TTL, Duration::from_secs(300));
        assert_eq!(MAX_CHALLENGE_TTL, Duration::from_secs(900));
        assert_eq!(MIN_CHALLENGE_TTL, Duration::from_secs(1));
        let plan = good_plan();
        for ttl in [
            MIN_CHALLENGE_TTL,
            MIN_CHALLENGE_TTL + Duration::from_nanos(1),
            DEFAULT_CHALLENGE_TTL,
            MAX_CHALLENGE_TTL,
        ] {
            let mut request = issue(&plan);
            request.ttl = ttl;
            let (expires_at, _) = validate_issue(&request).unwrap();
            assert_eq!(
                expires_at.microseconds,
                since_epoch(now() + ttl).unwrap().microseconds,
                "{ttl:?}"
            );
        }
        for ttl in [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_micros(1),
            MIN_CHALLENGE_TTL - Duration::from_nanos(1),
            MAX_CHALLENGE_TTL + Duration::from_nanos(1),
            MAX_CHALLENGE_TTL + Duration::from_secs(1),
            Duration::MAX,
        ] {
            let mut request = issue(&plan);
            request.ttl = ttl;
            assert_eq!(
                encode(validate_issue(&request)),
                "challenge TTL is not 1 second to 15 minutes",
                "{ttl:?}"
            );
        }
    }

    #[test]
    fn only_operator_restoration_is_issued() {
        let plan = good_plan();
        assert_eq!(OPERATOR_RESTORATION, "operator_restoration");
        for kind in [
            "",
            "approve",
            "Operator_restoration",
            "operator_restoration ",
            "provider_transition",
        ] {
            let mut request = issue(&plan);
            request.kind = kind;
            assert_eq!(
                encode(validate_issue(&request)),
                "recovery challenge kind is not operator_restoration",
                "{kind:?}"
            );
        }
    }

    #[test]
    fn the_plan_carries_a_string_instance_and_an_integer_epoch() {
        for (value, binding) in [
            (
                json!({"instance_id": "inst", "recovery_key_epoch": 1}),
                ("inst", 1),
            ),
            (json!({"instance_id": "", "recovery_key_epoch": 7}), ("", 7)),
            // Not this function's to refuse: the transaction compares them.
            (
                json!({"instance_id": "inst", "recovery_key_epoch": -1}),
                ("inst", -1),
            ),
            (
                json!({"instance_id": "inst", "recovery_key_epoch": i64::MAX}),
                ("inst", i64::MAX),
            ),
        ] {
            let plan = full(value);
            let (_, parsed) = validate_issue(&issue(&plan)).unwrap();
            assert_eq!((parsed.instance_id, parsed.recovery_key_epoch), binding);
        }
        for value in [
            json!({}),
            json!({"recovery_key_epoch": 1}),
            json!({"instance_id": "inst"}),
            json!({"instance_id": "inst", "recovery_key_epoch": "1"}),
            json!({"instance_id": "inst", "recovery_key_epoch": 1.0}),
            json!({"instance_id": "inst", "recovery_key_epoch": 1.5}),
            json!({"instance_id": "inst", "recovery_key_epoch": null}),
            json!({"instance_id": "inst", "recovery_key_epoch": u64::MAX}),
            json!({"instance_id": "inst", "recovery_key_epoch": [1]}),
            json!({"instance_id": 1, "recovery_key_epoch": 1}),
            json!({"instance_id": null, "recovery_key_epoch": 1}),
            json!({"instance_id": ["inst"], "recovery_key_epoch": 1}),
            json!({"Instance_id": "inst", "recovery_key_epoch": 1}),
        ] {
            let plan = full(value.clone());
            assert_eq!(
                encode(validate_issue(&issue(&plan))),
                "plan lacks a string instance_id or an integer recovery_key_epoch",
                "{value}"
            );
        }
    }

    /// Each replacement member must be a string, and the key 64 lowercase
    /// hexadecimal digits.
    #[test]
    fn the_plan_carries_the_replacement() {
        assert_eq!(
            PLAN_MEMBERS,
            [
                "instance_id",
                "recovery_key_epoch",
                "admin_id",
                "credential_id",
                "binding_id",
                "public_identity",
                "trust_anchor_ref",
                "new_recovery_public_key",
            ]
        );
        let message = "plan lacks a string admin_id, credential_id, binding_id, public_identity \
                       or trust_anchor_ref";
        for name in [
            PLAN_ADMIN_ID,
            PLAN_CREDENTIAL_ID,
            PLAN_BINDING_ID,
            PLAN_PUBLIC_IDENTITY,
            PLAN_TRUST_ANCHOR_REF,
        ] {
            for bad in [None, Some(json!(1)), Some(json!(null)), Some(json!(["x"]))] {
                let mut plan = good_plan();
                match bad.clone() {
                    None => plan.remove(name),
                    Some(value) => plan.insert(name.into(), value),
                };
                assert_eq!(
                    encode(validate_issue(&issue(&plan))),
                    message,
                    "{name} {bad:?}"
                );
            }
        }
        // The IDs may be any string, the empty one included: the inserts
        // refuse what the database refuses.
        for name in [PLAN_CREDENTIAL_ID, PLAN_BINDING_ID] {
            let mut plan = good_plan();
            plan.insert(name.into(), json!(""));
            assert!(validate_issue(&issue(&plan)).is_ok(), "{name}");
        }
        let message = "plan new_recovery_public_key is not lowercase hexadecimal digits";
        for bad in [
            None,
            Some(json!(1)),
            Some(json!(null)),
            Some(json!(&RFC_PUBLIC[1..])),
            Some(json!(RFC_PUBLIC.to_uppercase())),
            Some(json!(format!("{}g0", &RFC_PUBLIC[..62]))),
            Some(json!(format!("{} 0", &RFC_PUBLIC[..62]))),
            Some(json!(format!("0x{}", &RFC_PUBLIC[..62]))),
            Some(json!([RFC_PUBLIC])),
        ] {
            let mut plan = good_plan();
            match bad.clone() {
                None => plan.remove(PLAN_NEW_RECOVERY_PUBLIC_KEY),
                Some(value) => plan.insert(PLAN_NEW_RECOVERY_PUBLIC_KEY.into(), value),
            };
            assert_eq!(encode(validate_issue(&issue(&plan))), message, "{bad:?}");
        }
        // Hexadecimal, but not a key of the stated algorithm.
        let message = "plan new_recovery_public_key is not a valid key of its algorithm";
        for bad in [
            String::new(),
            RFC_PUBLIC[2..].to_owned(),
            format!("{RFC_PUBLIC}00"),
            "11".repeat(PAIR_PUBLIC_KEY_LENGTH),
        ] {
            let mut plan = good_plan();
            plan.insert(PLAN_NEW_RECOVERY_PUBLIC_KEY.into(), json!(bad));
            assert_eq!(encode(validate_issue(&issue(&plan))), message, "{bad}");
        }
        // The algorithm: a known name, exactly; a 32-byte key is no pair.
        for bad in [
            json!("Ed25519"),
            json!("ed25519 "),
            json!("mldsa87"),
            json!(""),
            json!(1),
            json!(null),
        ] {
            let mut plan = good_plan();
            plan.insert(PLAN_NEW_RECOVERY_KEY_ALGORITHM.into(), bad.clone());
            assert_eq!(
                encode(validate_issue(&issue(&plan))),
                "plan new_recovery_key_algorithm is not a recovery key algorithm",
                "{bad}"
            );
        }
        let mut plan = good_plan();
        plan.insert(
            PLAN_NEW_RECOVERY_KEY_ALGORITHM.into(),
            json!(PAIR_ALGORITHM),
        );
        assert_eq!(encode(validate_issue(&issue(&plan))), message);
        assert_eq!(
            lowercase_hex("0123456789abcdef".repeat(4).as_str()),
            Some(bytes::<32>("0123456789abcdef".repeat(4).as_str()).to_vec())
        );
        let plan = good_plan();
        let (_, parsed) = validate_issue(&issue(&plan)).unwrap();
        assert_eq!(
            parsed,
            Plan {
                instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab",
                recovery_key_epoch: 1,
                admin_id: "adm_new",
                credential_id: "crd_new",
                binding_id: "rb_new",
                public_identity: "spki-sha256:new",
                trust_anchor_ref: "deployment/operator-ca",
                new_recovery_public_key: ed25519(RFC_PUBLIC),
                recovery_key: None,
            }
        );
    }

    /// The new key's algorithm is stated by a production input, and
    /// inferred from the key's length only by the test-only input when the
    /// plan does not state it (section 5 of
    /// `docs/proposals/recovery-hybrid-key.md`).
    #[test]
    fn only_the_test_only_input_infers_the_new_keys_algorithm() {
        let mut plan = good_plan();
        plan.remove(PLAN_NEW_RECOVERY_KEY_ALGORITHM);
        let (_, parsed) = validate_issue(&issue(&plan)).unwrap();
        assert_eq!(parsed.new_recovery_public_key, ed25519(RFC_PUBLIC));
        assert_eq!(
            inferred_algorithm(&[0; 32]),
            Some(RecoveryKeyAlgorithm::Ed25519)
        );
        assert_eq!(
            inferred_algorithm(&[0; PAIR_PUBLIC_KEY_LENGTH]),
            Some(RecoveryKeyAlgorithm::MlDsa87P384)
        );
        for length in [0, 31, 33, PAIR_PUBLIC_KEY_LENGTH - 1] {
            assert_eq!(inferred_algorithm(&vec![0; length]), None, "{length}");
        }
        // A length of no algorithm: nothing to infer.
        plan.insert(PLAN_NEW_RECOVERY_PUBLIC_KEY.into(), json!("11".repeat(33)));
        assert_eq!(
            encode(validate_issue(&issue(&plan))),
            "plan new_recovery_key_algorithm is not a recovery key algorithm"
        );
        // A production input (a DER key) never infers it.
        let mut stated = good_plan();
        stated.remove(PLAN_PUBLIC_IDENTITY);
        let mut unstated = stated.clone();
        unstated.remove(PLAN_NEW_RECOVERY_KEY_ALGORITHM);
        let spki = [
            &[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ][..],
            &bytes::<32>(RFC_PUBLIC),
        ]
        .concat();
        let checked = |plan: &JsonObject| {
            let request = sealed::IssueFields {
                credential: Credential::Key(&spki),
                ..issue(plan)
            };
            let (full, _) = issued_plan(&request).unwrap();
            super::validate_issue(&request, &full).map(drop)
        };
        assert_eq!(checked(&stated).ok(), Some(()));
        match checked(&unstated) {
            Err(ChallengeError::Store(RegistryError::Other(sqlx::Error::Encode(err)))) => {
                assert_eq!(
                    err.to_string(),
                    "plan new_recovery_key_algorithm is not a recovery key algorithm"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    /// A plan as stored carries the current key too, as two strings, both
    /// or neither; the issue compares them with the state row's.
    #[test]
    fn the_plan_may_carry_the_current_key_as_two_strings() {
        let mut plan = good_plan();
        plan.insert(PLAN_RECOVERY_KEY_ALGORITHM.into(), json!(ED25519_ALGORITHM));
        plan.insert(PLAN_RECOVERY_PUBLIC_KEY.into(), json!(hex(&[0x11; 32])));
        assert_eq!(plan.len(), PLAN_MEMBERS.len() + PLAN_MEMBERS_V2.len());
        let expected = hex(&[0x11; 32]);
        let (_, parsed) = validate_issue(&issue(&plan)).unwrap();
        assert_eq!(
            parsed.recovery_key,
            Some((ED25519_ALGORITHM, expected.as_str()))
        );
        for (algorithm, key) in [
            (Some(json!(ED25519_ALGORITHM)), None),
            (None, Some(json!(expected))),
            (Some(json!(1)), Some(json!(expected))),
            (Some(json!(ED25519_ALGORITHM)), Some(json!(null))),
        ] {
            let mut plan = good_plan();
            if let Some(algorithm) = algorithm.clone() {
                plan.insert(PLAN_RECOVERY_KEY_ALGORITHM.into(), algorithm);
            }
            if let Some(key) = key.clone() {
                plan.insert(PLAN_RECOVERY_PUBLIC_KEY.into(), key);
            }
            assert_eq!(
                encode(validate_issue(&issue(&plan))),
                "plan recovery_key_algorithm and recovery_public_key are not two strings",
                "{algorithm:?} {key:?}"
            );
        }
    }

    /// Step 3's order with the stored algorithm: the stored key is parsed
    /// (`WeakKey`) before the plan's key is compared with it (`NotBound`),
    /// so a stored key no algorithm reads is `WeakKey` even when the plan
    /// names another key (the lead's ruling for PR 2, 2026-12-27).
    #[test]
    fn a_stored_key_is_parsed_before_the_plans_key_is_compared() {
        let signer = SigningKey::from_bytes(&bytes(RFC_SECRET));
        let mut plan = good_plan();
        plan.insert(PLAN_RECOVERY_KEY_ALGORITHM.into(), json!(ED25519_ALGORITHM));
        plan.insert(PLAN_RECOVERY_PUBLIC_KEY.into(), json!(RFC_PUBLIC));
        plan.insert(PLAN_NEW_RECOVERY_PUBLIC_KEY.into(), json!(hex(&[0x11; 32])));
        let expires = 1_790_000_300_000_000;
        let challenge = encode_challenge_v2("op_1", 1, expires, &plan).unwrap();
        let row = ChallengeRow {
            id: "op_1".into(),
            tenant_id: None,
            actor_id: DEPLOYMENT_OPERATOR_ACTOR.into(),
            kind: OPERATOR_RESTORATION.into(),
            request_digest: challenge.request_digest().to_vec(),
            expected_revision: 1,
            immutable_plan: plan,
            challenge_hash: Some(challenge.challenge_hash().to_vec()),
            consumed: false,
            revoked: false,
            outcome: ISSUED.into(),
            credential_key_algorithm: Some("ed25519".into()),
            expires_at_us: Some(expires),
        };
        let state = |algorithm: &str, key: &[u8]| RecoveryState {
            instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab".into(),
            bootstrap_closed: true,
            recovery_key_algorithm: algorithm.into(),
            recovery_public_key: key.to_vec(),
            recovery_key_identity: String::new(),
            recovery_key_epoch: 1,
            revision: 1,
        };
        let signature = signer.sign(challenge.message()).to_bytes();
        let now = since_epoch(now()).unwrap();
        let check = |state: &RecoveryState| check_challenge(state, &row, &signature, now);
        assert_eq!(
            check(&state(ED25519_ALGORITHM, &bytes::<32>(RFC_PUBLIC))),
            Ok(expires)
        );
        // Another stored key than the plan's: `NotBound`.
        assert_eq!(
            check(&state(ED25519_ALGORITHM, &[0x11; 32])),
            Err(NotRestorableReason::NotBound)
        );
        // A stored key its algorithm does not read, or an algorithm that is
        // none: `WeakKey`, though the plan's key is another one too.
        for (algorithm, key) in [
            (ED25519_ALGORITHM, bytes::<32>(SMALL_ORDER[0]).to_vec()),
            (ED25519_ALGORITHM, vec![0x11; 31]),
            (PAIR_ALGORITHM, bytes::<32>(RFC_PUBLIC).to_vec()),
            ("ed448", bytes::<32>(RFC_PUBLIC).to_vec()),
        ] {
            assert_eq!(
                check(&state(algorithm, &key)),
                Err(NotRestorableReason::WeakKey),
                "{algorithm}"
            );
        }
    }

    /// The plan is closed to its members, and what a restore would refuse
    /// is refused at the issue (provisional lead pick, 2026-11-24).
    #[test]
    fn the_plan_is_closed_and_checked_as_a_restore_checks_it() {
        assert_eq!(good_plan().len(), 9);
        for (name, value) in [
            ("operation", json!("restore")),
            ("nonce", json!("n")),
            ("Instance_id", json!("inst")),
            ("", json!(null)),
            ("x", json!(1.5)),
            ("y", json!(u64::MAX)),
        ] {
            let mut plan = good_plan();
            plan.insert(name.into(), value);
            assert_eq!(
                encode(validate_issue(&issue(&plan))),
                "plan has a member other than those of an operator restoration",
                "{name}"
            );
        }
        for id in [DEPLOYMENT_OPERATOR_ACTOR, "recovery_key:", "recovery_key:1"] {
            let mut plan = good_plan();
            plan.insert(PLAN_ADMIN_ID.into(), json!(id));
            assert!(
                matches!(
                    validate_issue(&issue(&plan)),
                    Err(RegistryError::ReservedActorId)
                ),
                "{id}"
            );
        }
        let long = "k".repeat(2049);
        let longest = "k".repeat(2048);
        for (name, message) in [
            (
                PLAN_PUBLIC_IDENTITY,
                "public identity is empty or over 2048 bytes",
            ),
            (
                PLAN_TRUST_ANCHOR_REF,
                super::super::operator::TRUST_ANCHOR_REF_REFUSED,
            ),
        ] {
            for bad in ["", &long[..]] {
                let mut plan = good_plan();
                plan.insert(name.into(), json!(bad));
                assert_eq!(encode(validate_issue(&issue(&plan))), message, "{name}");
            }
            let mut plan = good_plan();
            plan.insert(name.into(), json!(longest));
            assert!(validate_issue(&issue(&plan)).is_ok(), "{name}");
        }
        // The trust anchor's characters: the shared validator's, so a space
        // or a control character is refused at the issue, and a Unicode
        // space other than those passes, as the database's check does. The
        // identity string is bounded only.
        for bad in ["operator ca", "ca\t", "ca\u{85}"] {
            let mut plan = good_plan();
            plan.insert(PLAN_TRUST_ANCHOR_REF.into(), json!(bad));
            assert_eq!(
                encode(validate_issue(&issue(&plan))),
                super::super::operator::TRUST_ANCHOR_REF_REFUSED,
                "{bad:?}"
            );
            let mut plan = good_plan();
            plan.insert(PLAN_PUBLIC_IDENTITY.into(), json!(bad));
            assert!(validate_issue(&issue(&plan)).is_ok(), "{bad:?}");
        }
        let mut plan = good_plan();
        plan.insert(PLAN_TRUST_ANCHOR_REF.into(), json!("ca\u{a0}\u{2028}"));
        assert!(validate_issue(&issue(&plan)).is_ok());
        // The new key: the checks of "Keys", one message.
        let refused = SMALL_ORDER
            .iter()
            .chain(NON_CANONICAL.iter())
            .map(|key| key.to_string())
            .chain(UNDECODABLE.iter().map(|key| hex(key)));
        for key in refused {
            let mut plan = good_plan();
            plan.insert(PLAN_NEW_RECOVERY_PUBLIC_KEY.into(), json!(key));
            assert_eq!(
                encode(validate_issue(&issue(&plan))),
                "plan new_recovery_public_key is not a valid key of its algorithm",
                "{key}"
            );
        }
    }

    /// A DER input's plan is the caller's eight members and the identity
    /// derived from the key; a plan with an identity of its own is refused,
    /// and so is a key the derivation refuses, with its typed error, before
    /// the other checks.
    #[test]
    fn a_der_key_gives_the_plan_its_derived_identity() {
        const ED25519_SPKI_PREFIX: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let spki = [&ED25519_SPKI_PREFIX[..], &bytes::<32>(RFC_PUBLIC)].concat();
        let derived = crate::identity::canonical_public_identity(&spki).unwrap();
        let mut seven = good_plan();
        seven.remove(PLAN_PUBLIC_IDENTITY);
        fn with_key<'a>(plan: &'a JsonObject, der: &'a [u8]) -> sealed::IssueFields<'a> {
            sealed::IssueFields {
                credential: Credential::Key(der),
                ..issue(plan)
            }
        }

        let request = with_key(&seven, &spki[..]);
        let (plan, key_algorithm) = issued_plan(&request).unwrap();
        let mut expected = good_plan();
        expected.insert(PLAN_PUBLIC_IDENTITY.into(), json!(derived));
        assert_eq!(*plan, expected);
        // The algorithm goes to the row, never into the signed plan.
        assert_eq!(key_algorithm, KeyAlgorithm::Ed25519);
        assert_eq!(plan.len(), PLAN_MEMBERS.len() + 1);
        let (_, parsed) = super::validate_issue(&request, &plan).unwrap();
        assert_eq!(parsed.public_identity, derived);
        // A P-256 key (RFC 6979 A.2.5) records `p256`.
        let p256 = [
            &[
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
            ][..],
            &bytes::<64>(
                "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
                 7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
            ),
        ]
        .concat();
        let (plan, key_algorithm) = issued_plan(&with_key(&seven, &p256)).unwrap();
        assert_eq!(key_algorithm, KeyAlgorithm::P256);
        assert_eq!(
            plan.get(PLAN_PUBLIC_IDENTITY),
            Some(&json!(
                crate::identity::canonical_public_identity(&p256).unwrap()
            ))
        );
        // An identity string has no key: the test-only input records
        // `ed25519`.
        assert_eq!(
            issued_plan(&issue(&expected)).unwrap().1,
            KeyAlgorithm::Ed25519
        );

        let refused = "plan has a public_identity; the registry derives it from the credential key";
        for identity in [json!(derived), json!("spki-sha256:new"), json!(null)] {
            let mut eight = seven.clone();
            eight.insert(PLAN_PUBLIC_IDENTITY.into(), identity.clone());
            let request = with_key(&eight, &spki);
            assert_eq!(encode(issued_plan(&request)), refused, "{identity}");
        }
        for (der, expected) in [
            (&[][..], crate::identity::IdentityError::Empty),
            (&spki[..43], crate::identity::IdentityError::Truncated),
        ] {
            // The kind is wrong too: the key is refused first.
            let mut request = with_key(&seven, der);
            request.kind = "approve";
            match issued_plan(&request) {
                Err(RegistryError::Other(sqlx::Error::Encode(err))) => {
                    assert_eq!(
                        err.downcast_ref::<crate::identity::IdentityError>(),
                        Some(&expected)
                    );
                }
                other => panic!("{der:?}: {other:?}"),
            }
        }
    }

    /// The key checks of "Keys", at every enrollment point and at verify:
    /// small order, non-canonical and undecodable keys are refused, each
    /// with its message. The crate's decoding accepts every non-canonical
    /// encoding listed (ZIP-215), so the re-encoding is what refuses them.
    #[test]
    fn weak_non_canonical_and_undecodable_keys_are_refused() {
        for key in SMALL_ORDER {
            let key: [u8; 32] = bytes(key);
            assert!(VerifyingKey::from_bytes(&key).unwrap().is_weak());
            assert_eq!(recovery_key(&key).unwrap_err(), KEY_SMALL_ORDER, "{key:?}");
        }
        for key in NON_CANONICAL {
            let key: [u8; 32] = bytes(key);
            assert!(VerifyingKey::from_bytes(&key).is_ok(), "{key:?}");
            assert_eq!(
                recovery_key(&key).unwrap_err(),
                KEY_NOT_CANONICAL,
                "{key:?}"
            );
        }
        // `y = p + 3` is of large order: only the re-encoding refuses it.
        let large: [u8; 32] = bytes(NON_CANONICAL[3]);
        assert!(!VerifyingKey::from_bytes(&large).unwrap().is_weak());
        for key in UNDECODABLE {
            assert!(VerifyingKey::from_bytes(&key).is_err());
            assert_eq!(recovery_key(&key).unwrap_err(), KEY_UNDECODABLE);
        }
        for length in [0, 1, 31, 33, 64] {
            assert_eq!(recovery_key(&vec![0x11; length]).unwrap_err(), KEY_LENGTH);
        }
        for key in [bytes(RFC_PUBLIC), [0x11; 32]] {
            assert_eq!(recovery_key(&key).unwrap().as_bytes(), &key);
        }
        assert_eq!(
            KEY_LENGTH,
            "recovery public key is not a 32-byte Ed25519 key"
        );
    }

    /// RFC 8032 section 7.1, test 1, through the verify helper; and the
    /// signing key of the test signs the same bytes.
    #[test]
    fn the_rfc_8032_vector_verifies() {
        let public: [u8; 32] = bytes(RFC_PUBLIC);
        let signature: [u8; 64] = bytes(RFC_SIGNATURE);
        assert_eq!(verify_signature(&public, b"", &signature), Ok(()));
        let signing = SigningKey::from_bytes(&bytes(RFC_SECRET));
        assert_eq!(signing.verifying_key().as_bytes(), &public);
        assert_eq!(signing.sign(b"").to_bytes(), signature);
        assert_eq!(
            verify_signature(&public, b"x", &signature),
            Err(NotRestorableReason::BadSignature)
        );
    }

    /// `verify_strict` refuses what plain verification accepts: `S + L`,
    /// a small-order key with the fixed signature that verifies over any
    /// message, and a non-canonical `R`.
    #[test]
    fn malleable_and_weak_key_signatures_are_refused() {
        let public: [u8; 32] = bytes(RFC_PUBLIC);
        let mut signature: [u8; 64] = bytes(RFC_SIGNATURE);
        // S + L, computed independently.
        signature[32..].copy_from_slice(&bytes::<32>(
            "4c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b",
        ));
        assert_eq!(
            verify_signature(&public, b"", &signature),
            Err(NotRestorableReason::BadSignature)
        );
        // R the identity, S zero: [S]B = R + [k]A for the identity key A.
        let mut fixed = [0; 64];
        fixed[0] = 1;
        for key in [SMALL_ORDER[0], NON_CANONICAL[0]] {
            let key: [u8; 32] = bytes(key);
            let lax = VerifyingKey::from_bytes(&key).unwrap();
            for message in [&b""[..], b"any message", b"restore me"] {
                assert!(lax.verify(message, &Signature::from_bytes(&fixed)).is_ok());
                assert_eq!(
                    verify_signature(&key, message, &fixed),
                    Err(NotRestorableReason::WeakKey)
                );
            }
        }
        // A small-order R (the identity) with S = k * a mod L, for the RFC
        // key's secret scalar a and k = H(R || A || M), computed
        // independently: the plain equation holds, so `verify` accepts it;
        // `verify_strict` refuses a small-order R.
        let small_r: [u8; 64] = bytes(
            "0100000000000000000000000000000000000000000000000000000000000000\
             db2ea1a49738237b2becd56e7bfaf5733c90126821b8e8a59756568718a9ff02",
        );
        let message = b"skyoauth small-order R";
        let lax = VerifyingKey::from_bytes(&public).unwrap();
        assert!(
            lax.verify(message, &Signature::from_bytes(&small_r))
                .is_ok()
        );
        assert_eq!(
            verify_signature(&public, message, &small_r),
            Err(NotRestorableReason::BadSignature)
        );
        // A non-canonical R (the identity as y = p + 1) never verifies.
        let mut non_canonical = [0; 64];
        non_canonical[..32].copy_from_slice(&bytes::<32>(NON_CANONICAL[0]));
        assert_eq!(
            verify_signature(&public, b"", &non_canonical),
            Err(NotRestorableReason::BadSignature)
        );
        for key in UNDECODABLE {
            assert_eq!(
                verify_signature(&key, b"", &bytes::<64>(RFC_SIGNATURE)),
                Err(NotRestorableReason::WeakKey)
            );
        }
        assert_eq!(
            verify_signature(&public[..31], b"", &bytes::<64>(RFC_SIGNATURE)),
            Err(NotRestorableReason::WeakKey)
        );
    }

    /// The issue signs the format v2 only: the caller's plan with the
    /// current key's two members added is a plan of the format v2, its `M`
    /// starts with the v2 prefix, and its request digest is the
    /// second-approver flow's over the same `C`. The bytes of `M` are
    /// pinned in `super::recovery_v2`'s tests.
    #[test]
    fn the_issue_signs_the_format_v2() {
        let mut plan = good_plan();
        plan.insert(PLAN_RECOVERY_KEY_ALGORITHM.into(), json!(ED25519_ALGORITHM));
        plan.insert(PLAN_RECOVERY_PUBLIC_KEY.into(), json!(hex(&[0x11; 32])));
        let encoded = encode_challenge_v2("op_1", 1, 1_790_000_300_000_000, &plan).unwrap();
        assert!(
            encoded
                .message()
                .starts_with(b"skyoauth.recovery_challenge.v2\n")
        );
        let envelope = crate::operation::DigestEnvelope {
            id: "op_1",
            tenant_id: None,
            actor_id: "deployment_operator",
            kind: "operator_restoration",
            expected_revision: 1,
            expires_at_us: 1_790_000_300_000_000,
            plan: &plan,
        };
        assert_eq!(
            envelope.digest().unwrap().as_bytes(),
            encoded.request_digest()
        );
        // The caller's plan alone (no current key) is no plan of the v2.
        assert!(encode_challenge_v2("op_1", 1, 1_790_000_300_000_000, &good_plan()).is_err());
    }

    /// The audit writer's years, as in bootstrap, for every call.
    #[test]
    fn only_the_audit_years_are_accepted() {
        const EARLIEST: u64 = 62_167_219_200_000_000;
        const LATEST: u64 = 253_402_300_799_999_999;
        let plan = good_plan();
        for time in [
            UNIX_EPOCH - Duration::from_micros(EARLIEST),
            UNIX_EPOCH + Duration::from_micros(LATEST) + Duration::from_nanos(999),
        ] {
            let mut request = issue(&plan);
            request.now = time;
            assert!(validate_issue(&request).is_ok(), "{time:?}");
            assert!(audit_time(time).is_ok(), "{time:?}");
        }
        for time in [
            UNIX_EPOCH - Duration::from_micros(EARLIEST + 1),
            UNIX_EPOCH + Duration::from_micros(LATEST + 1),
        ] {
            let mut request = issue(&plan);
            request.now = time;
            let message = "audit timestamp outside the years 0000 to 9999";
            assert_eq!(encode(validate_issue(&request)), message);
            assert_eq!(encode(audit_time(time)), message);
        }
        let far = UNIX_EPOCH + Duration::from_micros(u64::try_from(i64::MAX).unwrap());
        assert_eq!(encode(audit_time(far)), "timestamp out of range");
    }

    /// A signature of another length is `BadSignature` at the verify
    /// step, the RFC signature cut short or extended included; a weak key
    /// is `WeakKey` first, whatever the signature's length.
    #[test]
    fn a_signature_is_64_bytes() {
        let public: [u8; 32] = bytes(RFC_PUBLIC);
        let signature: [u8; 64] = bytes(RFC_SIGNATURE);
        assert_eq!(verify_signature(&public, b"", &signature), Ok(()));
        let extended = [&signature[..], &[0]].concat();
        for wrong in [
            &[][..],
            &[5][..],
            &signature[..32],
            &signature[..63],
            &extended[..],
            &[signature, signature].concat()[..],
        ] {
            assert_eq!(
                verify_signature(&public, b"", wrong),
                Err(NotRestorableReason::BadSignature),
                "{}",
                wrong.len()
            );
            assert_eq!(
                verify_signature(&bytes::<32>(SMALL_ORDER[0]), b"", wrong),
                Err(NotRestorableReason::WeakKey),
                "{}",
                wrong.len()
            );
        }
    }

    #[test]
    fn the_refusals_carry_no_detail() {
        let error = ChallengeError::NotIssuable;
        assert_eq!(error.to_string(), "a recovery challenge cannot be issued");
        assert_eq!(format!("{error:?}"), "NotIssuable");
        assert!(error.source().is_none());
        for (error, display, debug) in [
            (
                ChallengeError::RecoveryKeyAlgorithm,
                "the new recovery key's algorithm is not accepted",
                "RecoveryKeyAlgorithm",
            ),
            (
                ChallengeError::RecoveryKeyRetired,
                "the new recovery key was enrolled before",
                "RecoveryKeyRetired",
            ),
        ] {
            assert_eq!(error.to_string(), display);
            assert_eq!(format!("{error:?}"), debug);
            assert!(error.source().is_none());
            assert_ne!(error, ChallengeError::NotIssuable);
        }
        assert_eq!(ChallengeError::NotIssuable, ChallengeError::NotIssuable);
        let store = ChallengeError::from(sqlx::Error::PoolClosed);
        assert_ne!(store, ChallengeError::from(sqlx::Error::PoolClosed));
        assert_ne!(store, ChallengeError::NotIssuable);
        assert_eq!(
            store.to_string(),
            "recovery challenge failed: registry database error"
        );
        assert_eq!(format!("{store:?}"), "Store(Other { sqlstate: None, .. })");
        assert!(store.source().is_some());

        for (error, display, debug) in [
            (
                RestoreError::RecoveryKeyUnchanged,
                "the new recovery public key is the current one",
                "RecoveryKeyUnchanged",
            ),
            (
                RestoreError::UnsupportedIsolation,
                "operator restoration runs only at READ COMMITTED",
                "UnsupportedIsolation",
            ),
            (
                RestoreError::RecoveryKeyRefused,
                "the new recovery public key is no longer accepted",
                "RecoveryKeyRefused",
            ),
        ] {
            assert_eq!(error.to_string(), display);
            assert_eq!(format!("{error:?}"), debug);
            assert!(error.source().is_none());
        }
        assert_eq!(
            RestoreError::UnsupportedIsolation,
            RestoreError::UnsupportedIsolation
        );
        assert_ne!(
            RestoreError::UnsupportedIsolation,
            RestoreError::RecoveryKeyUnchanged
        );
        assert_ne!(
            RestoreError::NotRestorable(NotRestorableReason::NotFound),
            RestoreError::RecoveryKeyUnchanged
        );
        assert_ne!(
            RestoreError::NotRestorable(NotRestorableReason::NotFound),
            RestoreError::NotRestorable(NotRestorableReason::Consumed)
        );
        assert_eq!(
            RestoreError::from(NotRestorableReason::Expired),
            RestoreError::NotRestorable(NotRestorableReason::Expired)
        );
        let store = RestoreError::from(RegistryError::ReservedActorId);
        assert_ne!(store, RestoreError::from(RegistryError::ReservedActorId));
        assert_eq!(
            store.to_string(),
            "operator restoration failed: registry ID is reserved for an actor that is not an \
             operator identity"
        );
        assert!(store.source().is_some());
    }

    #[test]
    fn the_statements_hold_every_predicate_and_no_clock() {
        for predicate in [
            "WHERE id = $1",
            "tenant_id IS NULL",
            "kind = 'operator_restoration'",
            "challenge_hash IS NOT NULL",
            "consumed_at IS NULL",
            "revoked_at IS NULL",
            "outcome = 'issued'",
            "timestamptz 'epoch' + $2::interval < expires_at",
            "request_digest = $3",
            "challenge_hash = $7",
            "expected_revision = $4",
            "jsonb_typeof(immutable_plan -> 'instance_id') = 'string'",
            "immutable_plan ->> 'instance_id' = $5 COLLATE \"C\"",
            "jsonb_typeof(immutable_plan -> 'recovery_key_epoch') = 'number'",
            "immutable_plan ->> 'recovery_key_epoch' = $6::bigint::text",
            "r.bootstrap_closed",
            "r.instance_id = $5",
            "r.recovery_key_epoch = $6",
            "r.revision = $4",
        ] {
            assert_eq!(
                CONSUME_CHALLENGE.matches(predicate).count(),
                1,
                "{predicate}"
            );
        }
        assert_eq!(
            TRANSACTION_ISOLATION,
            "SELECT current_setting('transaction_isolation')"
        );
        assert_eq!(READ_COMMITTED, "read committed");
        assert!(SHARE_RECOVERY_STATE.ends_with("FROM recovery_state FOR SHARE"));
        assert!(LOCK_RECOVERY_STATE.ends_with("FROM recovery_state FOR NO KEY UPDATE"));
        assert!(LOCK_CREDENTIALS.ends_with("ORDER BY id COLLATE \"C\" FOR NO KEY UPDATE"));
        assert!(REVOKE_ALL_CREDENTIALS.contains("WHERE revoked_at IS NULL RETURNING id"));
        assert!(READ_CHALLENGE.ends_with("FROM administrative_operation WHERE id = $1"));
        assert_eq!(
            LOCK_CHALLENGE,
            format!("{READ_CHALLENGE} FOR NO KEY UPDATE")
        );
        assert!(!READ_CHALLENGE.contains("FOR "));
        assert!(!READ_RECOVERY_STATE.contains("FOR "));
        assert_eq!(ISSUE_ACTION, "administrative_operation.create");
        assert_eq!(RESTORE_ACTION, "admin_identity.restore");
        assert_eq!(ROTATE_ACTION, "recovery_state.rotate_key");
        for action in [ISSUE_ACTION, RESTORE_ACTION, ROTATE_ACTION] {
            assert!(super::super::is_audit_action(action), "{action}");
        }
        for sql in [
            READ_RECOVERY_STATE,
            SHARE_RECOVERY_STATE,
            LOCK_RECOVERY_STATE,
            READ_CHALLENGE,
            LOCK_CHALLENGE,
            INSERT_CHALLENGE,
            CONSUME_CHALLENGE,
            LOCK_CREDENTIALS,
            REVOKE_ALL_CREDENTIALS,
            ROTATE_RECOVERY_KEY,
            MARK_RESTORED,
            INSERT_RECOVERY_KEY_HISTORY,
            RECOVERY_KEY_IN_HISTORY,
        ] {
            // Plain statements: no clock, one statement, and a conflict is
            // the database's `23505`.
            for absent in ["now()", "current_timestamp", ";", "ON CONFLICT"] {
                assert!(!sql.contains(absent), "{sql}");
            }
        }
    }
}
