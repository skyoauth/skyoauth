//! A04: public keyset overlapping rotation. Expected: parent, source,
//! binding and grant IDs stable; explicit old and new validity windows
//! (tasks §8; T11.3, T11.6, T11.9, T24.2; ADR-005 items 1 and 5; design
//! §5.4; tasks §3 "Verifier union").
//!
//! **Evidence for A04's M1a stage (scope "keyset lifecycle (keys outside
//! their window are M2's)"), which is `implemented`: here the
//! registry-level keyset lifecycle.** The served routes are driven by
//! `security::a04_binary` and `security::a04_binary_refusals`. They run
//! through the typed registry API (`skyoauth_service::persistence::registry`:
//! the trust keyset and keyset version writes and reads, and the reads of
//! the source, binding and grant that hang off a keyset) against a real
//! PostgreSQL, one fresh database per test (per round in the replica
//! tests), with no SQL of their own; six tests also drive the service's
//! keyset write path and the second-approver flow's public library
//! (`skyoauth_service::trust`: `validate_upload`, `submit_create_version`,
//! `submit_enable_version` and `disable_version`; and
//! `skyoauth_service::operation`), whose endpoints (`admin_http::keysets`) these tests do not drive: the gated
//! positive and the live kid and upload tests below. The fixture is local ([`fixture`]):
//! tenants `ten_a` and `ten_b`, each with a workload, a keyset `ks_<t>`
//! with one enabled version `kv_old_<t>` (window `T0` to `T2`), a second
//! keyset `ks_other_<t>` with a version of its own, an `uploaded_jwks`
//! source on `ks_<t>`, a `generic_production` binding on that source, and a
//! direct grant with that binding. A rotation is what the registry offers
//! for it: a new version of the same keyset, uploaded with its own explicit
//! window, and status changes of versions, each a compare-and-set on the
//! version's own revision ([`registry::test_support::update_trust_keyset_version`]).
//!
//! - **Positive, overlap.** In each tenant, a new version `kv_new_<t>` is
//!   uploaded disabled with a window from `T1` to `T3` that overlaps the old
//!   one, then enabled; both versions are then enabled at once and listed
//!   per keyset in byte-wise ID order, which here is not the order of their
//!   windows. The old version is then disabled, an open-ended version
//!   `kv_next_<t>` (from `T2`) is uploaded enabled, and the parent keyset
//!   is disabled and re-enabled. Every version reads back exactly as
//!   uploaded (JWK Set, fingerprint, provenance, both window bounds to the
//!   microsecond) but for its status and its own revision, each status
//!   change advances only that version's revision by one, and the parent,
//!   the source (still naming the parent), the binding and the grant keep
//!   their IDs, every column and their revisions; only the parent's own
//!   update moves the parent's revision, and it changes no version. The
//!   other keyset and the other tenant are unchanged
//!   (`a04_pos_rotation_overlaps_versions_and_keeps_every_id`). Eight
//!   replicas (REP, `skyoauth_scenarios::rep`) that each upload a version
//!   with its own overlapping window under one keyset at once all succeed:
//!   a version has no pointer from its parent to contend for, and the
//!   parent and the records on it are unchanged, in 3 fresh databases
//!   (`a04_pos_concurrent_uploads_add_overlapping_versions_under_one_parent`).
//! - **Negative, windows.** A version whose window is empty or inverted is
//!   refused with one typed error, `Invariant { Check,
//!   trust_keyset_version_validity_check }`, compared by variant, kind and
//!   constraint, never by message text: an expiry equal to the start, one
//!   microsecond or more before it, and one 999 nanoseconds after it, which
//!   is empty once both bounds are truncated to whole microseconds; enabled
//!   or disabled, in both tenants. Each refusal writes nothing. The
//!   shortest window, one microsecond, a start with nanoseconds that
//!   truncate onto the same bounds, and an open-ended window are stored, as
//!   truncated (`a04_neg_empty_or_inverted_windows_are_refused`).
//! - **Negative, stale or foreign steps.** A status change at any revision
//!   but the version's current one (the parent's revision included, once
//!   the two differ, and a replay of an applied step) is `StaleRevision`; a
//!   step, read or list by the other tenant is `NotFound` or empty, whatever
//!   the revision, the current one included; a version uploaded under the
//!   other tenant's keyset or a missing one is refused by
//!   `trust_keyset_version_keyset_id_fkey`, and one that reuses an existing
//!   version ID, the other tenant's included, by `trust_keyset_version_pkey`
//!   (`AlreadyExists`). Each refusal writes nothing, in both directions
//!   (`a04_neg_stale_or_foreign_rotation_steps_change_nothing`).
//! - **Negative, concurrency.** Of 8 replicas that change one version's
//!   status at once from its current revision, half to `disabled` and half
//!   to `enabled`, exactly one succeeds and 7 get `StaleRevision`; of 8 that
//!   upload one version ID at once, each with its own window and
//!   fingerprint, exactly one succeeds and 7 get `AlreadyExists` with
//!   `trust_keyset_version_pkey`. The stored version is the winner's, and
//!   the parent, source, binding and grant are unchanged, in 3 fresh
//!   databases (`a04_neg_concurrent_rotation_steps_have_one_winner`). Four
//!   replicas seen blocked ([`rep::wait_until_blocked`]) behind a holder's
//!   uncommitted status change of the same version, or upload of the same
//!   version ID, all get `StaleRevision` or `AlreadyExists` after its
//!   commit, and exactly one of them succeeds after its rollback
//!   (`a04_neg_blocked_rotation_steps_follow_the_holder_commit_or_rollback`).
//! - **Positive, gated create.** With `widening_second_approver` turned on
//!   through A48's toggle (requested by `adm_first`, approved by
//!   `adm_sec`, `single_actor_mode` off), `ten_a`'s `trust_admin` submits a
//!   new enabled version `kv_gated` with an overlapping window and the
//!   widening acknowledged: it is a pending `trust_keyset_version_create`
//!   operation at expected revision 0, no version is written and the
//!   lineage is unchanged. `adm_sec`'s approval on the tenant's path writes
//!   it exactly as uploaded (the window to the microsecond, enabled, the
//!   validated projection and fingerprint, the provenance) at revision 1,
//!   listed first, and the parent, source, binding, grant and the other
//!   tenant keep every column and revision
//!   (`a04_pos_a_gated_version_create_waits_for_a_second_approver`). The
//!   gated create and enable through the served routes, the request-time
//!   refusal of a conflicting one before it goes pending, and the approve
//!   of a create that now conflicts (`not_approvable`), are
//!   `security::a04_binary`'s and `security::a04_binary_refusals`'s; the
//!   approve of a compatible create refused because eight versions are
//!   then enabled (the cap checked at approval time) is A22's
//!   (`security::a22_binary_writes_conflicts`,
//!   `a22_neg_the_binary_approve_of_an_incompatible_keyset_version_create_is_not_approvable`);
//!   the gated re-enable and the flow's other refusals have service tests
//!   only (`service/tests/keyset_approval.rs`), which are no conformance
//!   evidence.
//!
//! The live kid and upload tests below run as `adm_trust_a` in `ten_a`
//! (bootstrapped by `adm_first`, with `adm_sec`, [`operators`]), through
//! Stage A (`trust::validate_upload`) and the gated create and enable
//! (`trust::submit_create_version`, `trust::submit_enable_version`), each
//! committed whatever the outcome, so a refusal also shows that the write's
//! savepoint left nothing behind. A refusal is compared by its typed fields
//! (the `KeysetWriteError` variant, the `OverlapError` variant with its
//! `kid`s and version IDs, the `JwkSetError` variant with its index and
//! `JwkError`), never by message text, and "writes nothing" means: no such
//! version (`get_trust_keyset_version` is `NotFound`, or the staged version
//! reads back unchanged), no operation with the request's ID, the same
//! audit chain head, and both tenants' keysets, versions, sources,
//! bindings and grants with every column and revision as before.
//!
//! - **Negative, live kid conflict.** First with `widening_second_approver`
//!   off (applied at once), then on (pending, A48's toggle), a new enabled
//!   version whose window intersects an enabled version of its keyset is
//!   refused with `Overlap`: a live `kid` with another key is `KidConflict`
//!   (the windows overlapping, the new one open-ended, the two sharing one
//!   microsecond before the old expiry, a one-microsecond window inside the
//!   open-ended `kv_other_a`, and the conflicting key behind a good key in
//!   the same set); a live key under another `kid` is `KeyConflict`
//!   (overlapping, and both windows open-ended); and the RFC 7638 RSA key
//!   under its live `kid` with `PS256`, where an enabled version
//!   (`kv_rsa_a`, created through the gated create) has it with `RS256`, is
//!   `AlgorithmConflict` (reachable only with an RSA key: every curve key
//!   has one algorithm, and a curve key without `alg` resolves to it, so it
//!   cannot differ). Each refusal writes nothing, and neither its `Debug`
//!   nor its `Display` holds a `kid`, a key member (`x`, `y`, `n`, `e`) or a
//!   version ID. As a control, the old key under its own `kid` over the
//!   overlap goes pending
//!   (`a04_neg_a_conflicting_live_kid_or_key_is_refused_and_writes_nothing`).
//! - **Positive, explicit overlap and disjoint windows.** Keeping
//!   `kv_old_a`'s `kid`, a version with the same key over the overlap (with
//!   `alg` `ES256`, and without `alg`, whose curve resolves it to `ES256`)
//!   and a version with another key in a window that starts at the old
//!   window's expiry (open-ended) or ends at its start (adjacent, so not
//!   intersecting, the expiry being exclusive) are each written enabled
//!   exactly as validated (projection, fingerprint, window, provenance) at
//!   revision 1; all five versions are enabled at once, the old one
//!   unchanged, and the lineage and the other tenant keep every column and
//!   revision
//!   (`a04_pos_a_live_kid_with_its_own_key_or_a_disjoint_window_is_accepted`).
//! - **Negative, the check at enable.** A version that would conflict in
//!   each of the three ways over `T1` to `T3`, created disabled, is accepted
//!   (a disabled create runs no overlap check) and stored disabled; its
//!   enable (`trust::submit_enable_version`) is then refused with the same
//!   `Overlap` conflict, applied at once and pending, and writes nothing: the
//!   version stays disabled at revision 1. Once the old version is disabled
//!   (`trust::disable_version`), the enable of the `KidConflict` one goes
//!   pending and `adm_sec`'s approval enables it at revision 2, the rotation
//!   of `jwk`'s module docs
//!   (`a04_neg_a_conflicting_version_created_disabled_is_refused_at_enable`).
//! - **Negative, upload checks.** Stage A (`trust::validate_upload`)
//!   refuses with `Upload`: a set that is empty, has no `keys`, a `keys`
//!   that is not an array, is not an object, has another member, a key that
//!   is not an object, 21 keys, or is over 64 KiB; a `kid` twice in one set
//!   (two keys, or one key twice) and a key under two `kid`s; per key, after
//!   a good key (index 1): `alg` `none` or `HS256`
//!   (`ForbiddenAlgorithm`), `RS512` or `ES256K` (`UnsupportedAlgorithm`),
//!   an `alg` that does not fit the key (`AlgorithmMismatch`), an RSA key
//!   without `alg`, and an `alg` that is not a string; alone, against a
//!   narrower allowed set, `AlgorithmNotAllowed` and `NoAllowedAlgorithm`;
//!   `kty` `oct` and `AKP`, the curves `secp256k1`, `Ed448` and `X25519`;
//!   an RSA modulus of 1024 or 2047 bits (`RsaModulusTooSmall`), 8193 bits,
//!   even or with a leading zero octet, an exponent of 3 or 65535, even
//!   (65538), with a leading zero octet, of 34 bits or of 33 octets; a
//!   31-octet P-256
//!   `x`, an `x` not below `p`, a point off the curve; and malformed
//!   members: no `kty`, `kid` or `y`, a `kty`, `kid` or `y` of the wrong
//!   JSON type, a `kid` of 0 or 129 bytes or with a space or a quote, an
//!   unknown member and another key type's member, `use` `enc`, `key_ops`
//!   other than `["verify"]`, a 19-octet `x5t`, and an `x` padded, with `+`
//!   or empty. The bounds' accepted sides pass: 2048 and 8192 bits, a
//!   33-bit exponent, a 128-byte `kid`, 20 keys and a P-256 key without
//!   `alg`. Nothing is written, and no refusal prints a `kid` or key member.
//!   Private members and `x5u`, `x5c`, `jku` are A05's
//!   (`tests/security/a05.rs`) and not repeated here
//!   (`a04_neg_upload_checks_refuse_a_bad_key_set_before_any_write`). The
//!   bounds (20 keys, 64 KiB, 2048 to 8192 bits, 65537, 33 bits, 128
//!   bytes) are `jwk`'s inferred picks, written out here, in no spec.
//! - **Negative, allowed set at create.** A set that Stage A accepted with
//!   the default algorithms, given to `trust::submit_create_version` with a
//!   narrower `allowed`, is refused before any statement with `Upload(Key {
//!   index, AlgorithmNotAllowed(PS256) })` (index in `kid` order) or
//!   `NoAllowedAlgorithm`, applied at once and pending, and writes nothing;
//!   the same upload with the default set is written, or goes pending
//!   (`a04_neg_a_key_outside_the_create_allowed_algorithms_is_refused`).
//!
//! # Spec and registry picks
//!
//! The spec's rules these tests pin at the registry: a stable tenant-owned
//! `TrustKeyset` parent whose `TrustKeysetVersion` rows carry public keys
//! with explicit validity, several of them active at once (ADR-005 items 1
//! and 5; design §5.4; tasks §3 "Verifier union"); rotation and disable
//! keep the parent, source, binding and grant IDs (T11.6, T24.2; ADR-005
//! item 5); versions reference their parent, which holds no
//! current-version pointer, so overlapping versions create no circular
//! reference (T11.9; `0004`); and tenant ownership (T11.9; IR-031). Tasks
//! §3 "Ownership" speaks of "their immutable versions", yet a version's
//! `status` is mutable (`0004` exempts it from the immutability guard);
//! that disable needs a mutable status is inferred from T11.6, not stated.
//!
//! These are the registry's behaviour, not the spec's, where the spec does
//! not define them: that `status` is a version's one mutable column, changed
//! by a compare-and-set on the version's own revision with no tie to the
//! parent's (`0004` "inferred"; `0007` and the lead decision of
//! 2026-11-21); that times are stored truncated to whole microseconds,
//! before the window check (inferred, registry "Timestamps"); that a
//! version list is per keyset, in byte-wise ID order; that re-enabling a
//! version is a plain status change (`persistence::registry` module docs,
//! which name a tenant, a principal or a keyset version: provisional lead
//! pick, 2026-11-21), and the same for a keyset (inferred; at the service
//! layer, re-enabling a version is subject to
//! `skyoauth_service::jwk::check_version_overlap`); and that a disabled
//! parent leaves its versions' rows unchanged. The registry reads no clock:
//! it stores windows as given and compares none with the current time, so
//! these tests use fixed times and pass whatever the date.
//!
//! Also registry picks, not the spec's (T11.6, T24.2 and ADR-005 item 5
//! require stable IDs, not stable revisions): that a version write leaves
//! the parent's revision unchanged (the lineage checks of the rotation, the
//! concurrent uploads, the concurrent steps and the blocked steps), and
//! that concurrent uploads under one parent never contend. The
//! `skyoauth_service::jwk` module docs ("Follow-ups") tell the wiring PR to
//! serialize the writes of one keyset, by locking the parent row or
//! advancing its revision; wiring that advances the parent's revision
//! inside the registry write would turn these checks red, and they should
//! then follow it.
//!
//! **Open, provisional.** Points no spec settles:
//!
//! - The non-empty window rule (`expires_at > effective_at`) exists only as
//!   the `0004` check `trust_keyset_version_validity_check`, in no spec;
//!   the window negative pins that check as it stands.
//! - Tasks §3 marks `expires_at` optional (`expires_at?`), while T24.2 asks
//!   for "explicit validity windows" and ADR-005 item 5 for "explicit
//!   validity": a tension inside the spec. The registry follows tasks §3
//!   and stores an open-ended window, which the positive uploads.
//!
//! **Ruled, provisional (the ADRs are unratified).** Whether adding a
//! keyset version is a widening change was open (OQ-ADR008-3's original
//! question names "a new keyset version"); the user ruled on 2026-11-22
//! (relayed by the lead; recorded in the OQ-ADR008-3 entry of ADR-008, whose
//! item 12 carries the 2026-11-19 decision only) that a keyset version write (a
//! create, an enable, a re-enable) and a trust source write count as
//! widening and need an IR-054 second-approver approval while
//! `widening_second_approver` is on. The registry does not enforce it; the
//! second-approver flow exists as a library behind endpoints these tests do not drive
//! (`skyoauth_service::operation`, `skyoauth_service::trust`; no task ID
//! names it; nearest owners T13.3, which names OQ-API-14, T13.2, T13.8,
//! T11.6, T10.4 and T10.2; docs/proposals/second-approver-gated-writes.md).
//! The registry tests create, enable and re-enable versions with no
//! approval because the registry has none to ask for; the gated positive
//! drives the flow's create once.
//!
//! # Not expressible in the registry, so not tested
//!
//! - **Validity in and outside a window.** The row's negative, "each key
//!   outside its window", and the positive's "valid in the overlap" are
//!   decisions of the verifier at a time, with a clock, about the keys of
//!   the enabled versions whose windows contain it. The registry decides
//!   neither: it stores the windows and the statuses, and nothing here
//!   claims a key valid or invalid. Whether a disabled parent, a window not
//!   yet started or one already ended stops verification is untested
//!   either way. The building block exists but is unwired:
//!   `skyoauth_service::jwk::live_keys` and `KeysetVersion::is_live`, with
//!   the half-open window `[effective_at, expires_at)`; nothing outside
//!   `skyoauth_service::jwk` calls them.
//! - **Conflicting live kids and key checks, at the registry.** The
//!   registry does not compare the kids or keys of overlapping versions,
//!   nor algorithms, strength or size (`0004_trust_binding_grant.sql`, the
//!   `public_jwks` comment: "Algorithms, sizes and kid uniqueness are the
//!   service's checks"; the migrations README leaves the service to "check
//!   JWK algorithms, key sizes, `kid` conflicts and fingerprints of an
//!   upload (T11.3)"), so the registry tests here store conflicting kids
//!   and unchecked keys alike. The service runs both checks, and they are
//!   tested through it (see the live kid and upload bullets above):
//!   `skyoauth_service::jwk::parse_jwk_set`, through `validate_keyset`, at
//!   upload in `trust::validate_upload` (and the allowed set again in
//!   `trust::submit_create_version`), and
//!   `skyoauth_service::jwk::check_version_overlap` wherever a version
//!   becomes enabled, in `trust::submit_create_version` (an enabled create)
//!   and `trust::submit_enable_version` (an enable or re-enable), pending
//!   or applied at once
//!   (`a04_neg_a_conflicting_live_kid_or_key_is_refused_and_writes_nothing`,
//!   `a04_pos_a_live_kid_with_its_own_key_or_a_disjoint_window_is_accepted`,
//!   `a04_neg_a_conflicting_version_created_disabled_is_refused_at_enable`,
//!   `a04_neg_upload_checks_refuse_a_bad_key_set_before_any_write`,
//!   `a04_neg_a_key_outside_the_create_allowed_algorithms_is_refused`).
//!   Private and symmetric key members are refused by
//!   `trust_keyset_version_public_jwks_check` and by the service's upload
//!   check, which is A05's upload rejection and the service tests', not
//!   A04's lifecycle.
//!
//! **What these tests leave to others.** A04 M1a needs its keyset lifecycle
//! through the in-process service (UC); these tests reach the registry and, for the
//! gated create and the live kid and upload checks, the service's library,
//! never an endpoint (the served routes are driven by
//! `security::a04_binary` and `security::a04_binary_refusals`). Not part
//! of the M1a stage, or covered by those, with the owner of each part:
//!
//! - **Not claimed:** the verifier's window decision at token time: each
//!   key valid in its window, the old and the new key both valid in the
//!   overlap, each key refused outside its window and a disabled version's
//!   key refused, against an injected clock (T11.3 "explicit overlap",
//!   T24.2 "explicit validity windows"). It is A04's M2 stage's (lead
//!   ruling on the owner's move of the verifier to M2, 2026-12-27). `skyoauth_service::jwk::live_keys`
//!   and `KeysetVersion::is_live` are the unwired building blocks.
//! - **Covered:** the live kid conflict, a unique,
//!   nonconflicting kid across overlapping versions where a version becomes
//!   enabled, and the algorithm, strength and size checks of an upload
//!   (T11.3; the conflicting kid is also in A05's M2 negative, T24.3), by
//!   the five live kid and upload tests above, through the service's
//!   library, not an endpoint. Not covered: the same conflict at
//!   verification time (`live_keys`, the runtime backstop, unwired), and
//!   the import and restore paths that must run the check too (T10.5; none
//!   exists).
//! - **Covered elsewhere:** the audited trust_admin
//!   keyset endpoints for rotation and disable (T13.8 provisioning, T13.2
//!   roles), writing the version and its audit event atomically, with the
//!   expected revision (T11.6; IR-052). The registry writes no event; the
//!   served routes (`admin_http::keysets`) do, and `security::a04_binary`
//!   and `security::a04_binary_refusals` drive them with the built operator
//!   binary; these tests do not. That a write and its event commit together
//!   is shown by the service test `a_failed_audit_append_undoes_the_write`
//!   (`service/tests/trust_keyset_version.rs`), not by the served tests,
//!   which show both persisted on success. The server's widening detection (ADR-008
//!   item 12; OQ-ADR008-3; IR-054) shows there only as the outcome of an
//!   acknowledged create or enable and of a disable. No A04 test sends an
//!   otherwise valid create or enable without the acknowledgement: the
//!   only creates sent without it are `security::a04_binary_refusals`'s
//!   invalid windows, sent with and without the flag and refused for the
//!   window alike; a valid create refused for the missing acknowledgement
//!   (`widening_not_acknowledged`) is A22's
//!   (`security::a22_binary_writes_tenant_keysets`).
//!
//! Open owner question, not claimed either: that the rotation is
//! independent of human-provider changes (T11.6's last clause). Human
//! providers are M1b records with no tables yet, and A04 has no M1b stage
//! and a PG+UC harness, so which stage or scenario owns it is undecided.
//!
//! Not A04 M1a's, with their owners: the exchange through the overlap, an
//! issued token from a key of the old and of the new version with the same
//! grant and binding, is A04's M2 stage, "exchange through the overlap, and keys outside their window"
//! (T24.2 with the exchange of T21.x); the survival of keyset IDs across a
//! migration is A15's (M5; T51.2, T51.6), and contract C05 is covered by
//! A15 and A04 (layout Q11); upload rejection (private members, `jku`,
//! `x5u`) is A05.
//!
//! # Overlap
//!
//! A29 (`tests/security/a29.rs`, implemented) already pins that a version
//! under another tenant's keyset and a source on another tenant's keyset
//! are refused by their composite foreign keys; A04 uses the first only as
//! one of the foreign rotation steps. The service tests cover, without
//! replicas and outside a lifecycle: keyset and version create, read,
//! per-keyset list and their constraints, an empty window by
//! `trust_keyset_version_validity_check`, an open-ended and a pre-epoch
//! window, nanosecond truncation (`keysets_are_tenant_local_and_update_by_revision`,
//! `keyset_versions_are_created_read_and_listed_per_keyset` in
//! `service/tests/registry_trust.rs`); a version's status changing by its
//! own revision, unchanged other columns, stale and other-tenant updates,
//! one blocked updater behind an uncommitted one, a race of status updates
//! from one revision with one winner, and a rollback with the caller's
//! transaction (`keyset_versions_change_only_status_by_their_own_revision`,
//! and the `Target::Version` cases of
//! `concurrent_updates_from_one_revision_have_exactly_one_winner` and
//! `updates_roll_back_with_the_callers_transaction` in
//! `service/tests/registry_updates.rs`); and in SQL, the immutability guard
//! on every column but `status`
//! (`service/tests/schema_trust_binding_grant.rs`).
//! This module adds the lifecycle with its parent, source, binding, grant
//! and sibling keyset, both tenants, the sub-microsecond window, the upload
//! race on one version ID, the blocked steps' holder-rollback branch, and
//! eight replicas with separate pools. The JWK rules and the overlap check
//! have service tests too (`service/tests/jwk.rs`, and
//! `overlap_is_refused_wherever_a_version_becomes_enabled` in
//! `service/tests/trust_keyset_version.rs` through the ungated writes),
//! which are no conformance evidence; the live kid and upload tests here
//! add the gated create and enable, applied at once and pending, with both
//! tenants' records and the audit chain head as the check that a refusal
//! writes nothing.

use std::{
    fmt::Debug,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use skyoauth_scenarios::{
    pg::TestDb,
    rep::{self, Replicas},
};
use skyoauth_service::jwk::{
    Algorithm, Base64urlError, DEFAULT_ALLOWED_ALGORITHMS, JwkError, JwkSetError, OverlapError,
    ValidatedKeyset, parse_jwk_set,
};
use skyoauth_service::operation::{
    Applied, ApprovalEcho, ApprovalIds, ApprovalScope, Clock, Gated, OperationKind,
    PendingOperation, Submission, approve_operation, prepare_approval, submit_widening_toggle,
};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, ActivationState, AdminRole, AssertionProfile, BindingProfile, BootstrapRequest,
        ChainVerdict, GrantMode, InvariantKind, JsonObject, MAX_PAGE_SIZE, NewAdminCredential,
        NewAdminIdentity, NewAdminRoleBinding, NewPrincipal, NewPrincipalBinding, NewServiceGrant,
        NewTenant, NewTrustKeyset, NewTrustKeysetVersion, NewTrustSource, Page, PrincipalBinding,
        PrincipalKind, RegistryError, ReplayMode, ServiceGrant, Status, TrustKeyset,
        TrustKeysetChanges, TrustKeysetVersion, TrustSource, TrustSourceKind, bootstrap_instance,
        lock_administrative_operation, verify_audit_chain,
    },
};
use skyoauth_service::trust::{
    KeysetAudit, KeysetWriteError, NewKeysetVersion, disable_version, submit_create_version,
    submit_enable_version, validate_upload,
};
use sqlx::{Connection, PgConnection};

/// The issuer of every source: an external CI with uploaded keys.
const PARTNER_ISSUER: &str = "https://ci.partner.example";

/// The window bounds, in microseconds from the Unix epoch, in increasing
/// order. Each has a microsecond part, so a bound that lost its
/// microseconds would show. `T0` to `T2` is the old version's window, `T1`
/// to `T3` the new one's, so the two overlap from `T1` to `T2`.
const T0: u64 = 1_767_225_600_000_001;
const T1: u64 = 1_782_864_000_123_457;
const T2: u64 = 1_798_761_600_000_002;
const T3: u64 = 1_814_400_000_999_999;

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(micros)
}

/// One of the two tenants. Every ID carries the tenant's suffix, because
/// IDs are global.
#[derive(Clone, Copy, Debug)]
struct Side {
    tenant: &'static str,
    suffix: &'static str,
}

const A: Side = Side {
    tenant: "ten_a",
    suffix: "a",
};
const B: Side = Side {
    tenant: "ten_b",
    suffix: "b",
};

/// (owner, intruder): the intruder's step names the owner's keyset or
/// version.
const DIRECTIONS: [(Side, Side); 2] = [(A, B), (B, A)];

impl Side {
    fn id(self, base: &str) -> String {
        format!("{base}_{}", self.suffix)
    }
    fn workload(self) -> String {
        self.id("wld")
    }
    /// The rotated keyset, the parent of [`Side::source`].
    fn keyset(self) -> String {
        self.id("ks")
    }
    /// A second keyset of the tenant, which no rotation touches.
    fn other_keyset(self) -> String {
        self.id("ks_other")
    }
    fn source(self) -> String {
        self.id("src")
    }
    fn binding(self) -> String {
        self.id("bnd")
    }
    fn grant(self) -> String {
        self.id("grt")
    }
    /// The version the fixture uploads: enabled, window `T0` to `T2`.
    fn old(self) -> NewTrustKeysetVersion {
        version(self, "kv_old", &self.keyset(), "old", T0, Some(at(T2)))
    }
    /// The overlapping version, staged disabled: window `T1` to `T3`. Its
    /// ID sorts before [`Side::old`]'s, its window after.
    fn incoming(self) -> NewTrustKeysetVersion {
        NewTrustKeysetVersion {
            status: Status::Disabled,
            ..version(self, "kv_new", &self.keyset(), "new", T1, Some(at(T3)))
        }
    }
    /// The open-ended version after [`Side::incoming`], enabled: from `T2`.
    fn next(self) -> NewTrustKeysetVersion {
        version(self, "kv_next", &self.keyset(), "next", T2, None)
    }
    /// The version of [`Side::other_keyset`].
    fn other(self) -> NewTrustKeysetVersion {
        version(self, "kv_other", &self.other_keyset(), "other", T0, None)
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not a JSON object: {other}"),
    }
}

/// Real P-256 public points, `k`G for `k` = 1 to 34, as unpadded base64url
/// `x` and `y` (43 characters each). Computed offline in pure Python and
/// cross-checked with the `cryptography` package (each row equals the
/// public key of private value `k` and loads as a P-256 public key);
/// [`point`] checks each one again with [`on_p256`] whenever a fixture
/// uses it.
const P256_POINTS: [(&str, &str); 34] = [
    // 1G
    (
        "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
        "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
    ),
    // 2G
    (
        "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg",
        "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
    ),
    // 3G
    (
        "Xsvk0aYzCkTI9--VHUvxZebGtyHvramF-0FmG8bn_Ww",
        "hzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI",
    ),
    // 4G
    (
        "4lNKNTLQj7ugLd5lnuYr0AMf4tt4VZbvUJMCRGsDCFI",
        "4PFXWkxjPMcZ3-5f2oYtdk78lsPzDuAFXELCPxhO2MY",
    ),
    // 5G
    (
        "UVkLelFRQNLXhMhWCGaP3--Mgv0fW-UkIVVKDcPQM-0",
        "4MF9qJBKcn2K4b82v4p5Jg0BLwDU2AiI0dC7RP2hbaQ",
    ),
    // 6G
    (
        "sBoXKnakYCyS0yQsuJfd4wJMdA3rshW0xrCq6Twikak",
        "6FwQdDI32tVv7A4t-6cDeRwA93Acfha9_XxIU4_Hf-I",
    ),
    // 7G
    (
        "jlM7b6C_e0YluzBmfAH7YH75-LioD-9bMAYocDGHsqM",
        "c-sdveAzGDZtBp-DpvWQAFPHNjPLBBshxV4ahsH0ALQ",
    ),
    // 8G
    (
        "Ytl3nb7psFNAQnQtOrVMrcHSOJgPzpfbtN2dwdtvs5M",
        "rVrMvZHp2CRP8V13EWfO4KLtUfa752p42lQKag8JlX4",
    ),
    // 9G
    (
        "6mjXtv7fC3GHiTjVHXH4cp4Ky4wsbfiz156KS5CUnuA",
        "KidEyXLJ_OeHAUqWSo6gyE1xT-qk3oI_6FoiSk3QSPo",
    ),
    // 10G
    (
        "zvZtayo6mT5ZEhTR6iI_tUXKbEccSDBuTDYGlATFcj8",
        "h4ZioimqrpBuEjzdnTtMEFkN7Sn-dR7uyjS7qkSvB3M",
    ),
    // 11G
    (
        "PtETt4g7TFkGODedsMIc2hZ0LtAlUEi_QzOR03S8IdE",
        "kJkgmszEyKIkyEOvpPTGigkNBNpemIna4vju_OgqN0A",
    ),
    // 12G
    (
        "dB3VvagX2V5GJlNzIOXVUXmYMCiy-CyZ1QDF7oYk48Q",
        "B3C0apw4X9xWc4NVSIexVI7rkSw1ulynGZX_Is1EgdM",
    ),
    // 13G
    (
        "F3yDeuCsSVphgF3y2F7i_HkuKEtl6tWKmOFdnUYHLAE",
        "Y7tYzU6-pViiQJGttA9OcibuFMOh-03znEO74u_Hv9g",
    ),
    // 14G
    (
        "VOd6ABw4Yrl6dmR_QzbfPPEmrL56BpxeVwkncyTSkgs",
        "9Znxuyn0MXVCEh-MBaLnw3Fx6ndzUJAIG6fIL2DQs3U",
    ),
    // 15G
    (
        "8EVNxpcauuet-zeJmYiCZa4Dr5LeOg7xY2aMY-WbnV8",
        "tbk-41kuLR9OZZTlH5ZD5io7Ic51tfo_R-Wc3g0DTzY",
    ),
    // 16G
    (
        "dqlNE4prQYWLghximDYxX80oOS7_bKA4petHh-EnfG4",
        "qYX-YTQfJg5ssKG14R6HIIWZoAQPx4uqDp3dckuMURA",
    ),
    // 17G
    (
        "R3dpBMDxzDqcCYS2b3UwGl-mhnjw1kr4uhq840c4pz4",
        "qgBe5rW5VyhiMYVld2SOg4GygEQo1XM_MveH_3Hx_Nw",
    ),
    // 18G
    (
        "EFfgq1eA9HDe_JN40cfIdDe7TG-epVxj2TYmbb14H9o",
        "9vFkWhXL5dyfqbff2W7lp9zBG1xe9PH3jYOzOTxqRaI",
    ),
    // 19G
    (
        "y20oYRAsDCXOObfBcQjFB3gsRSJXiEiVwfx7dKsD7YM",
        "WNdhSyTZ71FcNecQDW1s5KSWcW4w-j4D45FQdSvOzao",
    ),
    // 20G
    (
        "g6Aak3g5W6ubzWoK0DzFbVbmsZJQRlqUojTcTGso2po",
        "duSbbeL3MjSual651hK3XJ8iArtpI_VP-CQKqob2QLg",
    ),
    // 21G
    (
        "MlD89oZjfHsuSshutHO8pTpYITn0KxUj_XY2Tmc5noM",
        "QufDQmZ9NZOXswkNHX64jIl808M7VmqCFd4koHHUjAk",
    ),
    // 22G
    (
        "wN0kGlDUj5n8x6GGptROB2PskEeOHe-ONvXE6VDWevs",
        "goZzLqllSLhBp83G6sBi2Np45XzgPqLWDLzRa9jK7Gw",
    ),
    // 23G
    (
        "DpHHI5wmQNfSij451Fg_pjwLwKXfZKT-Zy5XMEXKeJY",
        "XfZcO1UNuiIaInM7uOC9bX5ogzV156WuE4BGVDFArVU",
    ),
    // 24G
    (
        "20dJGOxirX62Uriwr1haupsvOUcjqxA3duJ9fYwqpMs",
        "hYEdObt0PyhDl5RgewbVK4oknEeDCjfSIdtlbJSnq1U",
    ),
    // 25G
    (
        "OmfiVUsMC7aF9PUtjAf6hEFlL8W3bxskhKTcRfIA1oc",
        "J9Dxhy8fz0Mm2vJnFjr7DYwYivc1p2GKqe0WswL3kyQ",
    ),
    // 26G
    (
        "9XV8ASGFpZnR85WLCuaKpd_9PXjhou7mdBcAGFdlgzE",
        "OTpu0Cx2dbJLEjjR0qCP1QpuXlEI34QL_1M9_nJo3sQ",
    ),
    // 27G
    (
        "GE_6WBnYDVHeui-sRhHzeFdjVb1oPlSr8uIBFzsIg9E",
        "wKZuJ2aI81mkxtkIJsuZlUW97Mxj8EkWINJCwmCQbm8",
    ),
    // 28G
    (
        "ONhvpVtP0VhsXwX656z8TTbL3Pf6YhKTOSRvacQwDk4",
        "P5O4Wkq9Dyd_9qaJCecCLvi5_LuR2Ju3n5MNwP9p5Hs",
    ),
    // 29G
    (
        "1tM63voZWwenw22gkIU7jP2M0caItYpB3t1pPRx4Te8",
        "hKq6Fu4ZXX4_eCRfVYpdywmhZqtLle3tVQwSRZPRvKY",
    ),
    // 30G
    (
        "QJ-NohrqI2pfWhkE0DEMHGGSpn0NoIk2MZhpqK0IOKM",
        "cNz3sc8AjlcOJucr071A9z6ZoOwWKmeT4WPSxyoej1o",
    ),
    // 31G
    (
        "MB2eUC3H4F2oXaAmp66aoPrJ231SqVs-Pj-aoKG0W4s",
        "ZVG29rMGEiPg0jwCawF9cimNmuRoh8ph1Y22rqF-4mc",
    ),
    // 32G
    (
        "I3fH1pCiQspsRQdOjqW-76pVf9W2g3HZ0Udb1Sp-0OE",
        "R6E_uYQTpDk_jZDpv5AbfmZYps3s9GcW58Bnsd240rI",
    ),
    // 33G
    (
        "mAfWmfzYE1b6mqJbidnTTqA7ClM6qHL9ZcEA88ss15M",
        "wqWc3MqxG_KGoBpNHQkbL__mMLlsWHhTL2v5JHljSvQ",
    ),
    // 34G
    (
        "L55uv3F97xGNGgkvzpcTORnPLTG3-L5s-3_b4WggmZ4",
        "eu6q2FMviCHjyxoU0PUk9haC0pUK7eoNdWuIAwa-Cy8",
    ),
];

/// The labels of the fixture's kids (`<label>-<t>`), in table order: each
/// tenant has its own block of [`P256_POINTS`], so no two kids of the
/// fixture share a point. `r0` to `r7` are the replicas of the race tests,
/// `w0` to `w3` and `w100` the waiters and the holder of the blocked tests.
const KID_LABELS: [&str; 17] = [
    "old", "new", "next", "other", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "w0", "w1",
    "w2", "w3", "w100",
];

/// The P-256 public point (`x`, `y`) of the key with `kid`: a real point
/// on the curve, distinct per kid. An on-curve check such as the one #97
/// adds to `skyoauth_service::jwk` rejects only off-curve points, and
/// `check_version_overlap` refuses one key under two kids, so neither would
/// stop these uploads if the registry write path gained JWK validation:
/// they would still reach the lifecycle assertions.
fn point(kid: &str) -> (&'static str, &'static str) {
    let (label, suffix) = kid.rsplit_once('-').expect("a kid is <label>-<t>");
    let index = KID_LABELS
        .iter()
        .position(|known| *known == label)
        .unwrap_or_else(|| panic!("{kid}: no P-256 point for this label"));
    let block = match suffix {
        "a" => 0,
        "b" => 1,
        _ => panic!("{kid}: no P-256 point for this tenant"),
    };
    let point = P256_POINTS[block * KID_LABELS.len() + index];
    assert!(on_p256(point), "{kid}: not a point on P-256");
    point
}

/// A 256-bit integer as four 64-bit limbs, least significant first.
type U256 = [u64; 4];

/// The P-256 field prime `p` and curve coefficient `b` (SEC 2 section
/// 2.4.2; `a` is `-3`).
const P256_P: U256 = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
const P256_B: U256 = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// Whether (`x`, `y`), unpadded base64url of 32 octets each, is a point on
/// P-256: both coordinates below `p` and `y^2 = x^3 - 3x + b (mod p)`.
/// Plain 256-bit arithmetic, so no bignum dependency.
fn on_p256((x, y): (&str, &str)) -> bool {
    let (x, y) = (decode_u256(x), decode_u256(y));
    if !(less(&x, &P256_P) && less(&y, &P256_P)) {
        return false;
    }
    let cube = mul_mod(&mul_mod(&x, &x), &x);
    let three_x = add_mod(&add_mod(&x, &x), &x);
    mul_mod(&y, &y) == add_mod(&sub_mod(&cube, &three_x), &P256_B)
}

/// Unpadded canonical base64url of exactly 32 octets, as a [`U256`].
fn decode_u256(text: &str) -> U256 {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut bytes, mut buffer, mut bits) = (Vec::with_capacity(32), 0_u32, 0);
    for c in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|&known| known == c)
            .unwrap_or_else(|| panic!("{text}: not base64url"));
        buffer = buffer << 6 | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    assert_eq!((bytes.len(), buffer), (32, 0), "{text}: not 32 octets");
    let mut limbs = [0; 4];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.rchunks(8)) {
        *limb = u64::from_be_bytes(chunk.try_into().unwrap());
    }
    limbs
}

fn less(a: &U256, b: &U256) -> bool {
    (0..4)
        .rev()
        .find(|&i| a[i] != b[i])
        .is_some_and(|i| a[i] < b[i])
}

/// `a + b` modulo 2^256, and whether it carried out.
fn add_raw(a: &U256, b: &U256) -> (U256, bool) {
    let (mut sum, mut carry) = ([0; 4], false);
    for i in 0..4 {
        let (partial, first) = a[i].overflowing_add(b[i]);
        let (total, second) = partial.overflowing_add(u64::from(carry));
        sum[i] = total;
        carry = first || second;
    }
    (sum, carry)
}

/// `a - b` modulo 2^256.
fn sub_raw(a: &U256, b: &U256) -> U256 {
    let (mut difference, mut borrow) = ([0; 4], false);
    for i in 0..4 {
        let (partial, first) = a[i].overflowing_sub(b[i]);
        let (total, second) = partial.overflowing_sub(u64::from(borrow));
        difference[i] = total;
        borrow = first || second;
    }
    difference
}

/// `a + b mod p`, for `a` and `b` below `p`.
fn add_mod(a: &U256, b: &U256) -> U256 {
    let (sum, carry) = add_raw(a, b);
    if carry || !less(&sum, &P256_P) {
        sub_raw(&sum, &P256_P)
    } else {
        sum
    }
}

/// `a - b mod p`, for `a` and `b` below `p`.
fn sub_mod(a: &U256, b: &U256) -> U256 {
    let difference = sub_raw(a, b);
    if less(a, b) {
        add_raw(&difference, &P256_P).0
    } else {
        difference
    }
}

/// `a * b mod p`, for `a` below `p`: double and add over the bits of `b`.
fn mul_mod(a: &U256, b: &U256) -> U256 {
    let mut product = [0; 4];
    for bit in (0..256).rev() {
        product = add_mod(&product, &product);
        if b[bit / 64] >> (bit % 64) & 1 == 1 {
            product = add_mod(&product, a);
        }
    }
    product
}

/// An enabled version `<base>_<t>` of `keyset` holding one public P-256
/// key with the kid `<label>-<t>` and its own point from [`point`], from
/// `effective_micros` to `expires_at`. The set must pass the service's JWK
/// Set validation (`skyoauth_service::jwk::parse_jwk_set`, which
/// `trust::validate_upload` runs; with #97 it also checks the point), so no
/// test here relies on the registry accepting a malformed key.
fn version(
    side: Side,
    base: &str,
    keyset: &str,
    label: &str,
    effective_micros: u64,
    expires_at: Option<SystemTime>,
) -> NewTrustKeysetVersion {
    let kid = format!("{label}-{}", side.suffix);
    let (x, y) = point(&kid);
    let public_jwks = json!({
        "keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                  "kid": kid, "x": x, "y": y}]
    });
    if let Err(refusal) = parse_jwk_set(&public_jwks, DEFAULT_ALLOWED_ALGORITHMS) {
        panic!("{kid}: the fixture's JWK Set is refused: {refusal:?}");
    }
    NewTrustKeysetVersion {
        id: side.id(base),
        tenant_id: side.tenant.into(),
        keyset_id: keyset.into(),
        public_jwks: object(public_jwks),
        fingerprint: format!("sha256:{kid}"),
        effective_at: at(effective_micros),
        expires_at,
        status: Status::Enabled,
        provenance: object(json!({"uploaded_by": "adm_trust", "file": format!("{kid}.jwks.json")})),
    }
}

/// The stored row of `new` at `status` and `revision`, with its times as
/// given: every time a test compares this with is a whole microsecond.
fn stored(new: &NewTrustKeysetVersion, status: Status, revision: i64) -> TrustKeysetVersion {
    TrustKeysetVersion {
        id: new.id.clone(),
        tenant_id: new.tenant_id.clone(),
        keyset_id: new.keyset_id.clone(),
        public_jwks: new.public_jwks.clone(),
        fingerprint: new.fingerprint.clone(),
        effective_at: new.effective_at,
        expires_at: new.expires_at,
        status,
        provenance: new.provenance.clone(),
        revision,
    }
}

fn tenant(side: Side) -> NewTenant {
    NewTenant {
        id: side.tenant.into(),
        name: "Example".into(),
        secret_namespace: side.id("ns"),
        status: Status::Enabled,
    }
}

fn keyset(side: Side, id: String, name: &str) -> NewTrustKeyset {
    NewTrustKeyset {
        id,
        tenant_id: side.tenant.into(),
        name: name.into(),
        status: Status::Enabled,
    }
}

/// The `uploaded_jwks` source on [`Side::keyset`].
fn uploaded_source(side: Side) -> NewTrustSource {
    NewTrustSource {
        id: side.source(),
        tenant_id: side.tenant.into(),
        name: "partner".into(),
        kind: TrustSourceKind::UploadedJwks,
        exact_issuer: PARTNER_ISSUER.into(),
        discovery_url: None,
        jwks_keyset_id: Some(side.keyset()),
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: strings(&["https://skyoauth.example"]),
        algorithms: Some(strings(&["ES256"])),
        proof_bounds: object(json!({"max_age_seconds": 300})),
        assertion_profile: AssertionProfile::ReusableJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::Reusable,
        status: Status::Enabled,
    }
}

/// Tenants, workloads, keysets with their first versions, sources,
/// bindings and grants (module docs).
async fn fixture() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    for side in [A, B] {
        let t = side.tenant;
        registry::test_support::create_tenant(&pool, &tenant(side))
            .await
            .unwrap();
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: side.workload(),
                tenant_id: t.into(),
                kind: PrincipalKind::Workload,
                name: "release".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        for (id, name) in [(side.keyset(), "partner"), (side.other_keyset(), "other")] {
            registry::test_support::create_trust_keyset(&pool, &keyset(side, id, name))
                .await
                .unwrap();
        }
        for new in [side.old(), side.other()] {
            registry::test_support::create_trust_keyset_version(&pool, &new)
                .await
                .unwrap();
        }
        registry::test_support::create_trust_source(&pool, &uploaded_source(side))
            .await
            .unwrap();
        registry::test_support::create_principal_binding(
            &pool,
            &NewPrincipalBinding {
                id: side.binding(),
                tenant_id: t.into(),
                name: "release".into(),
                trust_source_id: side.source(),
                profile: BindingProfile::GenericProduction,
                claim_match_policy: [("sub".to_string(), "pipeline:partner/release".to_string())]
                    .into(),
                workload_principal_id: side.workload(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        registry::test_support::create_service_grant(
            &pool,
            &NewServiceGrant {
                id: side.grant(),
                tenant_id: t.into(),
                name: "release".into(),
                actor_principal_id: side.workload(),
                target_service_id: None,
                mode: GrantMode::Direct,
                scopes: strings(&["read"]),
                default_scopes: Some(strings(&["read"])),
                resource_constraints: JsonObject::new(),
                max_ttl: 300,
                valid_until: None,
                status: Status::Enabled,
                activation_state: ActivationState::NotRequired,
                allowed_binding_ids: vec![side.binding()],
                resource_server_ids: Vec::new(),
            },
        )
        .await
        .unwrap();
    }
    (db, pool)
}

/// The records a rotation must leave alone: the parent keyset and the
/// source, binding and grant that hang off it, read by ID.
#[derive(Debug, Clone, PartialEq)]
struct Lineage {
    keyset: TrustKeyset,
    source: TrustSource,
    binding: PrincipalBinding,
    grant: ServiceGrant,
}

async fn lineage(pool: &PgPool, side: Side) -> Lineage {
    let t = side.tenant;
    Lineage {
        keyset: registry::get_trust_keyset(pool, t, &side.keyset())
            .await
            .unwrap(),
        source: registry::get_trust_source(pool, t, &side.source())
            .await
            .unwrap(),
        binding: registry::get_principal_binding(pool, t, &side.binding())
            .await
            .unwrap(),
        grant: registry::get_service_grant(pool, t, &side.grant())
            .await
            .unwrap(),
    }
}

/// The versions of `keyset` as `side` lists them.
async fn versions(pool: &PgPool, side: Side, keyset: &str) -> Vec<TrustKeysetVersion> {
    registry::list_trust_keyset_versions(pool, side.tenant, keyset, Page::first(MAX_PAGE_SIZE))
        .await
        .unwrap()
}

/// One tenant's keysets with their versions, sources, bindings and grants,
/// as `Debug` text.
async fn tenant_snapshot(pool: &PgPool, side: Side) -> Vec<String> {
    let all = Page::first(MAX_PAGE_SIZE);
    let t = side.tenant;
    let keysets = registry::list_trust_keysets(pool, t, all).await.unwrap();
    let mut out = vec![format!("{keysets:?}")];
    for keyset in &keysets {
        out.push(format!("{:?}", versions(pool, side, &keyset.id).await));
    }
    out.push(format!(
        "{:?}",
        registry::list_trust_sources(pool, t, all).await.unwrap()
    ));
    out.push(format!(
        "{:?}",
        registry::list_principal_bindings(pool, t, all)
            .await
            .unwrap()
    ));
    out.push(format!(
        "{:?}",
        registry::list_service_grants(pool, t, all).await.unwrap()
    ));
    out
}

/// Both tenants' [`tenant_snapshot`]s. Equal snapshots before and after a
/// refused step show that it wrote nothing: no row and no revision changed.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut out = tenant_snapshot(pool, A).await;
    out.extend(tenant_snapshot(pool, B).await);
    out
}

/// A refusal by a constraint, as its typed fields: the variant
/// [`RegistryError::Invariant`] with its kind and constraint name. The
/// `Display` text is never compared.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    kind: InvariantKind,
    constraint: &'static str,
}

#[track_caller]
fn refusal<T: Debug>(result: Result<T, RegistryError>) -> Refusal {
    match result {
        Err(RegistryError::Invariant {
            kind,
            constraint: Some(constraint),
        }) => Refusal { kind, constraint },
        other => panic!("expected RegistryError::Invariant with a constraint: {other:?}"),
    }
}

/// The constraint of an `AlreadyExists`, the variant checked by match.
#[track_caller]
fn already_exists<T: Debug>(result: Result<T, RegistryError>) -> &'static str {
    match result {
        Err(RegistryError::AlreadyExists { constraint }) => constraint,
        other => panic!("expected RegistryError::AlreadyExists: {other:?}"),
    }
}

#[track_caller]
fn assert_not_found<T: Debug>(result: Result<T, RegistryError>) {
    assert!(matches!(result, Err(RegistryError::NotFound)), "{result:?}");
}

#[track_caller]
fn assert_stale<T: Debug>(result: Result<T, RegistryError>) {
    assert!(
        matches!(result, Err(RegistryError::StaleRevision)),
        "{result:?}"
    );
}

const VALIDITY_CHECK: Refusal = Refusal {
    kind: InvariantKind::Check,
    constraint: "trust_keyset_version_validity_check",
};
const KEYSET_KEY: Refusal = Refusal {
    kind: InvariantKind::ForeignKey,
    constraint: "trust_keyset_version_keyset_id_fkey",
};
const VERSION_PKEY: &str = "trust_keyset_version_pkey";

/// The status replica `r` sets in the races: `disabled` for even `r`,
/// `enabled` for odd `r`.
fn status_of(replica: usize) -> Status {
    if replica.is_multiple_of(2) {
        Status::Disabled
    } else {
        Status::Enabled
    }
}

#[tokio::test]
async fn a04_pos_rotation_overlaps_versions_and_keeps_every_id() {
    let (db, pool) = fixture().await;
    for (side, other) in DIRECTIONS {
        let t = side.tenant;
        let before = lineage(&pool, side).await;
        let sibling_before = registry::get_trust_keyset(&pool, t, &side.other_keyset())
            .await
            .unwrap();
        let other_before = tenant_snapshot(&pool, other).await;
        // The fixture's lineage: the source names the parent, the binding
        // the source, the grant the binding; all at revision 1.
        assert_eq!(before.keyset.id, side.keyset());
        assert_eq!(before.source.jwks_keyset_id, Some(side.keyset()));
        assert_eq!(before.binding.trust_source_id, side.source());
        assert_eq!(before.grant.allowed_binding_ids, [side.binding()]);
        assert_eq!(
            (
                before.keyset.revision,
                before.source.revision,
                before.binding.revision,
                before.grant.revision
            ),
            (1, 1, 1, 1)
        );
        let old = stored(&side.old(), Status::Enabled, 1);
        assert_eq!(
            versions(&pool, side, &side.keyset()).await,
            std::slice::from_ref(&old)
        );

        // The new version, staged disabled, then enabled: two versions of
        // one parent enabled at once, listed by ID, each exactly as
        // uploaded, windows included.
        let staged = registry::test_support::create_trust_keyset_version(&pool, &side.incoming())
            .await
            .unwrap();
        assert_eq!(staged, stored(&side.incoming(), Status::Disabled, 1));
        let new = registry::test_support::update_trust_keyset_version(
            &pool,
            t,
            &side.incoming().id,
            1,
            Status::Enabled,
        )
        .await
        .unwrap();
        assert_eq!(new, stored(&side.incoming(), Status::Enabled, 2));
        assert_eq!(
            registry::get_trust_keyset_version(&pool, t, &new.id)
                .await
                .unwrap(),
            new
        );
        let overlap = versions(&pool, side, &side.keyset()).await;
        assert_eq!(overlap, [new.clone(), old.clone()]);
        // The stored windows overlap from T1 to T2, explicitly.
        assert_eq!(
            (overlap[1].effective_at, overlap[0].effective_at),
            (at(T0), at(T1))
        );
        assert_eq!(
            (overlap[1].expires_at, overlap[0].expires_at),
            (Some(at(T2)), Some(at(T3)))
        );
        assert_eq!(lineage(&pool, side).await, before);

        // The old version retired, and an open-ended one after the new.
        let retired = registry::test_support::update_trust_keyset_version(
            &pool,
            t,
            &old.id,
            1,
            Status::Disabled,
        )
        .await
        .unwrap();
        assert_eq!(retired, stored(&side.old(), Status::Disabled, 2));
        let next = registry::test_support::create_trust_keyset_version(&pool, &side.next())
            .await
            .unwrap();
        assert_eq!(next, stored(&side.next(), Status::Enabled, 1));
        let rotated = [new.clone(), next.clone(), retired.clone()];
        assert_eq!(versions(&pool, side, &side.keyset()).await, rotated);
        assert_eq!(lineage(&pool, side).await, before);

        // The parent disabled and re-enabled: its own revision moves, its
        // ID and name do not, and no version changes.
        let changes = |status| TrustKeysetChanges {
            name: before.keyset.name.clone(),
            status,
        };
        let disabled = registry::test_support::update_trust_keyset(
            &pool,
            t,
            &side.keyset(),
            1,
            &changes(Status::Disabled),
        )
        .await
        .unwrap();
        assert_eq!(
            disabled,
            TrustKeyset {
                status: Status::Disabled,
                revision: 2,
                ..before.keyset.clone()
            }
        );
        assert_eq!(versions(&pool, side, &side.keyset()).await, rotated);
        let reenabled = registry::test_support::update_trust_keyset(
            &pool,
            t,
            &side.keyset(),
            2,
            &changes(Status::Enabled),
        )
        .await
        .unwrap();
        assert_eq!(
            reenabled,
            TrustKeyset {
                revision: 3,
                ..before.keyset.clone()
            }
        );
        assert_eq!(versions(&pool, side, &side.keyset()).await, rotated);
        assert_eq!(
            lineage(&pool, side).await,
            Lineage {
                keyset: reenabled,
                ..before.clone()
            }
        );

        // The tenant's other keyset (every column, its revision included)
        // and its version, and the other tenant, are untouched.
        assert_eq!(
            registry::get_trust_keyset(&pool, t, &side.other_keyset())
                .await
                .unwrap(),
            sibling_before
        );
        assert_eq!(
            (sibling_before.status, sibling_before.revision),
            (Status::Enabled, 1)
        );
        assert_eq!(
            versions(&pool, side, &side.other_keyset()).await,
            [stored(&side.other(), Status::Enabled, 1)]
        );
        assert_eq!(tenant_snapshot(&pool, other).await, other_before);
    }
    db.drop([pool]).await;
}

/// 8 replicas per round, 3 fresh databases (module docs).
#[tokio::test(flavor = "multi_thread")]
async fn a04_pos_concurrent_uploads_add_overlapping_versions_under_one_parent() {
    const REPLICAS: usize = 8;
    const DATABASES: usize = 3;
    // Replica r's version: its own window, each starting r microseconds
    // after T1 and overlapping the old version's and every other one's.
    let request = |replica: usize| {
        version(
            A,
            &format!("kv_r{replica}"),
            &A.keyset(),
            &format!("r{replica}"),
            T1 + replica as u64,
            Some(at(T3)),
        )
    };
    for round in 0..DATABASES {
        let (db, pool) = fixture().await;
        let before = lineage(&pool, A).await;
        let other_before = tenant_snapshot(&pool, B).await;
        let replicas = Replicas::start(&db, REPLICAS).await;
        let outcomes = replicas
            .race(move |replica, mut conn| async move {
                registry::test_support::create_trust_keyset_version(&mut *conn, &request(replica))
                    .await
            })
            .await;
        let mut expected = vec![stored(&A.old(), Status::Enabled, 1)];
        for (replica, outcome) in outcomes.into_iter().enumerate() {
            let row =
                outcome.unwrap_or_else(|err| panic!("round {round}, replica {replica}: {err:?}"));
            assert_eq!(
                row,
                stored(&request(replica), Status::Enabled, 1),
                "round {round}"
            );
            expected.push(row);
        }
        // `kv_old_a` sorts before `kv_r0_a`; the replicas' IDs in order.
        assert_eq!(
            versions(&pool, A, &A.keyset()).await,
            expected,
            "round {round}"
        );
        assert_eq!(lineage(&pool, A).await, before, "round {round}");
        assert_eq!(
            tenant_snapshot(&pool, B).await,
            other_before,
            "round {round}"
        );
        db.drop(std::iter::once(pool).chain(replicas.into_pools()))
            .await;
    }
}

/// The keys of the operators of [`gate_on`].
const FIRST_KEY: &str = "spki-sha256:first";
const SEC_KEY: &str = "spki-sha256:sec";
const TRUST_KEY: &str = "spki-sha256:trust-a";

/// The approve's clock, set by the test.
struct FixedClock(SystemTime);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// One enabled operator `admin` with the credential `crd_<admin>` (`key`)
/// and one enabled binding `rb_<admin>`.
async fn operator(pool: &PgPool, admin: &str, key: &str, role: AdminRole, tenant: Option<&str>) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(T0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{admin}"),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{admin}"),
            admin_id: admin.into(),
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// [`operators`], then [`turn_gate_on`] at `T0`. Every time is before `T1`.
async fn gate_on(pool: &PgPool) {
    operators(pool).await;
    turn_gate_on(pool, at(T0)).await;
}

/// Bootstraps the instance (its operator `adm_first`, instance
/// `security_admin`, [`FIRST_KEY`]; the policy row with both flags off)
/// and adds `adm_sec` ([`SEC_KEY`]), instance `security_admin`, and
/// `adm_trust_a` ([`TRUST_KEY`]), `trust_admin` of `ten_a`. A gated write
/// is then applied at once (`widening_second_approver` off). Every time is
/// `T0`.
async fn operators(pool: &PgPool) {
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: "019a9f3c-5b2e-7c41-9d8e-0123456789ab",
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: FIRST_KEY,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &[0x11; 32],
            audit_event_id: "aud_bootstrap",
            now: at(T0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    operator(pool, "adm_sec", SEC_KEY, AdminRole::SecurityAdmin, None).await;
    operator(
        pool,
        "adm_trust_a",
        TRUST_KEY,
        AdminRole::TrustAdmin,
        Some("ten_a"),
    )
    .await;
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(!policy.widening_second_approver && !policy.single_actor_mode);
}

/// Turns `widening_second_approver` on through the second-approver flow:
/// `adm_first` requests it at `now` and `adm_sec` approves it two
/// microseconds later (A48's toggle; `single_actor_mode` stays off). A
/// gated write then goes pending.
async fn turn_gate_on(pool: &PgPool, now: SystemTime) {
    let mut transaction = pool.begin().await.unwrap();
    let toggle = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity: FIRST_KEY,
            // Turning the setting off needs it (the user's ruling,
            // 2026-11-24); this request turns it on, which is never
            // widening, so the flag is accepted and ignored (D2).
            acknowledge_widening: true,
            operation_id: "op_gate",
            event_id: "evt_op_gate",
            now,
        },
        1,
        true,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let Gated::Pending(toggle) = toggle else {
        panic!("the toggle is not pending: {toggle:?}");
    };
    approve(
        pool,
        INSTANCE_PATH,
        "op_gate",
        &toggle,
        now + Duration::from_micros(2),
    )
    .await;
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(policy.widening_second_approver && !policy.single_actor_mode);
}

const INSTANCE_PATH: ApprovalScope<'static> = ApprovalScope::Instance;

/// Prepares (at `now` less a microsecond) and approves the operation `op`
/// on `scope` by `adm_sec`, echoing `pending`, with the clock at `now`, in
/// a transaction committed on success.
async fn approve(
    pool: &PgPool,
    scope: ApprovalScope<'_>,
    op: &str,
    pending: &PendingOperation,
    now: SystemTime,
) -> Applied {
    let before = now - Duration::from_micros(1);
    let prepared = prepare_approval(pool, SEC_KEY, scope, op, DEFAULT_ALLOWED_ALGORITHMS, before)
        .await
        .unwrap();
    let (approve_operation_id, approve_event_id, write_event_id) = (
        format!("appr_{op}"),
        format!("evt_appr_{op}"),
        format!("evt_write_{op}"),
    );
    let mut transaction = pool.begin().await.unwrap();
    let applied = approve_operation(
        &mut transaction,
        SEC_KEY,
        scope,
        &prepared,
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
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    applied
}

#[tokio::test]
async fn a04_pos_a_gated_version_create_waits_for_a_second_approver() {
    let (db, pool) = fixture().await;
    gate_on(&pool).await;
    let before = lineage(&pool, A).await;
    let other_before = tenant_snapshot(&pool, B).await;
    let old = versions(&pool, A, &A.keyset()).await;

    // The new version that overlaps the old one, uploaded enabled.
    let upload = version(A, "kv_gated", &A.keyset(), "new", T1, Some(at(T3)));
    let keys = validate_upload(
        Value::Object(upload.public_jwks.clone()),
        DEFAULT_ALLOWED_ALGORITHMS,
    )
    .await
    .unwrap();
    let new = NewKeysetVersion {
        id: &upload.id,
        tenant_id: A.tenant,
        keyset_id: &upload.keyset_id,
        keys: &keys,
        effective_at: upload.effective_at,
        expires_at: upload.expires_at,
        status: Status::Enabled,
        provenance: &upload.provenance,
    };
    let mut transaction = pool.begin().await.unwrap();
    let gated = submit_create_version(
        &mut transaction,
        &Submission {
            public_identity: TRUST_KEY,
            acknowledge_widening: true,
            operation_id: "op_kv",
            event_id: "evt_op_kv",
            now: at(T0 + 10),
        },
        &new,
        DEFAULT_ALLOWED_ALGORITHMS,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();

    // Pending: no version is written, and nothing else changes.
    let Gated::Pending(pending) = gated else {
        panic!("the create is not pending: {gated:?}");
    };
    assert_eq!(pending.kind, OperationKind::TrustKeysetVersionCreate);
    assert_eq!(pending.expected_revision, 0);
    assert_not_found(registry::get_trust_keyset_version(&pool, A.tenant, &upload.id).await);
    assert_eq!(versions(&pool, A, &A.keyset()).await, old);
    assert_eq!(lineage(&pool, A).await, before);

    // Another operator's approval, an instance security_admin's, on the
    // tenant's path writes it as uploaded: the window to the microsecond,
    // enabled, the projection and fingerprint the upload validated to, and
    // the provenance.
    let applied = approve(
        &pool,
        ApprovalScope::Tenant(A.tenant),
        "op_kv",
        &pending,
        at(T0 + 20),
    )
    .await;
    let written = registry::get_trust_keyset_version(&pool, A.tenant, &upload.id)
        .await
        .unwrap();
    assert_eq!(applied, Applied::KeysetVersion(written.clone()));
    let projection: JsonObject = serde_json::from_str(keys.public_json()).unwrap();
    assert_eq!(
        written,
        TrustKeysetVersion {
            public_jwks: projection,
            fingerprint: keys.fingerprint().as_str().into(),
            ..stored(&upload, Status::Enabled, 1)
        }
    );
    let mut expected = old.clone();
    expected.insert(0, written);
    assert_eq!(versions(&pool, A, &A.keyset()).await, expected);
    // The parent, source, binding and grant keep their IDs, columns and
    // revisions, and the other tenant is unchanged.
    assert_eq!(lineage(&pool, A).await, before);
    assert_eq!(tenant_snapshot(&pool, B).await, other_before);
    db.drop([pool]).await;
}

#[tokio::test]
async fn a04_neg_empty_or_inverted_windows_are_refused() {
    let (db, pool) = fixture().await;
    let sub_micro = Duration::from_nanos(999);
    for side in [A, B] {
        let refused: [(&str, SystemTime, Option<SystemTime>); 4] = [
            ("an expiry equal to the start", at(T1), Some(at(T1))),
            (
                "an expiry one microsecond before the start",
                at(T1),
                Some(at(T1 - 1)),
            ),
            ("an expiry before the start", at(T2), Some(at(T1))),
            (
                "an expiry 999 ns after the start, empty in whole microseconds",
                at(T1),
                Some(at(T1) + sub_micro),
            ),
        ];
        for (label, effective_at, expires_at) in refused {
            for status in [Status::Enabled, Status::Disabled] {
                let before = snapshot(&pool).await;
                let new = NewTrustKeysetVersion {
                    effective_at,
                    expires_at,
                    status,
                    ..side.incoming()
                };
                assert_eq!(
                    refusal(registry::test_support::create_trust_keyset_version(&pool, &new).await),
                    VALIDITY_CHECK,
                    "{side:?}, {label}, {status:?}"
                );
                assert_not_found(
                    registry::get_trust_keyset_version(&pool, side.tenant, &new.id).await,
                );
                assert_eq!(
                    snapshot(&pool).await,
                    before,
                    "{side:?}, {label}, {status:?}"
                );
            }
        }

        // The boundaries the check lets through, stored as truncated.
        let accepted: [(&str, SystemTime, Option<SystemTime>, SystemTime); 3] = [
            ("one microsecond", at(T1), Some(at(T1 + 1)), at(T1)),
            (
                "a start whose nanoseconds truncate",
                at(T1) + sub_micro,
                Some(at(T1 + 1)),
                at(T1),
            ),
            ("open-ended", at(T1), None, at(T1)),
        ];
        for (n, (label, effective_at, expires_at, stored_start)) in accepted.into_iter().enumerate()
        {
            let new = NewTrustKeysetVersion {
                id: side.id(&format!("kv_edge{n}")),
                effective_at,
                expires_at,
                ..side.incoming()
            };
            let row = registry::test_support::create_trust_keyset_version(&pool, &new)
                .await
                .unwrap_or_else(|err| panic!("{side:?}, {label}: {err:?}"));
            let expected = NewTrustKeysetVersion {
                effective_at: stored_start,
                ..new
            };
            assert_eq!(
                row,
                stored(&expected, Status::Disabled, 1),
                "{side:?}, {label}"
            );
        }
    }
    db.drop([pool]).await;
}

#[tokio::test]
async fn a04_neg_stale_or_foreign_rotation_steps_change_nothing() {
    let (db, pool) = fixture().await;
    let before = snapshot(&pool).await;
    for (owner, intruder) in DIRECTIONS {
        let old = owner.old().id;
        let label = format!("{owner:?} by {intruder:?}");
        // Any revision but the current one, 1, is stale, in either
        // direction of status.
        for expected in [0, 2, -1, i64::MIN, i64::MAX] {
            for status in [Status::Disabled, Status::Enabled] {
                assert_stale(
                    registry::test_support::update_trust_keyset_version(
                        &pool,
                        owner.tenant,
                        &old,
                        expected,
                        status,
                    )
                    .await,
                );
            }
        }
        // The other tenant finds nothing, whatever the revision, the
        // current one included.
        for expected in [1, 2, i64::MAX] {
            assert_not_found(
                registry::test_support::update_trust_keyset_version(
                    &pool,
                    intruder.tenant,
                    &old,
                    expected,
                    Status::Disabled,
                )
                .await,
            );
        }
        assert_not_found(registry::get_trust_keyset_version(&pool, intruder.tenant, &old).await);
        assert!(
            versions(&pool, intruder, &owner.keyset()).await.is_empty(),
            "{label}"
        );
        assert_not_found(
            registry::test_support::update_trust_keyset_version(
                &pool,
                owner.tenant,
                &owner.id("kv_missing"),
                1,
                Status::Disabled,
            )
            .await,
        );

        // An upload into the other tenant's keyset, or into none.
        for keyset_id in [owner.keyset(), intruder.id("ks_missing")] {
            let foreign = NewTrustKeysetVersion {
                keyset_id,
                ..intruder.incoming()
            };
            assert_eq!(
                refusal(registry::test_support::create_trust_keyset_version(&pool, &foreign).await),
                KEYSET_KEY,
                "{label}"
            );
        }
        // An upload that reuses a version ID, the other tenant's included:
        // IDs are global, so neither shadows the existing version.
        for uploader in [owner, intruder] {
            let reuse = NewTrustKeysetVersion {
                id: old.clone(),
                ..uploader.incoming()
            };
            assert_eq!(
                already_exists(
                    registry::test_support::create_trust_keyset_version(&pool, &reuse).await
                ),
                VERSION_PKEY,
                "{label}"
            );
        }
        assert_eq!(snapshot(&pool).await, before, "{label}");
    }

    // The version's revision is its own: once the parent is at revision 2,
    // a step at the parent's revision is stale, one at the version's
    // applies and moves only the version's, and its replay is stale.
    for side in [A, B] {
        let t = side.tenant;
        let parent = registry::test_support::update_trust_keyset(
            &pool,
            t,
            &side.keyset(),
            1,
            &TrustKeysetChanges {
                name: "partner".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        assert_eq!(parent.revision, 2);
        let old = side.old().id;
        assert_stale(
            registry::test_support::update_trust_keyset_version(
                &pool,
                t,
                &old,
                2,
                Status::Disabled,
            )
            .await,
        );
        let step = registry::test_support::update_trust_keyset_version(
            &pool,
            t,
            &old,
            1,
            Status::Disabled,
        )
        .await
        .unwrap();
        assert_eq!(step, stored(&side.old(), Status::Disabled, 2));
        for status in [Status::Disabled, Status::Enabled] {
            assert_stale(
                registry::test_support::update_trust_keyset_version(&pool, t, &old, 1, status)
                    .await,
            );
        }
        assert_eq!(
            registry::get_trust_keyset_version(&pool, t, &old)
                .await
                .unwrap(),
            step
        );
        assert_eq!(lineage(&pool, side).await.keyset, parent);
    }
    db.drop([pool]).await;
}

/// 8 replicas per round, 3 fresh databases (module docs).
#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_concurrent_rotation_steps_have_one_winner() {
    const REPLICAS: usize = 8;
    const DATABASES: usize = 3;
    for round in 0..DATABASES {
        let (db, pool) = fixture().await;
        let before = lineage(&pool, A).await;
        let other_before = tenant_snapshot(&pool, B).await;
        let replicas = Replicas::start(&db, REPLICAS).await;

        // One version's status from its current revision: half disable it,
        // half (re-)enable it.
        let outcomes = replicas
            .race(|replica, mut conn| async move {
                registry::test_support::update_trust_keyset_version(
                    &mut *conn,
                    A.tenant,
                    &A.old().id,
                    1,
                    status_of(replica),
                )
                .await
            })
            .await;
        let winners: Vec<usize> = (0..REPLICAS).filter(|&r| outcomes[r].is_ok()).collect();
        assert_eq!(winners.len(), 1, "round {round}: {outcomes:?}");
        let winner = outcomes[winners[0]].as_ref().unwrap().clone();
        assert_eq!(winner, stored(&A.old(), status_of(winners[0]), 2));
        for (replica, outcome) in outcomes.into_iter().enumerate() {
            if replica != winners[0] {
                assert_stale(outcome);
            }
        }
        assert_eq!(
            registry::get_trust_keyset_version(&pool, A.tenant, &A.old().id)
                .await
                .unwrap(),
            winner,
            "round {round}"
        );

        // One version ID uploaded at once, each with its own window and
        // fingerprint.
        let request = |replica: usize| {
            version(
                A,
                "kv_race",
                &A.keyset(),
                &format!("r{replica}"),
                T1 + replica as u64,
                Some(at(T3)),
            )
        };
        let outcomes = replicas
            .race(move |replica, mut conn| async move {
                registry::test_support::create_trust_keyset_version(&mut *conn, &request(replica))
                    .await
            })
            .await;
        let winners: Vec<usize> = (0..REPLICAS).filter(|&r| outcomes[r].is_ok()).collect();
        assert_eq!(winners.len(), 1, "round {round}: {outcomes:?}");
        let uploaded = outcomes[winners[0]].as_ref().unwrap().clone();
        assert_eq!(uploaded, stored(&request(winners[0]), Status::Enabled, 1));
        for (replica, outcome) in outcomes.into_iter().enumerate() {
            if replica != winners[0] {
                assert_eq!(already_exists(outcome), VERSION_PKEY, "round {round}");
            }
        }
        // `kv_old_a` sorts before `kv_race_a`.
        assert_eq!(
            versions(&pool, A, &A.keyset()).await,
            [winner, uploaded],
            "round {round}"
        );
        assert_eq!(lineage(&pool, A).await, before, "round {round}");
        assert_eq!(
            tenant_snapshot(&pool, B).await,
            other_before,
            "round {round}"
        );
        db.drop(std::iter::once(pool).chain(replicas.into_pools()))
            .await;
    }
}

/// What the holder and the waiters write in
/// `a04_neg_blocked_rotation_steps_follow_the_holder_commit_or_rollback`.
#[derive(Debug, Clone, Copy)]
enum Contested {
    /// A status change of `kv_old_a` from revision 1: [`status_of`] for a
    /// waiter, `disabled` for the holder.
    Step,
    /// An upload of the version ID `kv_blk_a`, with a window of its own.
    Upload,
}

/// The holder's number in [`Contested::write`].
const HOLDER: usize = 100;

impl Contested {
    fn upload(n: usize) -> NewTrustKeysetVersion {
        version(
            A,
            "kv_blk",
            &A.keyset(),
            &format!("w{n}"),
            T1 + n as u64,
            Some(at(T3)),
        )
    }

    /// The write of waiter `n`, or of the holder when `n` is [`HOLDER`].
    async fn write(
        self,
        conn: &mut PgConnection,
        n: usize,
    ) -> Result<TrustKeysetVersion, RegistryError> {
        match self {
            Contested::Step => {
                let status = if n == HOLDER {
                    Status::Disabled
                } else {
                    status_of(n)
                };
                registry::test_support::update_trust_keyset_version(
                    conn,
                    A.tenant,
                    &A.old().id,
                    1,
                    status,
                )
                .await
            }
            Contested::Upload => {
                registry::test_support::create_trust_keyset_version(conn, &Self::upload(n)).await
            }
        }
    }

    /// The row the write of `n` stores when it wins.
    fn row(self, n: usize) -> TrustKeysetVersion {
        match self {
            Contested::Step => {
                let status = if n == HOLDER {
                    Status::Disabled
                } else {
                    status_of(n)
                };
                stored(&A.old(), status, 2)
            }
            Contested::Upload => stored(&Self::upload(n), Status::Enabled, 1),
        }
    }

    fn id(self) -> String {
        match self {
            Contested::Step => A.old().id,
            Contested::Upload => Self::upload(0).id,
        }
    }

    /// Asserts that `outcome` is this write's refusal when it loses.
    #[track_caller]
    fn assert_lost(self, outcome: Result<TrustKeysetVersion, RegistryError>, label: &str) {
        match self {
            Contested::Step => assert!(
                matches!(outcome, Err(RegistryError::StaleRevision)),
                "{label}: {outcome:?}"
            ),
            Contested::Upload => assert_eq!(already_exists(outcome), VERSION_PKEY, "{label}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_blocked_rotation_steps_follow_the_holder_commit_or_rollback() {
    const WAITERS: usize = 4;
    for contested in [Contested::Step, Contested::Upload] {
        for commit in [true, false] {
            let (db, pool) = fixture().await;
            let before = lineage(&pool, A).await;
            let holder_pool = db.pool_with_max_connections(1).await;
            let mut holder_conn = holder_pool.acquire().await.unwrap();
            let holder_pid = rep::backend_pid(&mut holder_conn).await;
            let waiters = Replicas::start(&db, WAITERS).await;
            let pids = waiters.backend_pids().await;

            let mut tx = Connection::begin(&mut *holder_conn).await.unwrap();
            assert_eq!(
                contested.write(&mut tx, HOLDER).await.unwrap(),
                contested.row(HOLDER)
            );
            // Set just before the holder ends: a waiter that finished
            // earlier reads `false`.
            let ending = Arc::new(AtomicBool::new(false));
            let observer = &pool;
            let release = {
                let ending = Arc::clone(&ending);
                async move {
                    rep::wait_until_blocked(observer, &pids, holder_pid).await;
                    ending.store(true, Ordering::SeqCst);
                    if commit {
                        tx.commit().await.unwrap();
                    } else {
                        tx.rollback().await.unwrap();
                    }
                }
            };
            let race = waiters.race({
                let ending = Arc::clone(&ending);
                move |replica, mut conn| {
                    let ending = Arc::clone(&ending);
                    async move {
                        let outcome = contested.write(&mut conn, replica).await;
                        (outcome, ending.load(Ordering::SeqCst))
                    }
                }
            });
            let (results, ()) = tokio::join!(race, release);
            drop(holder_conn);

            let label = format!("{contested:?}, commit {commit}");
            let mut outcomes = Vec::new();
            for (replica, (outcome, after_holder)) in results.into_iter().enumerate() {
                assert!(
                    after_holder,
                    "{label}: replica {replica} finished before the holder ended: {outcome:?}"
                );
                outcomes.push(outcome);
            }
            let winners: Vec<usize> = (0..WAITERS).filter(|&r| outcomes[r].is_ok()).collect();
            let owner = if commit {
                assert_eq!(winners, Vec::<usize>::new(), "{label}: {outcomes:?}");
                HOLDER
            } else {
                assert_eq!(winners.len(), 1, "{label}: {outcomes:?}");
                winners[0]
            };
            for (replica, outcome) in outcomes.into_iter().enumerate() {
                if winners.contains(&replica) {
                    assert_eq!(outcome.unwrap(), contested.row(owner), "{label}");
                } else {
                    contested.assert_lost(outcome, &label);
                }
            }
            assert_eq!(
                registry::get_trust_keyset_version(&pool, A.tenant, &contested.id())
                    .await
                    .unwrap(),
                contested.row(owner),
                "{label}"
            );
            assert_eq!(lineage(&pool, A).await, before, "{label}");
            let pools = [pool, holder_pool].into_iter().chain(waiters.into_pools());
            db.drop(pools).await;
        }
    }
}

// The live kid conflict and the upload checks, through the service's keyset
// write path (`skyoauth_service::trust`) by `adm_trust_a` in `ten_a`.

/// The RFC 7517 appendix A.1 / RFC 7638 section 3.1 RSA modulus (a real
/// 2048-bit key, `e` `AQAB`; the same value as `tests/security/a05.rs` and
/// `service/tests/jwk.rs`).
const RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

/// A P-256 key `kid` with `alg` `ES256` whose point is the one [`point`]
/// gives the fixture kid `point_of`: `ec_key("old-a", "old-a")` is the old
/// version's key, `ec_key("old-a", "r0-a")` the same `kid` with another
/// key, `ec_key("moved-a", "old-a")` the old key under another `kid`. The
/// replica points (`r<n>-a`) are free here: no test below writes a replica.
fn ec_key(kid: &str, point_of: &str) -> Value {
    ec_point_key(kid, point(point_of))
}

fn ec_point_key(kid: &str, (x, y): (&str, &str)) -> Value {
    json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": kid, "x": x, "y": y})
}

/// The RFC 7638 RSA key as `kid`, with `alg`. Its thumbprint does not
/// depend on `alg`, so `RS256` and `PS256` give the same key.
fn rsa_key(kid: &str, alg: &str) -> Value {
    json!({"kty": "RSA", "alg": alg, "kid": kid, "n": RSA_N, "e": "AQAB"})
}

fn key_set(keys: Vec<Value>) -> Value {
    json!({ "keys": keys })
}

/// `key` with `member` set to `value`.
fn with(mut key: Value, member: &str, value: Value) -> Value {
    key.as_object_mut()
        .expect("a key is an object")
        .insert(member.to_owned(), value);
    key
}

/// `key` without `member`.
fn without(mut key: Value, member: &str) -> Value {
    key.as_object_mut()
        .expect("a key is an object")
        .remove(member);
    key
}

/// Unpadded base64url (RFC 4648 section 5), written here so no expected
/// value comes from the validator.
fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut buffer = [0_u8; 3];
        buffer[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from(buffer[0]) << 16 | u32::from(buffer[1]) << 8 | u32::from(buffer[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(bits >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// A synthetic RSA modulus of exactly `bits` bits, odd, with no leading
/// zero octet. The upload checks bound the modulus by its size and parity
/// only (no factoring), so a synthetic value tests them as well as a real
/// key; the overlap tests use the real [`RSA_N`].
fn modulus(bits: usize) -> Vec<u8> {
    let len = bits.div_ceil(8);
    let top = (bits - 1) % 8;
    let mut n = vec![0xa5_u8; len];
    n[0] = (0xa5 & ((1_u16 << (top + 1)) - 1) as u8) | 1 << top;
    n[len - 1] |= 1;
    n
}

/// An RSA key `kid` with `RS256`, the modulus `n` and the exponent `e`.
fn rsa_parts(kid: &str, n: &[u8], e: &[u8]) -> Value {
    json!({"kty": "RSA", "alg": "RS256", "kid": kid, "n": b64url(n), "e": b64url(e)})
}

/// A validity window: its start and its expiry, if any, in microseconds
/// from the Unix epoch (as [`at`] takes them).
type Window = (u64, Option<u64>);

/// One keyset version to create through [`create`]: its keys validated by
/// Stage A ([`validate_upload`]) against the default allowed algorithms.
struct Upload {
    id: String,
    keyset_id: String,
    keys: ValidatedKeyset,
    effective_at: SystemTime,
    expires_at: Option<SystemTime>,
    status: Status,
    provenance: JsonObject,
}

impl Upload {
    fn version(&self) -> NewKeysetVersion<'_> {
        NewKeysetVersion {
            id: &self.id,
            tenant_id: A.tenant,
            keyset_id: &self.keyset_id,
            keys: &self.keys,
            effective_at: self.effective_at,
            expires_at: self.expires_at,
            status: self.status,
            provenance: &self.provenance,
        }
    }

    /// The row a create of it writes, at revision 1: the validated
    /// projection and fingerprint, the window as given (whole
    /// microseconds), the status and the provenance.
    fn stored(&self) -> TrustKeysetVersion {
        TrustKeysetVersion {
            id: self.id.clone(),
            tenant_id: A.tenant.into(),
            keyset_id: self.keyset_id.clone(),
            public_jwks: serde_json::from_str(self.keys.public_json()).unwrap(),
            fingerprint: self.keys.fingerprint().as_str().into(),
            effective_at: self.effective_at,
            expires_at: self.expires_at,
            status: self.status,
            provenance: self.provenance.clone(),
            revision: 1,
        }
    }
}

/// Version `id` of `keyset_id` in `ten_a` with the key set `keys`, over
/// the window from `effective` to `expires`, at `status`.
async fn upload(
    id: &str,
    keyset_id: &str,
    keys: &Value,
    (effective, expires): Window,
    status: Status,
) -> Upload {
    Upload {
        id: id.into(),
        keyset_id: keyset_id.into(),
        keys: validate_upload(keys.clone(), DEFAULT_ALLOWED_ALGORITHMS)
            .await
            .unwrap_or_else(|err| panic!("{id}: the upload is refused: {err:?}")),
        effective_at: at(effective),
        expires_at: expires.map(at),
        status,
        provenance: object(
            json!({"uploaded_by": "adm_trust_a", "file": format!("{id}.jwks.json")}),
        ),
    }
}

/// `adm_trust_a`'s request as operation `op` at `now`, the widening
/// acknowledged; its event is `evt_<op>`.
fn submission<'a>(op: &'a str, event: &'a str, now: SystemTime) -> Submission<'a> {
    Submission {
        public_identity: TRUST_KEY,
        acknowledge_widening: true,
        operation_id: op,
        event_id: event,
        now,
    }
}

/// Stage B: the gated create of `upload` against `allowed`, as operation
/// `op` at `now`, in a transaction committed whatever the outcome, so a
/// refusal also shows that the write's savepoint left nothing behind.
async fn create(
    pool: &PgPool,
    op: &str,
    now: SystemTime,
    upload: &Upload,
    allowed: &[Algorithm],
) -> Result<Gated<TrustKeysetVersion>, KeysetWriteError> {
    let event = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_version(
        &mut transaction,
        &submission(op, &event, now),
        &upload.version(),
        allowed,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// The gated enable of version `id` of `ten_a` at `revision`, as operation
/// `op` at `now`, committed whatever the outcome.
async fn enable(
    pool: &PgPool,
    op: &str,
    now: SystemTime,
    id: &str,
    revision: i64,
) -> Result<Gated<TrustKeysetVersion>, KeysetWriteError> {
    let event = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_enable_version(
        &mut transaction,
        &submission(op, &event, now),
        A.tenant,
        id,
        revision,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

#[track_caller]
fn applied<T: Debug>(result: Result<Gated<T>, KeysetWriteError>) -> T {
    match result {
        Ok(Gated::Applied(row)) => row,
        other => panic!("expected Gated::Applied: {other:?}"),
    }
}

#[track_caller]
fn pending<T: Debug>(result: Result<Gated<T>, KeysetWriteError>) -> PendingOperation {
    match result {
        Ok(Gated::Pending(operation)) => operation,
        other => panic!("expected Gated::Pending: {other:?}"),
    }
}

/// What a refused write must leave as it was: both tenants' records with
/// every revision ([`snapshot`]) and the audit chain's head.
#[derive(Debug, PartialEq)]
struct State {
    records: Vec<String>,
    audit_head: i64,
}

async fn state(pool: &PgPool) -> State {
    let mut connection = pool.acquire().await.unwrap();
    let audit_head = match verify_audit_chain(&mut connection).await.unwrap() {
        ChainVerdict::Intact { last_sequence } => last_sequence,
        broken => panic!("the audit chain is broken: {broken:?}"),
    };
    State {
        records: snapshot(pool).await,
        audit_head,
    }
}

/// Whether no operation `op` exists.
async fn no_operation(pool: &PgPool, op: &str) -> bool {
    let mut transaction = pool.begin().await.unwrap();
    let row = lock_administrative_operation(&mut transaction, op)
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    row.is_none()
}

/// An [`OverlapError`] as its typed fields, the `kid`s and version IDs as
/// text. The `Display` text is never compared.
#[derive(Debug, PartialEq, Eq)]
enum Conflict {
    Kid {
        kid: String,
        first: String,
        second: String,
    },
    Key {
        first_kid: String,
        second_kid: String,
        first: String,
        second: String,
    },
    Algorithm {
        kid: String,
        first: String,
        second: String,
    },
}

impl Conflict {
    fn kid(kid: &str, first: &str, second: &str) -> Self {
        Self::Kid {
            kid: kid.into(),
            first: first.into(),
            second: second.into(),
        }
    }

    fn key(first_kid: &str, second_kid: &str, first: &str, second: &str) -> Self {
        Self::Key {
            first_kid: first_kid.into(),
            second_kid: second_kid.into(),
            first: first.into(),
            second: second.into(),
        }
    }

    fn algorithm(kid: &str, first: &str, second: &str) -> Self {
        Self::Algorithm {
            kid: kid.into(),
            first: first.into(),
            second: second.into(),
        }
    }

    fn of(err: &OverlapError) -> Self {
        match err {
            OverlapError::KidConflict {
                kid,
                first_version,
                second_version,
            } => Self::kid(kid.as_str(), first_version, second_version),
            OverlapError::KeyConflict {
                first_kid,
                second_kid,
                first_version,
                second_version,
            } => Self::key(
                first_kid.as_str(),
                second_kid.as_str(),
                first_version,
                second_version,
            ),
            OverlapError::AlgorithmConflict {
                kid,
                first_version,
                second_version,
            } => Self::algorithm(kid.as_str(), first_version, second_version),
        }
    }

    /// The `kid`s and version IDs it names.
    fn names(&self) -> Vec<String> {
        match self {
            Self::Kid { kid, first, second } | Self::Algorithm { kid, first, second } => {
                vec![kid.clone(), first.clone(), second.clone()]
            }
            Self::Key {
                first_kid,
                second_kid,
                first,
                second,
            } => vec![
                first_kid.clone(),
                second_kid.clone(),
                first.clone(),
                second.clone(),
            ],
        }
    }
}

/// The texts of `keys` an error must not print: every string value of a
/// `kid`, `x`, `y`, `n` or `e` member, at any depth, of 3 or more bytes.
fn key_texts(keys: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = vec![keys];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(members) => {
                for (name, value) in members {
                    match value {
                        Value::String(text)
                            if ["kid", "x", "y", "n", "e"].contains(&name.as_str())
                                && text.len() >= 3 =>
                        {
                            out.push(text.clone())
                        }
                        _ => pending.push(value),
                    }
                }
            }
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    out
}

/// Asserts that neither the `Debug` nor the `Display` of `err` contains
/// any of `texts`.
#[track_caller]
fn assert_names_none(err: &KeysetWriteError, texts: &[String]) {
    let shown = [format!("{err:?}"), format!("{err}")];
    for text in texts {
        for shown in &shown {
            assert!(!shown.contains(text.as_str()), "{shown:?} names {text:?}");
        }
    }
}

/// The conflict of a write refused with [`KeysetWriteError::Overlap`] for
/// the upload `keys`, after checking that the refusal prints none of its
/// `kid`s, key members or version IDs.
#[track_caller]
fn conflict<T: Debug>(result: Result<T, KeysetWriteError>, keys: &Value) -> Conflict {
    let err = result.expect_err("expected KeysetWriteError::Overlap");
    let KeysetWriteError::Overlap(overlap) = &err else {
        panic!("expected KeysetWriteError::Overlap: {err:?}");
    };
    let conflict = Conflict::of(overlap);
    let mut texts = key_texts(keys);
    texts.extend(conflict.names());
    assert_names_none(&err, &texts);
    conflict
}

/// The rule a write refused with [`KeysetWriteError::Upload`] for the
/// upload `keys` names, after checking that the refusal prints none of its
/// `kid`s or key members.
#[track_caller]
fn upload_error<T: Debug>(result: Result<T, KeysetWriteError>, keys: &Value) -> JwkSetError {
    let err = result.expect_err("expected KeysetWriteError::Upload");
    assert_names_none(&err, &key_texts(keys));
    match err {
        KeysetWriteError::Upload(rule) => rule,
        other => panic!("expected KeysetWriteError::Upload: {other:?}"),
    }
}

/// The version `kv_rsa_a` of `ks_a`, enabled over the old version's window
/// (`T0` to `T2`): the RFC 7638 RSA key as `rsa-a` with `RS256`, the base
/// of the algorithm conflicts.
async fn rsa_version() -> Upload {
    upload(
        "kv_rsa_a",
        &A.keyset(),
        &key_set(vec![rsa_key("rsa-a", "RS256")]),
        (T0, Some(T2)),
        Status::Enabled,
    )
    .await
}

/// The two modes of the gated write: applied at once with
/// `widening_second_approver` off, then pending once it is on.
const MODES: [&str; 2] = ["applied at once", "pending"];

#[tokio::test]
async fn a04_neg_a_conflicting_live_kid_or_key_is_refused_and_writes_nothing() {
    let (db, pool) = fixture().await;
    operators(&pool).await;
    let rsa = rsa_version().await;
    assert_eq!(
        applied(
            create(
                &pool,
                "op_rsa",
                at(T0 + 100),
                &rsa,
                DEFAULT_ALLOWED_ALGORITHMS
            )
            .await
        ),
        rsa.stored()
    );
    let (ks, other_ks) = (A.keyset(), A.other_keyset());
    // `ks_a` holds two enabled versions from `T0` to `T2`: `kv_old_a`
    // (`old-a`, the fixture's EC key) and `kv_rsa_a` (`rsa-a`, RS256);
    // `ks_other_a` one open-ended from `T0`: `kv_other_a` (`other-a`).
    // Each case: (label, keyset, key set, window, the expected conflict
    // with the new version's ID as the second version).
    type Case = (&'static str, String, Value, Window, fn(&str) -> Conflict);
    let cases: [Case; 8] = [
        (
            "a live kid with another key, windows overlapping",
            ks.clone(),
            key_set(vec![ec_key("old-a", "r0-a")]),
            (T1, Some(T3)),
            |id| Conflict::kid("old-a", "kv_old_a", id),
        ),
        (
            "a live kid with another key, the new window open-ended",
            ks.clone(),
            key_set(vec![ec_key("old-a", "r0-a")]),
            (T1, None),
            |id| Conflict::kid("old-a", "kv_old_a", id),
        ),
        (
            "a live kid with another key, the windows sharing one microsecond",
            ks.clone(),
            key_set(vec![ec_key("old-a", "r0-a")]),
            (T2 - 1, Some(T3)),
            |id| Conflict::kid("old-a", "kv_old_a", id),
        ),
        (
            "a live kid with another key, a one-microsecond window inside an open-ended one",
            other_ks.clone(),
            key_set(vec![ec_key("other-a", "r1-a")]),
            (T3, Some(T3 + 1)),
            |id| Conflict::kid("other-a", "kv_other_a", id),
        ),
        (
            "a live kid with another key, behind a good key in the same set",
            ks.clone(),
            key_set(vec![ec_key("fresh-a", "r2-a"), ec_key("old-a", "r0-a")]),
            (T1, Some(T3)),
            |id| Conflict::kid("old-a", "kv_old_a", id),
        ),
        (
            "a live key under another kid, windows overlapping",
            ks.clone(),
            key_set(vec![ec_key("moved-a", "old-a")]),
            (T1, Some(T3)),
            |id| Conflict::key("old-a", "moved-a", "kv_old_a", id),
        ),
        (
            "a live key under another kid, both windows open-ended",
            other_ks.clone(),
            key_set(vec![ec_key("moved-a", "other-a")]),
            (T1, None),
            |id| Conflict::key("other-a", "moved-a", "kv_other_a", id),
        ),
        (
            "a live kid and key with another algorithm (PS256 for RS256)",
            ks.clone(),
            key_set(vec![rsa_key("rsa-a", "PS256")]),
            (T1, Some(T3)),
            |id| Conflict::algorithm("rsa-a", "kv_rsa_a", id),
        ),
    ];
    let mut now = T0 + 200;
    for (round, mode) in MODES.into_iter().enumerate() {
        if round == 1 {
            turn_gate_on(&pool, at(now)).await;
            now += 10;
        }
        for (n, (label, keyset, keys, window, expected)) in cases.iter().enumerate() {
            let label = format!("{mode}, {label}");
            let id = format!("kv_c{n}_a");
            let new = upload(&id, keyset, keys, *window, Status::Enabled).await;
            let op = format!("op_c{round}_{n}");
            let before = state(&pool).await;
            now += 1;
            let refused = create(&pool, &op, at(now), &new, DEFAULT_ALLOWED_ALGORITHMS).await;
            assert_eq!(conflict(refused, keys), expected(&id), "{label}");
            // Nothing written: no version, no operation, no event, and
            // every record and revision of both tenants as before.
            assert_not_found(registry::get_trust_keyset_version(&pool, A.tenant, &id).await);
            assert!(no_operation(&pool, &op).await, "{label}");
            assert_eq!(state(&pool).await, before, "{label}");
        }
    }
    // The control, gate on: the old version's own key under its kid over
    // the overlap passes the check and goes pending.
    let same = upload(
        "kv_same_a",
        &ks,
        &key_set(vec![ec_key("old-a", "old-a")]),
        (T1, Some(T3)),
        Status::Enabled,
    )
    .await;
    let operation = pending(
        create(
            &pool,
            "op_same",
            at(now + 1),
            &same,
            DEFAULT_ALLOWED_ALGORITHMS,
        )
        .await,
    );
    assert_eq!(operation.kind, OperationKind::TrustKeysetVersionCreate);
    db.drop([pool]).await;
}

#[tokio::test]
async fn a04_pos_a_live_kid_with_its_own_key_or_a_disjoint_window_is_accepted() {
    let (db, pool) = fixture().await;
    operators(&pool).await;
    let before = lineage(&pool, A).await;
    let other_before = tenant_snapshot(&pool, B).await;
    let ks = A.keyset();
    let old = versions(&pool, A, &ks).await;
    // Every case keeps `old-a`, the kid of `kv_old_a` (`T0` to `T2`).
    let accepted: [(&str, &str, Value, Window); 4] = [
        (
            "the same key with alg ES256, windows overlapping",
            "kv_same_a",
            ec_key("old-a", "old-a"),
            (T1, Some(T2)),
        ),
        (
            "the same key without alg (its curve's ES256), the same window",
            "kv_same_noalg_a",
            without(ec_key("old-a", "old-a"), "alg"),
            (T0, Some(T2)),
        ),
        (
            "another key, open-ended from the old window's expiry",
            "kv_after_a",
            ec_key("old-a", "r0-a"),
            (T2, None),
        ),
        (
            "a third key, up to the old window's start",
            "kv_before_a",
            ec_key("old-a", "r1-a"),
            (T0 - 1_000_000, Some(T0)),
        ),
    ];
    let mut expected = old.clone();
    for (n, (label, id, key, window)) in accepted.into_iter().enumerate() {
        let new = upload(id, &ks, &key_set(vec![key]), window, Status::Enabled).await;
        let op = format!("op_ok{n}");
        let written = applied(
            create(
                &pool,
                &op,
                at(T0 + 100 + n as u64),
                &new,
                DEFAULT_ALLOWED_ALGORITHMS,
            )
            .await,
        );
        assert_eq!(written, new.stored(), "{label}");
        assert_eq!(
            registry::get_trust_keyset_version(&pool, A.tenant, id)
                .await
                .unwrap(),
            written,
            "{label}"
        );
        expected.push(written);
    }
    // All five enabled at once, listed by ID, the old one unchanged; the
    // lineage and the other tenant keep every column and revision.
    expected.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(versions(&pool, A, &ks).await, expected);
    assert!(expected.iter().all(|v| v.status == Status::Enabled));
    assert_eq!(lineage(&pool, A).await, before);
    assert_eq!(tenant_snapshot(&pool, B).await, other_before);
    db.drop([pool]).await;
}

#[tokio::test]
async fn a04_neg_a_conflicting_version_created_disabled_is_refused_at_enable() {
    let (db, pool) = fixture().await;
    operators(&pool).await;
    let rsa = rsa_version().await;
    applied(
        create(
            &pool,
            "op_rsa",
            at(T0 + 100),
            &rsa,
            DEFAULT_ALLOWED_ALGORITHMS,
        )
        .await,
    );
    let ks = A.keyset();
    // Each staged version would conflict in one way over `T1` to `T3`.
    let staged: [(&str, Value, Conflict); 3] = [
        (
            "kv_d_kid_a",
            key_set(vec![ec_key("old-a", "r0-a")]),
            Conflict::kid("old-a", "kv_old_a", "kv_d_kid_a"),
        ),
        (
            "kv_d_key_a",
            key_set(vec![ec_key("moved-a", "old-a")]),
            Conflict::key("old-a", "moved-a", "kv_old_a", "kv_d_key_a"),
        ),
        (
            "kv_d_alg_a",
            key_set(vec![rsa_key("rsa-a", "PS256")]),
            Conflict::algorithm("rsa-a", "kv_rsa_a", "kv_d_alg_a"),
        ),
    ];
    // Created disabled: accepted, since a disabled create runs no overlap
    // check, and stored disabled at revision 1.
    let mut rows = Vec::new();
    for (n, (id, keys, _)) in staged.iter().enumerate() {
        let new = upload(id, &ks, keys, (T1, Some(T3)), Status::Disabled).await;
        let written = applied(
            create(
                &pool,
                &format!("op_d{n}"),
                at(T0 + 110 + n as u64),
                &new,
                DEFAULT_ALLOWED_ALGORITHMS,
            )
            .await,
        );
        assert_eq!(written, new.stored(), "{id}");
        rows.push(written);
    }
    // Enabling each is refused with the conflict an enabled create would
    // get, and writes nothing: the version stays disabled at revision 1.
    let mut now = T0 + 200;
    for (round, mode) in MODES.into_iter().enumerate() {
        if round == 1 {
            turn_gate_on(&pool, at(now)).await;
            now += 10;
        }
        for (n, ((id, keys, expected), row)) in staged.iter().zip(&rows).enumerate() {
            let label = format!("{mode}, {id}");
            let op = format!("op_e{round}_{n}");
            let before = state(&pool).await;
            now += 1;
            let refused = enable(&pool, &op, at(now), id, 1).await;
            assert_eq!(&conflict(refused, keys), expected, "{label}");
            assert_eq!(
                &registry::get_trust_keyset_version(&pool, A.tenant, id)
                    .await
                    .unwrap(),
                row,
                "{label}"
            );
            assert!(no_operation(&pool, &op).await, "{label}");
            assert_eq!(state(&pool).await, before, "{label}");
        }
    }
    // The rotation: once the old version is disabled, the replacement's
    // enable passes the check, goes pending, and the approval enables it.
    let mut transaction = pool.begin().await.unwrap();
    let disabled = disable_version(
        &mut transaction,
        TRUST_KEY,
        A.tenant,
        "kv_old_a",
        1,
        &KeysetAudit {
            event_id: "evt_disable_old",
            now: at(now + 1),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!((disabled.status, disabled.revision), (Status::Disabled, 2));
    let operation = pending(enable(&pool, "op_rotate", at(now + 2), "kv_d_kid_a", 1).await);
    assert_eq!(operation.kind, OperationKind::TrustKeysetVersionEnable);
    let Applied::KeysetVersion(enabled) = approve(
        &pool,
        ApprovalScope::Tenant(A.tenant),
        "op_rotate",
        &operation,
        at(now + 10),
    )
    .await
    else {
        panic!("the approval did not enable a keyset version");
    };
    assert_eq!(
        enabled,
        TrustKeysetVersion {
            status: Status::Enabled,
            revision: 2,
            ..rows[0].clone()
        }
    );
    db.drop([pool]).await;
}

#[tokio::test]
async fn a04_neg_upload_checks_refuse_a_bad_key_set_before_any_write() {
    let (db, pool) = fixture().await;
    operators(&pool).await;
    let before = state(&pool).await;
    assert_eq!(b64url(&[1, 0, 1]), "AQAB");
    assert_eq!(b64url(&[0xff; 32]).len(), 43);
    let good = ec_key("good", "r7-a");
    let ec = ec_key("bad", "r1-a");
    let rsa = rsa_parts("bad", &modulus(2048), &[1, 0, 1]);
    let (x, y) = point("r1-a");
    let key = |index, error| JwkSetError::Key { index, error };
    let encoding = |reason| JwkError::Encoding {
        member: "x",
        reason,
    };
    // A bad key after a good one, so the error's index is 1 and the good
    // key does not save the set.
    let after_good = |bad: Value| key_set(vec![good.clone(), bad]);
    let default = DEFAULT_ALLOWED_ALGORITHMS;
    let rs256_es256: &[Algorithm] = &[Algorithm::Rs256, Algorithm::Es256];
    let rs256: &[Algorithm] = &[Algorithm::Rs256];
    let refused: Vec<(&str, Value, &[Algorithm], JwkSetError)> = vec![
        // The set: shape and bounds (20 keys, 64 KiB, written out here).
        (
            "an empty key list",
            key_set(vec![]),
            default,
            JwkSetError::NoKeys,
        ),
        (
            "no keys member",
            json!({}),
            default,
            JwkSetError::MissingKeys,
        ),
        (
            "keys not an array",
            json!({"keys": good.clone()}),
            default,
            JwkSetError::KeysNotArray,
        ),
        (
            "not an object",
            json!([good.clone()]),
            default,
            JwkSetError::NotAnObject,
        ),
        (
            "a member besides keys",
            json!({"keys": [good.clone()], "issuer": "https://ci.partner.example"}),
            default,
            JwkSetError::UnexpectedMember,
        ),
        (
            "a key that is not an object",
            json!({"keys": [good.clone(), "key"]}),
            default,
            JwkSetError::KeyNotObject { index: 1 },
        ),
        (
            "21 keys",
            key_set(vec![good.clone(); 21]),
            default,
            JwkSetError::TooManyKeys { count: 21 },
        ),
        (
            "over 64 KiB",
            key_set(vec![with(
                good.clone(),
                "kid",
                json!("k".repeat(64 * 1024)),
            )]),
            default,
            JwkSetError::TooLarge,
        ),
        // Algorithms: forbidden, unknown, not the key's, missing.
        (
            "alg none",
            after_good(with(ec.clone(), "alg", json!("none"))),
            default,
            key(1, JwkError::ForbiddenAlgorithm),
        ),
        (
            "alg HS256",
            after_good(with(ec.clone(), "alg", json!("HS256"))),
            default,
            key(1, JwkError::ForbiddenAlgorithm),
        ),
        (
            "alg RS512",
            after_good(with(rsa.clone(), "alg", json!("RS512"))),
            default,
            key(1, JwkError::UnsupportedAlgorithm),
        ),
        (
            "alg ES256K",
            after_good(with(ec.clone(), "alg", json!("ES256K"))),
            default,
            key(1, JwkError::UnsupportedAlgorithm),
        ),
        (
            "alg ES384 on a P-256 key",
            after_good(with(ec.clone(), "alg", json!("ES384"))),
            default,
            key(1, JwkError::AlgorithmMismatch(Algorithm::Es384)),
        ),
        (
            "alg RS256 on a P-256 key",
            after_good(with(ec.clone(), "alg", json!("RS256"))),
            default,
            key(1, JwkError::AlgorithmMismatch(Algorithm::Rs256)),
        ),
        (
            "alg ES256 on an RSA key",
            after_good(with(rsa.clone(), "alg", json!("ES256"))),
            default,
            key(1, JwkError::AlgorithmMismatch(Algorithm::Es256)),
        ),
        (
            "an RSA key without alg",
            after_good(without(rsa.clone(), "alg")),
            default,
            key(1, JwkError::AlgorithmRequired),
        ),
        (
            "alg not a string",
            after_good(with(ec.clone(), "alg", json!(256))),
            default,
            key(1, JwkError::WrongType("alg")),
        ),
        // Algorithms outside a narrower allowed set.
        (
            "PS256 with RS256 and ES256 allowed",
            key_set(vec![with(rsa.clone(), "alg", json!("PS256"))]),
            rs256_es256,
            key(0, JwkError::AlgorithmNotAllowed(Algorithm::Ps256)),
        ),
        (
            "ES256 with RS256 allowed",
            key_set(vec![ec.clone()]),
            rs256,
            key(0, JwkError::AlgorithmNotAllowed(Algorithm::Es256)),
        ),
        (
            "a P-256 key without alg with RS256 allowed",
            key_set(vec![without(ec.clone(), "alg")]),
            rs256,
            key(0, JwkError::NoAllowedAlgorithm),
        ),
        // Key types and curves.
        (
            "kty oct",
            after_good(json!({"kty": "oct", "kid": "bad", "alg": "HS256"})),
            default,
            key(1, JwkError::SymmetricKeyType),
        ),
        (
            "kty AKP",
            after_good(json!({"kty": "AKP", "kid": "bad"})),
            default,
            key(1, JwkError::UnsupportedKeyType),
        ),
        (
            "crv secp256k1",
            after_good(without(with(ec.clone(), "crv", json!("secp256k1")), "alg")),
            default,
            key(1, JwkError::UnsupportedCurve),
        ),
        (
            "crv Ed448",
            after_good(json!({"kty": "OKP", "crv": "Ed448", "kid": "bad", "x": x})),
            default,
            key(1, JwkError::UnsupportedCurve),
        ),
        (
            "crv X25519",
            after_good(json!({"kty": "OKP", "crv": "X25519", "kid": "bad", "x": x})),
            default,
            key(1, JwkError::UnsupportedCurve),
        ),
        // RSA strength: modulus 2048 to 8192 bits, odd, minimal; exponent
        // 65537 or more, odd, at most 33 bits, minimal.
        (
            "a 1024-bit modulus",
            after_good(rsa_parts("bad", &modulus(1024), &[1, 0, 1])),
            default,
            key(1, JwkError::RsaModulusTooSmall { bits: 1024 }),
        ),
        (
            "a 2047-bit modulus",
            after_good(rsa_parts("bad", &modulus(2047), &[1, 0, 1])),
            default,
            key(1, JwkError::RsaModulusTooSmall { bits: 2047 }),
        ),
        (
            "an 8193-bit modulus",
            after_good(rsa_parts("bad", &modulus(8193), &[1, 0, 1])),
            default,
            key(1, JwkError::RsaModulusTooLarge { bits: 8193 }),
        ),
        (
            "an even modulus",
            after_good(rsa_parts(
                "bad",
                &{
                    let mut n = modulus(2048);
                    n[255] &= 0xfe;
                    n
                },
                &[1, 0, 1],
            )),
            default,
            key(1, JwkError::RsaModulusEven),
        ),
        (
            "a modulus with a leading zero octet",
            after_good(rsa_parts(
                "bad",
                &[&[0][..], &modulus(2048)].concat(),
                &[1, 0, 1],
            )),
            default,
            key(1, JwkError::RsaModulusLeadingZero),
        ),
        (
            "exponent 3",
            after_good(rsa_parts("bad", &modulus(2048), &[3])),
            default,
            key(1, JwkError::RsaExponentTooSmall),
        ),
        (
            "exponent 65535",
            after_good(rsa_parts("bad", &modulus(2048), &[0xff, 0xff])),
            default,
            key(1, JwkError::RsaExponentTooSmall),
        ),
        (
            "exponent 65538, even",
            after_good(rsa_parts("bad", &modulus(2048), &[1, 0, 2])),
            default,
            key(1, JwkError::RsaExponentEven),
        ),
        (
            "an exponent with a leading zero octet",
            after_good(rsa_parts("bad", &modulus(2048), &[0, 1, 0, 1])),
            default,
            key(1, JwkError::RsaExponentLeadingZero),
        ),
        (
            "a 34-bit exponent",
            after_good(rsa_parts(
                "bad",
                &modulus(2048),
                &[0x03, 0xff, 0xff, 0xff, 0xff],
            )),
            default,
            key(1, JwkError::RsaExponentTooLong),
        ),
        (
            "a 33-octet exponent",
            after_good(rsa_parts("bad", &modulus(2048), &[1; 33])),
            default,
            key(1, JwkError::RsaExponentTooLong),
        ),
        // EC keys: coordinate length, range and the curve equation.
        (
            "a 31-octet x",
            after_good(with(ec.clone(), "x", json!(b64url(&[7; 31])))),
            default,
            key(
                1,
                JwkError::KeyLength {
                    member: "x",
                    expected: 32,
                    actual: 31,
                },
            ),
        ),
        (
            "x not below p",
            after_good(with(ec.clone(), "x", json!(b64url(&[0xff; 32])))),
            default,
            key(1, JwkError::CoordinateOutOfRange { member: "x" }),
        ),
        (
            "a point off the curve",
            after_good(with(ec.clone(), "y", json!(point("r2-a").1))),
            default,
            key(1, JwkError::PointNotOnCurve),
        ),
        // Malformed members.
        (
            "no kty",
            after_good(without(ec.clone(), "kty")),
            default,
            key(1, JwkError::MissingMember("kty")),
        ),
        (
            "kty not a string",
            after_good(with(ec.clone(), "kty", json!(2))),
            default,
            key(1, JwkError::WrongType("kty")),
        ),
        (
            "no kid",
            after_good(without(ec.clone(), "kid")),
            default,
            key(1, JwkError::MissingMember("kid")),
        ),
        (
            "kid not a string",
            after_good(with(ec.clone(), "kid", json!(7))),
            default,
            key(1, JwkError::WrongType("kid")),
        ),
        (
            "an empty kid",
            after_good(with(ec.clone(), "kid", json!(""))),
            default,
            key(1, JwkError::KidLength { bytes: 0 }),
        ),
        (
            "a 129-byte kid",
            after_good(with(ec.clone(), "kid", json!("k".repeat(129)))),
            default,
            key(1, JwkError::KidLength { bytes: 129 }),
        ),
        (
            "a kid with a space",
            after_good(with(ec.clone(), "kid", json!("bad kid"))),
            default,
            key(1, JwkError::KidCharacter),
        ),
        (
            "a kid with a quote",
            after_good(with(ec.clone(), "kid", json!("bad\"kid"))),
            default,
            key(1, JwkError::KidCharacter),
        ),
        (
            "an unknown member",
            after_good(with(
                ec.clone(),
                "issuer",
                json!("https://ci.partner.example"),
            )),
            default,
            key(1, JwkError::UnexpectedMember),
        ),
        (
            "an RSA member on an EC key",
            after_good(with(ec.clone(), "n", json!(RSA_N))),
            default,
            key(1, JwkError::UnexpectedMember),
        ),
        (
            "an EC member on an RSA key",
            after_good(with(rsa.clone(), "crv", json!("P-256"))),
            default,
            key(1, JwkError::UnexpectedMember),
        ),
        (
            "use enc",
            after_good(with(ec.clone(), "use", json!("enc"))),
            default,
            key(1, JwkError::Use),
        ),
        (
            "key_ops sign",
            after_good(with(ec.clone(), "key_ops", json!(["sign"]))),
            default,
            key(1, JwkError::KeyOps),
        ),
        (
            "key_ops verify and sign",
            after_good(with(ec.clone(), "key_ops", json!(["verify", "sign"]))),
            default,
            key(1, JwkError::KeyOps),
        ),
        (
            "key_ops a string",
            after_good(with(ec.clone(), "key_ops", json!("verify"))),
            default,
            key(1, JwkError::KeyOps),
        ),
        (
            "a 19-octet x5t",
            after_good(with(ec.clone(), "x5t", json!(b64url(&[9; 19])))),
            default,
            key(
                1,
                JwkError::KeyLength {
                    member: "x5t",
                    expected: 20,
                    actual: 19,
                },
            ),
        ),
        (
            "no y",
            after_good(without(ec.clone(), "y")),
            default,
            key(1, JwkError::MissingMember("y")),
        ),
        (
            "a padded x",
            after_good(with(ec.clone(), "x", json!(format!("{x}=")))),
            default,
            key(1, encoding(Base64urlError::Padding)),
        ),
        (
            "an x with +",
            after_good(with(ec.clone(), "x", json!(format!("+{}", &x[1..])))),
            default,
            key(1, encoding(Base64urlError::Alphabet)),
        ),
        (
            "an empty x",
            after_good(with(ec.clone(), "x", json!(""))),
            default,
            key(1, encoding(Base64urlError::Empty)),
        ),
        (
            "y not a string",
            after_good(with(ec.clone(), "y", json!([y]))),
            default,
            key(1, JwkError::WrongType("y")),
        ),
    ];
    for (label, keys, allowed, expected) in refused {
        let outcome = validate_upload(keys.clone(), allowed).await;
        assert_eq!(upload_error(outcome, &keys), expected, "{label}");
        assert_eq!(state(&pool).await, before, "{label}");
    }

    // Within one set: a kid twice (with two keys, or with one key twice),
    // a key under two kids. The error names the kids, so it is matched.
    let duplicates = [
        (
            "a kid with two keys",
            key_set(vec![
                ec_key("dup", "r0-a"),
                good.clone(),
                ec_key("dup", "r1-a"),
            ]),
        ),
        (
            "a kid with one key twice",
            key_set(vec![
                ec_key("dup", "r0-a"),
                good.clone(),
                ec_key("dup", "r0-a"),
            ]),
        ),
        (
            "a key under two kids",
            key_set(vec![
                ec_key("one", "r0-a"),
                good.clone(),
                ec_key("two", "r0-a"),
            ]),
        ),
    ];
    for (n, (label, keys)) in duplicates.into_iter().enumerate() {
        let outcome = validate_upload(keys.clone(), default).await;
        let error = upload_error(outcome, &keys);
        match (n, &error) {
            (0 | 1, JwkSetError::DuplicateKid { kid, first, second })
                if (kid.as_str(), *first, *second) == ("dup", 0, 2) => {}
            (
                2,
                JwkSetError::DuplicateKey {
                    first_kid,
                    second_kid,
                },
            ) if (first_kid.as_str(), second_kid.as_str()) == ("one", "two") => {}
            _ => panic!("{label}: {error:?}"),
        }
        assert_eq!(state(&pool).await, before, "{label}");
    }

    // The bounds' accepted sides: 2048 and 8192 bits, a 33-bit exponent,
    // a 128-byte kid, 20 distinct keys, and a P-256 key without alg.
    let twenty: Vec<Value> = (0..20)
        .map(|i| ec_point_key(&format!("k{i:02}"), P256_POINTS[i]))
        .collect();
    let accepted = [
        ("a 2048-bit modulus", key_set(vec![rsa.clone()])),
        (
            "an 8192-bit modulus",
            key_set(vec![rsa_parts("ok", &modulus(8192), &[1, 0, 1])]),
        ),
        (
            "a 33-bit exponent",
            key_set(vec![rsa_parts(
                "ok",
                &modulus(2048),
                &[0x01, 0xff, 0xff, 0xff, 0xff],
            )]),
        ),
        (
            "a 128-byte kid",
            key_set(vec![with(ec.clone(), "kid", json!("k".repeat(128)))]),
        ),
        ("20 keys", key_set(twenty)),
        (
            "a P-256 key without alg",
            key_set(vec![without(ec.clone(), "alg")]),
        ),
    ];
    for (label, keys) in accepted {
        validate_upload(keys, default)
            .await
            .unwrap_or_else(|err| panic!("{label}: {err:?}"));
    }
    assert_eq!(state(&pool).await, before);
    db.drop([pool]).await;
}

#[tokio::test]
async fn a04_neg_a_key_outside_the_create_allowed_algorithms_is_refused() {
    let (db, pool) = fixture().await;
    operators(&pool).await;
    let ks = A.keyset();
    // Each set passes Stage A with the default algorithms; the create names
    // a narrower set. The index is the key's in `kid` order.
    let rs256_es256: &[Algorithm] = &[Algorithm::Rs256, Algorithm::Es256];
    let rs256: &[Algorithm] = &[Algorithm::Rs256];
    let cases: [(&str, Value, &[Algorithm], JwkSetError); 2] = [
        (
            "PS256 next to a P-256 key, with RS256 and ES256 allowed",
            key_set(vec![rsa_key("rsa-a", "PS256"), ec_key("ec-a", "r0-a")]),
            rs256_es256,
            JwkSetError::Key {
                index: 1,
                error: JwkError::AlgorithmNotAllowed(Algorithm::Ps256),
            },
        ),
        (
            "a P-256 key without alg, with RS256 allowed",
            key_set(vec![without(ec_key("ec-a", "r0-a"), "alg")]),
            rs256,
            JwkSetError::Key {
                index: 0,
                error: JwkError::NoAllowedAlgorithm,
            },
        ),
    ];
    let mut now = T0 + 100;
    for (round, mode) in MODES.into_iter().enumerate() {
        if round == 1 {
            turn_gate_on(&pool, at(now)).await;
            now += 10;
        }
        for (n, (label, keys, allowed, expected)) in cases.iter().enumerate() {
            let label = format!("{mode}, {label}");
            let id = format!("kv_alg{round}{n}_a");
            let new = upload(&id, &ks, keys, (T2, None), Status::Enabled).await;
            let op = format!("op_alg{round}_{n}");
            let before = state(&pool).await;
            now += 1;
            let refused = create(&pool, &op, at(now), &new, allowed).await;
            assert_eq!(&upload_error(refused, keys), expected, "{label}");
            assert_not_found(registry::get_trust_keyset_version(&pool, A.tenant, &id).await);
            assert!(no_operation(&pool, &op).await, "{label}");
            assert_eq!(state(&pool).await, before, "{label}");
            // The control: the same upload with the set it was validated
            // against is written, or goes pending.
            now += 1;
            let control_op = format!("op_ok{round}_{n}");
            let control = create(
                &pool,
                &control_op,
                at(now),
                &new,
                DEFAULT_ALLOWED_ALGORITHMS,
            )
            .await;
            if round == 0 {
                assert_eq!(applied(control), new.stored(), "{label}");
            } else {
                pending(control);
            }
        }
    }
    db.drop([pool]).await;
}
