//! The audited write path of a trust source with the IR-152 egress check
//! (T11.2; identity-registry IR-152; public-api section 7.1, the
//! `/admin/v1/tenants/{tenant}/trust-sources` row; migrations README, "What
//! 0004 adds", the service rules).
//!
//! `create_source` and `update_source` (both `pub(super)`) wrap the
//! registry's bare, crate-private `create_trust_source` and
//! `update_trust_source` (the proposal's PR 9), which check nothing the
//! database does not. [`submit_create_source`] and
//! [`submit_update_source`] are the gated create and update of the
//! second-approver flow (`docs/proposals/second-approver-gated-writes.md`,
//! PR 5; see "The gate"). They run in the caller's transaction and neither
//! commit nor roll it back. The picks below are the lead's (provisional
//! lead pick, 2026-11-22; the gate's, 2026-11-23) unless marked (inferred).
//! The maintainer ratified the ADRs directionally on 2026-11-24 and Gate M0
//! passed in #140: the lead picks stay implementation choices that ordinary
//! review can change, and a change to a user ruling goes back to the user.
//! Four rulings below are the user's, not lead picks: canonical-form destinations as the convention (end of "Rules"),
//! source writes as widening and the database backstop (both under "Not
//! done here"; 2026-11-22, relayed by the lead), and the class of an update
//! (Q2, 2026-11-23; "The gate").
//!
//! # Rules
//!
//! - **Who.** The operator must be a `trust_admin` of the source's tenant:
//!   [`authorize_operator_locked`] with the presented `public_identity`,
//!   [`OperatorScope::Tenant`] of the tenant and [`AdminRole::TrustAdmin`]
//!   (public-api section 7.1: tenant `trust_admin`). The function builds that
//!   request itself, so a caller cannot ask for another role or scope
//!   (inferred). Roles do not inherit (API-120): a `security_admin`, another
//!   tenant's `trust_admin` or a `client_admin` of the tenant is refused.
//!   Every miss is the one [`SourceWriteError::Unauthorized`], whatever its
//!   cause, and an unauthorized update learns nothing about the source, not
//!   even whether it exists.
//! - **What.** `discovery_url` must match an `oidc_discovery` entry and
//!   `token_review_endpoint` a `token_review` entry (IR-152). Only a member
//!   that is set is checked; the `0004` kind checks decide which members a
//!   kind has (`discovery_url` for `oidc_discovery`, `token_review_endpoint`
//!   for `kubernetes_token_review`, neither for `uploaded_jwks`), and they
//!   still reject a member of the wrong kind at the write.
//! - **Match.** Exact byte equality of the member with the entry's
//!   `exact_destination`, with no normalization of case, port, trailing
//!   slash or percent-encoding (inferred: IR-152 says "exactly match"; the
//!   column is `COLLATE "C"`, so `=` compares bytes). The member is in
//!   canonical form (see "Syntax"), so only an entry in canonical form can
//!   match it. A `jwks` entry, or an entry of the other purpose, never
//!   satisfies a member. The entry must be `enabled`: a missing or disabled
//!   entry is [`SourceWriteError::EgressNotAllowed`] naming the member.
//! - **When.** A create checks every member that is set. An update checks
//!   only a member whose new value differs, byte-wise, from the stored row's
//!   (IR-152: "on create or change"). An update that leaves both unchanged,
//!   a disable included, is never refused for a missing or disabled entry,
//!   so a source whose entry was disabled after its last change can still be
//!   renamed or disabled; such a source is degraded and fails closed at
//!   fetch (IR-152), not here. An update that disables a source and changes
//!   a member in the same write is checked like any other change (inferred:
//!   IR-152 exempts "a disable" and "a write that leaves both fields
//!   unchanged", and this write is neither alone).
//! - **Syntax.** A checked member must be an `https` URL in canonical form
//!   with a host and no userinfo or fragment (lead ruling, 2026-11-22;
//!   inferred). In order:
//!   - its text has no ASCII whitespace, no control character (NUL
//!     included) and no backslash, which the parser would strip, drop or
//!     read as `/`;
//!   - the `url` crate parses it, and the parsed URL serializes to exactly
//!     the same text (`Url::as_str() == raw`);
//!   - every `%` starts an escape of two hex digits, and no escape encodes
//!     an unreserved character (a letter, a digit, `-`, `.`, `_` or `~`).
//!     The parser keeps both an incomplete or non-hex escape (`%`, `%4`,
//!     `%zz`, reported only as a syntax violation) and an escaped unreserved
//!     character in a path or query as they are, so the round trip alone
//!     does not refuse them (inferred);
//!   - its scheme is `https`, it has a non-empty host, no userinfo and no
//!     fragment, not even an empty `@` or `#`.
//!
//!   Canonical form makes the text an operator approves name the host,
//!   port and path that are fetched. Otherwise the parser would fetch
//!   `good.example` for `%67ood.example`, `127.0.0.1` for `0x7f.1`,
//!   `0177.0.0.1` or `127.1`, an `xn--` A-label for a U-label, or
//!   `example.com` for a fullwidth or ideographic-dot spelling. It would
//!   also lowercase the host and scheme, compress an IPv6 address, drop a
//!   default or empty port, a zero-width character, a soft hyphen or a dot
//!   segment, and read `a\b` as `a/b`.
//!
//!   A path of at least `/` follows from canonical form (`https://h:6443`
//!   is not canonical, `https://h:6443/` is); IR-152 does not require it.
//!   IR-152 names scheme, host, port and path as the parts of an exact URL,
//!   but it does not require a port to be written: canonical form leaves a
//!   default port out. A query is allowed (no rule names it).
//!
//!   This check is about spelling, not about where an address points. A
//!   canonical loopback, link-local, private or cloud-metadata address
//!   (`https://127.0.0.1/`, `https://169.254.169.254/`) or an IPv4-mapped
//!   IPv6 address passes it when an entry lists it. A policy on such
//!   addresses, and on what a host name resolves to, belongs to the
//!   fetcher (T11.2, T11.8), not here and not to the egress entry writer,
//!   which checks this same spelling rule (inferred).
//!
//!   A refused member is [`SourceWriteError::InvalidDestination`] naming
//!   the member. A create checks the syntax before any statement. An update
//!   checks only a changed member, like the entry check: after it has read
//!   the stored row and before any egress entry lock (inferred: an
//!   unchanged member is never refused, also not by a syntax rule that
//!   tightened after it was stored).
//!
//!   Canonical-form egress destinations are the convention (ruled by the
//!   user, 2026-11-22, relayed by the lead): an egress entry writer must
//!   enforce this same rule on `exact_destination`, and an importer (C05)
//!   must rewrite a path-less, kubeconfig-style server URL
//!   (`https://host:6443`, the export's `api_server`, OQ-IR-6), which this
//!   check refuses, to canonical form. The entry writer is
//!   [`crate::admin::egress`], which applies this check (one function for
//!   both, `is_canonical_destination`) and two bounds of its own; the
//!   importer does not exist yet. An entry written another way (SQL, the
//!   bare registry writer of the tests) is not checked, and entries are
//!   matched byte for byte, so a non-canonical entry matches no source.
//! - **Algorithm names.** Each name in `algorithms` must be a JWS name the
//!   service knows: one of [`KNOWN_ALGORITHMS`], as
//!   [`Algorithm::from_name`] parses it, byte for byte (slice 0 of
//!   `docs/proposals/signature-algorithm-policy.md`, its finding F1). So
//!   `none` and a symmetric `HS256` are refused, as ADR-005 item 8 rejects
//!   `alg=none` and weak algorithm substitution, and so is any other
//!   spelling (`es256`, a trailing space). The known set is provisional
//!   (lead decision, 2026-11-21; OQ-TP-3 open), and so is this narrowing. A
//!   refused name is [`SourceWriteError::AlgorithmName`] naming the member,
//!   with [`AlgorithmNameReason::Unknown`]. A create checks every name,
//!   after the syntax of its destinations and before any statement. An
//!   update checks only a name it adds, one the stored list does not hold
//!   (the set difference of the new list over the stored one: the
//!   proposal's pick, its question L8 to the lead), after it has read the
//!   stored row, after the syntax of its changed destinations and before any egress entry lock (the
//!   proposal's finding F6 and "Per trust source kind"). A name the stored
//!   row holds is never refused, also one stored before this check or by
//!   another writer, so a disable-only update, which echoes every other
//!   member, stays possible. This check skips an empty name, which is
//!   left to the `skyoauth_string_list` domain, so which refusal a list
//!   holding both an empty and an unknown name (`["", "none"]`) gets
//!   depends on the order of the checks. A gated create
//!   ([`submit_create_source`]: `check_create_request`, then
//!   `check_create_syntax`) runs this check before D27 (`first_refusal`):
//!   [`SourceWriteError::AlgorithmName`]. A gated update
//!   ([`submit_update_source`]: `check_update_request`) runs D27 before it
//!   reads the stored row, so before this check: D27's
//!   [`RegistryError::Invariant`] naming `skyoauth_string_list_check`. Both
//!   are 400 `invalid_request`. The writers that run no D27 (the ungated
//!   test writers, and the applies of an approval) run this check first
//!   and leave an empty name to the statement, which the database refuses.
//!   The database checks only that the names are non-empty strings
//!   (`0004`); the bare registry writers check nothing more.
//!
//!   The same names, a create's every name and an update's added ones,
//!   are then checked against the deployment's signature algorithm policy
//!   (slice 2 of that proposal, section 2, "Per trust source kind"): a name
//!   is refused only when the policy refuses every policy key it verifies,
//!   so `RS256` and `PS256` only when both `rsa2048` and `rsa` are
//!   refused: [`AlgorithmNameReason::Refused`], 400 `invalid_request` at
//!   the request and 409 `not_approvable` at an approval, which reads the
//!   policy row again. A name with a flagged key is accepted with a WARN
//!   `signature_algorithm.flagged` and, once the source is written, a
//!   `trust_source.use_flagged_algorithm` event after the write's.
//!
//! No error's `Display` or `Debug` contains a destination or an algorithm
//! name: errors name the member, never its value.
//!
//! # The gate
//!
//! [`submit_create_source`] and [`submit_update_source`] (proposal sections
//! 1 to 3). The server decides the class of a write from the stored row,
//! never the caller (Q2, ruled by the user, 2026-11-23):
//!
//! - every create, enabled or disabled, is widening;
//! - an update is disable-only when it sets `status` to `disabled` and its
//!   other fourteen members equal the stored row's. `proof_bounds` is
//!   compared by the database's `jsonb` equality on the locked row
//!   (`proof_bounds_equal`): key order does not count, numbers compare by
//!   value (`1` equals `1.0`), and a stored number the answer rounds (one
//!   beyond `f64` precision that is not an integer from `i64::MIN` to
//!   `u64::MAX`, which `serde_json` keeps exact; only a row written outside
//!   the service, by raw SQL or a future importer, can hold one) is
//!   compared exactly, so a caller's echo of the row, which rounds it, is a
//!   change and widening (inferred); so are stored bounds beyond `f64` range
//!   or nested too deep for `serde_json`, which no request's bounds equal
//!   (see "The short disable", on the reads and the full replace). A disabled
//!   source written with its stored members is disable-only too (inferred:
//!   it widens nothing).
//!   A disable-only update keeps the stored `proof_bounds` as they are,
//!   whatever spelling of them it carries. It is not widening: it is applied
//!   at once with outcome `success`, without the acknowledgement, whatever the policy,
//!   and never goes pending. The short disable ([`submit_disable_source`])
//!   is not classified at all: it is status-only and disable-only by
//!   construction (see "The short disable");
//! - every other update is widening: an enable, a re-enable, a disable that
//!   also changes another member, any other change, and a write that
//!   changes nothing on an enabled source.
//!
//! Before any statement a request refuses what D27 pre-validates: the
//! syntax of a create's destinations and its algorithm names (see
//! "Rules"), then the plainly typed `CHECK`s of `0003` and `0004` (a
//! non-empty `id`, `name`, `exact_issuer`, `cluster_id`, `ca_bundle_ref`,
//! `ca_fingerprint` and `reviewer_credential_ref`; non-empty `audiences`
//! and `algorithms` of non-empty strings; a positive `review_timeout_ms`;
//! `stale_revocation_acknowledged` true when set), each with the
//! [`RegistryError::Invariant`] the database gives, the
//! `skyoauth_string_list` domain first and then the checks by name
//! (inferred: this scope and order). So an unauthorized caller gets these
//! refusals too; they name a constraint, never a value.
//!
//! The other `0004` checks of the caller's own values (lead ruling,
//! 2026-12-24) a pending request runs where the write's statement would
//! run them, after the egress entries and before it queues the operation,
//! so that no request is queued that no approve could apply and a request
//! is refused the same with the gate on or off, in the same order: the
//! character and length checks (no space or control character,
//! `[[:space:][:cntrl:]]` under the `"C"` collation, the C1 controls
//! included, in `name`, `exact_issuer`, `ca_bundle_ref`, `ca_fingerprint`
//! and `reviewer_credential_ref`, each at most 2048 bytes; `id`,
//! `jwks_keyset_id` and `cluster_id` at most 255 bytes; each of
//! `audiences` at most 2048 bytes of 0x21 to 0x7E, OQ-IR-9) and the kind,
//! profile and replay checks (`trust_source_algorithms_kind_check`,
//! `trust_source_discovery_url_kind_check`,
//! `trust_source_jwks_keyset_id_kind_check`,
//! `trust_source_single_use_replay_check`,
//! `trust_source_stale_revocation_kind_check`,
//! `trust_source_token_review_fields_kind_check`,
//! `trust_source_token_review_profile_check`; an update's on the stored
//! row's kind, `jwks_keyset_id` and `cluster_id`, which are immutable),
//! with D27's again, each with the [`RegistryError::Invariant`] the
//! database gives (400 `invalid_request` on the wire), the domain first and
//! then by name, as the statement would (`check_create_values`,
//! `check_update_values`). An applied write runs them too, in the same
//! place, before its statement. The shape of `proof_bounds`
//! (identity-registry IR-153: `trust_source_proof_bounds_check`) is one of
//! them, and theirs alone: the column admits any object, so another writer
//! can store another shape, which verification refuses. So these come after the
//! authorization, the acknowledgement, the tenant's status, the
//! signature algorithm policy and the egress entries (and an update's
//! after its `NotFound` and `StaleRevision`), as they did with the gate
//! off. A disable-only update and the short disable are never pending and
//! never refused by them (a disable-only update writes the stored members,
//! `proof_bounds` of any shape included). The checks of a destination are the syntax
//! rules' (an empty one, a space or a control character) and its egress
//! entry's: no entry holds a destination over 2048 bytes (the bound of
//! `egress_allowlist_entry.exact_destination`), so such a destination is
//! [`SourceWriteError::EgressNotAllowed`], as before. The tenant ID is the
//! authorization's, which no ID over 255 bytes passes. The checks that read
//! stored rows stay the statement's: a name already used in the tenant
//! (`trust_source_tenant_id_name_key`), a `jwks_keyset_id` the tenant does
//! not hold (`trust_source_jwks_keyset_id_fkey`), a `cluster_id` already
//! used (`trust_source_cluster_id_key`, server-generated on the admin
//! routes); a pending create or update checks none of them, and its
//! approve refuses them. The other checks of the table (`kind`,
//! `assertion_profile`, `replay_mode` and `status` among the stored names,
//! `proof_bounds` a JSON object, `revision`) hold by the types and the
//! server.
//! A source parses nothing in the transaction, so no request waits for a
//! validation permit and none is `ValidationBusy`.
//!
//! Then, in its savepoint:
//!
//! 0. `READ COMMITTED` only;
//! 1. the requester, a `trust_admin` of the source's tenant: its identity,
//!    its credential, its `trust_admin` binding and its instance
//!    `security_admin` binding, if any, `FOR SHARE` in one lookup (Q4). A
//!    `security_admin` without the tenant role is
//!    [`SourceWriteError::Unauthorized`] like any other miss, and learns
//!    nothing of the source;
//! 2. a create: `acknowledge_widening`
//!    ([`SourceWriteError::WideningNotAcknowledged`]), then the policy row
//!    `FOR SHARE`, which must exist ([`SourceWriteError::PolicyUnavailable`]
//!    before bootstrap, D18), then the tenant row `FOR SHARE`: a disabled
//!    tenant is [`SourceWriteError::TenantDisabled`] (lead ruling,
//!    2026-12-11; after the authorization, so it is no oracle of the
//!    tenant's status), before the algorithm names, the entries and the
//!    insert, whatever the mode. An update: the policy row `FOR SHARE`, if
//!    any, then the tenant row `FOR SHARE`, then the stored row
//!    `FOR NO KEY UPDATE` (`NotFound`, `StaleRevision`) and its class; a
//!    widening update then needs the acknowledgement, the policy row and an
//!    enabled tenant ([`SourceWriteError::TenantDisabled`]), in that order,
//!    and a disable-only one needs none of them; the short disable reads
//!    only the source row's revision and has no class (inferred: the
//!    policy row and the tenant row are locked before
//!    the source row for every update, a disable-only one included, so one
//!    lock order holds whatever the class the stored row later gives; a
//!    disable-only update narrows, so a disabled tenant never refuses it,
//!    lead ruling, 2026-12-11). An update's tenant refusal comes after its
//!    `NotFound` and `StaleRevision`, since only the stored row gives the
//!    class;
//! 3. the mode. Disable-only: applied at once, outcome `success`.
//!    `widening_second_approver` off: applied at once, outcome
//!    `success_widening` (D23). `single_actor_mode` on and the requester
//!    also an instance `security_admin`: applied at once, outcome
//!    `success_single_actor` (Q4). Otherwise the write's own checks run
//!    under its locks (D7: the syntax and the enabled entry `FOR SHARE` of
//!    each destination a create sets or an update changes), then the
//!    statement's checks of the caller's own values (see above), and a
//!    pending operation is written with its `administrative_operation.create`
//!    event; no source is written.
//!
//! A create's plan (`trust_source_create`, expected revision 0) holds every
//! member of the new source; an update's (`trust_source_update`, at the
//! stored revision) holds the source's ID, its fifteen mutable members as
//! the request gave them and `changed`, the sorted names of the members that
//! differ from the stored row. Both hold the requester's credential ID.
//! Every member is public: the CA bundle and the reviewer credential are
//! named by reference (`ca_bundle_ref`, `reviewer_credential_ref`), never
//! held, and a plan holds no secret. Destinations are in canonical form, as
//! the syntax rules require. `proof_bounds` is held as its compact JSON
//! text (inferred).
//!
//! The approval ([`crate::operation::approve_operation`]) reruns the write
//! from the locked plan under the approval's locks: for a create, the
//! tenant row `FOR SHARE`, then the syntax, the algorithm names, the
//! entries and the insert; for an update, the tenant row `FOR SHARE` unless
//! the plan is disable-only, then the stored row `FOR NO KEY UPDATE` at the
//! operation's expected revision, then the changed destinations' syntax,
//! the names the plan adds to that row's list, the entries and the
//! compare-and-set. The tenant row is read after both operators' rows, the
//! operation row and the policy row, so a caller the approval refuses
//! learns nothing of the tenant's status, and before the write's own
//! checks; a disabled tenant is [`SourceWriteError::TenantDisabled`],
//! nothing is applied and the operation stays pending (D14), approvable
//! once the tenant is enabled again (lead ruling, 2026-12-11). A cancel or
//! a reject reads no tenant: both narrow. An update plan's class, for that
//! read, is the plan's own (`update_class` of its `status` and `changed`):
//! the tenant row precedes the source row in the lock order, so the row
//! cannot be read first. The request applies a disable-only update at once,
//! so only a plan written outside the service can be disable-only; such a
//! plan is held to it, since the row is locked at the operation's revision
//! (`StaleRevision` otherwise) and the plan's `changed` must be what its
//! changes change on it (`PlanIntegrity` otherwise): a plan the approval
//! applies without reading the tenant is disable-only against the locked
//! row. It refuses
//! with `PlanIntegrity` a create plan whose tenant is not the operation's,
//! and an update plan whose `changed` is not what its changes change on the
//! stored row (both inferred). It does not classify again: the expected
//! revision pins the stored row the class was read from (inferred). The
//! steps are split for it (D26): `apply_create_source` and
//! `apply_locked_update` return the row and its event unstamped, and the
//! caller stamps and appends it. The approval samples the clock once, after
//! the registry write (D28), so a compare-and-set that waited for a token
//! exchange's `FOR KEY SHARE` is judged at the time it finished.
//!
//! # Order and locks
//!
//! Each function, after the pure checks, runs these steps in a savepoint of
//! its own:
//!
//! 0. reads `transaction_isolation` and refuses any value but
//!    `read committed` with [`SourceWriteError::UnsupportedIsolation`],
//!    before any other statement and any lock (see "Isolation");
//! 1. [`authorize_operator_locked`]: the operator's `admin_identity`,
//!    `admin_credential` and `admin_role_binding` rows `FOR SHARE`, in the
//!    `0005` order;
//! 2. an update only: the `trust_source` row by tenant and ID
//!    `FOR NO KEY UPDATE`, and reads the stored destinations and revision.
//!    A missing row is [`RegistryError::NotFound`] and another revision
//!    [`RegistryError::StaleRevision`], both before any entry lock. A
//!    concurrent update of the same source waits here, holding no entry
//!    lock, and then reads the committed revision: `StaleRevision`, not a
//!    deadlock;
//! 3. for each member to check, in the fixed order `discovery_url`, then
//!    `token_review_endpoint`, the matching `egress_allowlist_entry` row
//!    `FOR SHARE`, by `purpose` and `exact_destination` (unique together, so
//!    at most one row each). No kind has both members, so a valid write
//!    locks at most one entry; the fixed order covers a write that sets
//!    both, which the kind checks then reject;
//! 4. the registry write: the insert (whose foreign-key checks take
//!    `FOR KEY SHARE` on the tenant and, for `uploaded_jwks`, the keyset) or
//!    the compare-and-set update. Every full compare-and-set takes the
//!    source row `FOR UPDATE` until the transaction ends, whatever it
//!    changes, a disable or one that changes nothing included.
//!    `update_trust_source` always sets `name`, a column of the unique key
//!    `(tenant_id, name)`. With the `BEFORE UPDATE` row triggers of
//!    `trust_source` (`trust_source_immutable`, `trust_source_revision`),
//!    PostgreSQL chooses the row lock from the columns in the `SET` list,
//!    not from the values that change. `FOR UPDATE` conflicts with the
//!    `FOR KEY SHARE` of a foreign-key check. So, from the compare-and-set
//!    until the commit, every `principal_binding` and `consumed_assertion`
//!    insert that references the source waits, or fails with `55P03` under
//!    a `lock_timeout`; that is, binding writes and token exchanges through
//!    the source. The steps before it (the `FOR NO KEY UPDATE` of step 2
//!    and the operator locks) do not block those inserts. Callers must
//!    commit promptly after an update. The short disable's status-only
//!    write sets `status` and `revision`, no column of a unique key, so its
//!    row lock stays `FOR NO KEY UPDATE`: it neither blocks those inserts
//!    nor waits for them (lead ruling, 2026-12-11; see "The short
//!    disable");
//! 5. `append_audit_event` last, which locks the tenant row
//!    `FOR KEY SHARE` and then the chain head (migrations README, "append
//!    audit events in this order"). It must stay after the compare-and-set.
//!    An update that held the head while its compare-and-set waited for a
//!    consumer's `FOR KEY SHARE` would deadlock with that consumer's own
//!    audit append;
//!
//! So the lock order is: operator rows, then the policy row (`FOR SHARE`,
//! a gated request only), then the tenant row (`FOR SHARE`, a gated
//! request only: a create and every update; see "The gate"), then the
//! source row (`FOR NO KEY UPDATE`, update
//! only; `FOR UPDATE` from step 4 on, but for the short disable), then the
//! egress entry rows (`FOR SHARE`, discovery before TokenReview; none for
//! the short disable), then the write's own locks,
//! then the audit head. A pending request writes no source: after its
//! entries it appends its `administrative_operation.create` event (the
//! audit head) and then inserts the operation. An approval takes its
//! operator rows, then the operation row `FOR NO KEY UPDATE`, then the
//! source row, the entries and the write as above, then samples the clock,
//! then takes the audit head. It also reads the policy row `FOR SHARE`,
//! after the operation row and before the source row, for the signature
//! algorithm policy (see "Algorithm names"), and then, for a create and an
//! update whose plan is not disable-only, the tenant row `FOR SHARE`,
//! before the source row and the entries (see "The gate"). The tenant row
//! comes before `trust_source` as in the `0005` order of the tables (by
//! name), and the append's `FOR KEY SHARE` on it later is weaker than the
//! `FOR SHARE` already held. A tenant status write (an `UPDATE` of the
//! tenant row, whose lock conflicts with `FOR SHARE`) waits for a request
//! or an approval that holds the row, or the write waits for it, before
//! either takes a source row or an entry; as for the keyset writes
//! ([`crate::trust::keyset`], "Order and locks"), no test shows this order
//! free of deadlock with the source row (the migrations README's
//! two-connection tests of "The order of the gated tenant writes" show it
//! with binding rows), and a deadlock would be the retryable `40P01`. This differs from
//! step 1 of "What 0005 adds" in the migrations README, which orders the
//! `0002` to `0004` tables by name (`egress_allowlist_entry` before
//! `instance_security_policy` and `trust_source`) for a write that creates
//! an `administrative_operation`: an update must read the stored row before
//! it knows which entry to lock, and the policy row, which every gated
//! request reads first, comes before both (inferred). An egress entry writer that locked a trust source row after an
//! entry row would deadlock with an update here; PostgreSQL fails one of
//! them with `40P01` ([`RegistryError::Retry`]), a refusal for this write.
//! The egress entry writer of [`crate::admin::egress`] locks no
//! `trust_source` row and creates no operation (with the toggle on and no
//! `single_actor_mode`, its widening create or enable is refused, IR-052);
//! one that creates an operation, once an egress operation kind exists,
//! must lock no `trust_source` row at all either. It may list the affected source IDs
//! without a lock only after its entry `UPDATE`, under `READ COMMITTED`:
//! a source write that checked the entry has committed by then, since the
//! `UPDATE` waited for its `FOR SHARE`, and a later one sees the new status.
//!
//! A disable-only update, the short disable ([`submit_disable_source`])
//! and the full replace alike, reads the tenant row `FOR SHARE` too,
//! deliberately (lead ruling, 2026-12-11): the class of a full replace is
//! known only from the source row, which comes after the tenant row, so
//! every update takes it, and one lock order holds whatever the class. It
//! is never refused for the tenant's status, so the incident path's
//! disable applies in a disabled tenant; but it waits for an uncommitted
//! tenant status write, and a tenant status write waits for it (on the
//! admin router, the write's `lock_timeout` bounds its wait: tasks, "S7
//! router hardening", admin write timeouts). A cancel and a reject read no
//! tenant row.
//!
//! # The short disable
//!
//! [`submit_disable_source`], the `PATCH`'s body of exactly
//! `{"status":"disabled","expected_revision":n}` (public-api API-157's
//! exception), is a status-only update (lead ruling, 2026-12-11): it never
//! reads, compares or classifies the other members, so whether it applies
//! does not depend on them (only its answer reads `proof_bounds`, below).
//! Under
//! the update's locks in its order (the operator rows, the policy row
//! `FOR SHARE`, the tenant row `FOR SHARE`, never refused, then the source
//! row `FOR NO KEY UPDATE`), it reads the source row's revision alone
//! (`NotFound`, `StaleRevision`), sets `status` to `disabled` and the
//! revision one more and no other column, and appends the
//! `trust_source.update` event with outcome `success`, as a full-replace
//! disable does. It has no class and needs no acknowledgement (it reads
//! none), is never gated or pending, and reads neither the signature
//! algorithm policy (it adds no name) nor an egress entry (it changes no
//! destination; the full replace's disable locks none either). An already
//! disabled source takes it the same way.
//!
//! Two things differ from the full replace by design. Its write sets no
//! column of a unique key, so its row lock stays `FOR NO KEY UPDATE`
//! (step 4): a `principal_binding` or `consumed_assertion` insert that
//! references the source neither waits for it nor makes it wait. And it
//! never writes `proof_bounds` or reads it through `f64`: a stored number
//! beyond `f64` precision or range, or bounds nested deeper than
//! `serde_json` reads (only a row written outside the service holds
//! either), keep their bytes, and the row is still disabled. Its answer is
//! the row as written, `proof_bounds` rendered from its `jsonb` text as
//! every answer renders it (an integer from `i64::MIN` to `u64::MAX`
//! exact, any other number the nearest `f64`, so one beyond `f64`
//! precision rounded) and a number beyond range, which no answer can hold,
//! clamped to the largest finite `f64` of its sign; bounds that still
//! cannot be rendered (nesting that reaches `serde_json`'s recursion limit
//! of 128, or any other parse failure) answer `null` (lead ruling,
//! 2026-12-11: the disable always applies; a valid source never stores
//! `null` there). The stored value is unchanged either way. Any other
//! column that fails to decode is still an error, and the write rolls back.
//!
//! The admin API's trust source reads (the `GET` of a source and the list
//! `GET`) read `proof_bounds` as text too and answer each source the same
//! way (`rendered_source`). A row whose numbers are beyond `f64` precision
//! only was always read (200, rounded as above); a row beyond `f64` range or nested
//! too deep failed both reads (500, the list's for the whole page holding
//! it) before they read the text, and now reads too: a number beyond range
//! clamped, bounds that cannot be rendered `null` for that source alone,
//! so no stored `proof_bounds` fails a read, and a page never loses its
//! other sources for one such row. The full replace and its approval lock
//! the row without fetching its `proof_bounds` at all (`lock_source`, an
//! empty object in its place that nothing reads; tasks, "S4 write router:
//! open tasks", note (k)), so a row beyond range or too deep no longer
//! fails them (it was 500). Its class compares the
//! stored column in the database, as for every row: no bounds a request
//! can carry (`serde_json` parsed them, so each number is within `f64`
//! range and the nesting under 128 levels) are `jsonb`-equal to such
//! stored bounds, so `proof_bounds` is always a changed member, and the
//! replace widening (an echo of the answer's clamped number included,
//! whose bounds then have no IR-153 shape, so `check_update_values`
//! refuses it, 400; an echo of its `null` is no object, 400). The replace
//! writes the request's bounds, of that shape, as any widening replace
//! does.
//!
//! `FOR SHARE` on the entry conflicts with the `UPDATE` that disables it,
//! which takes a `FOR NO KEY UPDATE` row lock, and not with another
//! `FOR SHARE`, so concurrent source writes that use one entry do not wait
//! for each other. A disable that starts while a write holds the entry waits
//! until that write commits or rolls back, so the source is never written
//! against an entry that a disable committed before it: either the write
//! commits first and the source is then degraded by the disable at fetch,
//! or the disable commits first and the write sees it. A write that reaches
//! the entry while a disable holds it waits for that disable; under
//! `READ COMMITTED` the lock then returns the row as the disable committed
//! it, `disabled`, and the write is refused.
//!
//! # Isolation
//!
//! The functions run only under `READ COMMITTED`, as
//! [`restore_operator`](crate::persistence::registry::restore_operator)
//! does: step 0 compares `transaction_isolation` by name and refuses any
//! other level, `READ UNCOMMITTED` included, with
//! [`SourceWriteError::UnsupportedIsolation`]. The refusal takes no lock,
//! writes nothing and leaves the caller's transaction usable; the caller
//! retries in a `READ COMMITTED` transaction. The argument of "Order and
//! locks" is written for `READ COMMITTED`, where a lock that waited returns
//! the row as committed. Under `REPEATABLE READ` or `SERIALIZABLE` a lock on
//! a row changed after the snapshot would fail with `40001` instead, and
//! the authorization lookup and the stored-row comparison would read the
//! snapshot; one level keeps one argument. A `40001` or `40P01` from any
//! step is [`RegistryError::Retry`] in [`SourceWriteError::Registry`]:
//! retry the whole transaction.
//!
//! # Audit event
//!
//! One event, last, in the source's tenant: actor the authorized operator
//! (`{"type": "operator", "id": <admin_id>}`), `object_id` the source's ID,
//! outcome `success` (inferred, as for bootstrap and restore; a gated
//! write applied at once has `success_widening` or `success_single_actor`,
//! a disable-only update `success`, and an approved write `success` with
//! the requester as actor, after the approval's own event, at the
//! approval's clock sample: see "The gate"). A create is
//! `trust_source.create` with no previous revision and the new row's
//! revision; an update is `trust_source.update` with the stored and the new
//! revision, for every update, a status-only one included (provisional
//! lead pick, 2026-11-22, open; the action table's convention would name a
//! status-only write `trust_source.enable` or `trust_source.disable`, which
//! have no writer yet; see `persistence::registry::event_actions`). The
//! event envelope has no member for the checked members or the matched
//! entry IDs (no `audit_event` detail column; migrations README, "Not done
//! in `0002`"), so the event records neither (inferred: kept minimal), and
//! never a destination.
//!
//! # Errors and rollback
//!
//! Each function runs its steps in a savepoint (`Transaction::begin` on the
//! caller's transaction), releases it on `Ok` and rolls it back on every
//! `Err`, as bootstrap and restore do: a caller that commits after an `Err`
//! commits none of the function's rows, and its transaction stays usable.
//! Rolling the savepoint back releases the locks taken in it. The caller
//! still rolls back on `Err`, since a failed savepoint rollback leaves the
//! rows in place. A refusal before step 0 (the syntax of a create, or D27
//! of a gated request) runs no statement and takes no savepoint.
//!
//! # Not done here
//!
//! - HTTP: the admin router's trust source routes (S4-2;
//!   `POST /admin/v1/tenants/{tenant}/trust-sources` and
//!   `PATCH .../trust-sources/{source}`) call
//!   [`submit_create_source_with_flagged_event`] and
//!   [`submit_update_source_with_flagged_event`] (the gated writes with the
//!   route's own flagged-use event ID), never the ungated writes, with the
//!   request layer's generated IDs, NUL rejection
//!   and the tenant from the path (see [`crate::admin_http`], "Trust
//!   sources"). The router's trust source reads (`GET` of both paths) go to
//!   the registry directly, not through this module's writes: they read
//!   `proof_bounds` as text and render each source with this module's
//!   `rendered_source`, as the short disable answers it.
//! - Widening: a trust source write counts as widening and needs an IR-054
//!   approval by a second approver while `widening_second_approver` is on
//!   (ruled by the user, 2026-11-22, relayed by the lead; this decides the
//!   IR-052 widening question for this write), except a disable-only update
//!   (Q2, ruled by the user, 2026-11-23). The second-approver flow is
//!   designed in that proposal (accepted, 2026-11-23); no task ID names it
//!   (the nearest owners are T13.3, T13.2, T13.8, T11.6, T10.4 and T10.2).
//!   The gated writes put source writes through it (see "The gate").
//!   `create_source` and `update_source` stay ungated: they apply a create
//!   or an update, a widening one or not, on one operator's authority
//!   without the gate, so with `widening_second_approver` on a widening
//!   one would skip its approval. They are visible only within `trust`
//!   (`pub(super)`, the proposal's PR 7), so no other module of the crate
//!   can call them, and nothing in `trust` calls them outside tests; this
//!   package's integration tests reach them through the `#[doc(hidden)]`
//!   `trust::test_support`, compiled only with the `test-support` feature,
//!   which a normal build leaves off
//!   (`service/tests/ungated_writes_private.rs` checks that such a build
//!   exposes neither and calls neither).
//! - The fetch-time match of a discovered `jwks_uri` against an enabled
//!   `jwks` entry, the degraded health signal and the fetches themselves
//!   (IR-152; T11.2, T11.8).
//! - `ca_bundle_ref` and `reviewer_credential_ref` resolution within the
//!   tenant's secret namespace (IR-034; the resolver's contract, no code
//!   yet, is in the tasks' S4 write router open task (f)(3): the one entry
//!   is `resolve(tenant.secret_namespace, reference)`, the namespace read
//!   from the tenant row at resolve time, no namespace in a reference, no
//!   instance-wide fallback, fail closed), and the other source rules of
//!   T11.1 and T11.8. The tenant's status is read by the gated writes and
//!   their approval only (see "The gate"); the ungated `create_source` and
//!   `update_source`, test-only, read none.
//! - A database backstop of the syntax rules. The egress check has one.
//!   The trigger pattern of `docs/proposals/ir-080-assignment-write-guard.md`
//!   is accepted (ruled by the user, 2026-11-22, relayed by the lead): for
//!   the IR-080 assignment references it is migration `0010`, and for this
//!   check it is migration `0011` (provisional lead pick, 2026-11-22;
//!   migrations README, "What 0011 adds"). Its trigger
//!   `trust_source_egress_enabled`, an `AFTER INSERT OR UPDATE` row
//!   trigger, applies the "What", "Match" and "When" rules above to every
//!   writer at the end of the statement, after the row is written and
//!   every `0004` check has run, locking the entry `FOR SHARE`, and refuses
//!   with `23514` naming `trust_source_discovery_url_egress_enabled` or
//!   `trust_source_token_review_endpoint_egress_enabled`, which the
//!   registry maps to [`RegistryError::Invariant`] of kind
//!   [`InvariantKind::EgressEntryEnabled`]. This path checks first, so it
//!   still refuses with [`SourceWriteError::EgressNotAllowed`]; at step 4
//!   the trigger finds the entry this path holds, so the lock order above
//!   is unchanged. The bare registry functions now get the `Invariant`,
//!   but they still write a non-canonical destination that an enabled
//!   entry lists with exactly that value.
//!
//! [`KNOWN_ALGORITHMS`]: crate::jwk::KNOWN_ALGORITHMS
//! [`authorize_operator_locked`]: crate::persistence::registry::authorize_operator_locked
//! [`InvariantKind::EgressEntryEnabled`]: crate::persistence::registry::InvariantKind::EgressEntryEnabled
//! [`OperatorScope::Tenant`]: crate::persistence::registry::OperatorScope::Tenant
//! [`AdminRole::TrustAdmin`]: crate::persistence::registry::AdminRole::TrustAdmin

use std::{borrow::Cow, fmt, time::SystemTime};

use serde::de::DeserializeOwned;
use sqlx::{Postgres, Row, Transaction, types::Json};
use url::Url;

use super::write::{
    GatedWriteError, Mode, WriteError, append_flagged_use, authorize_gated_requester,
    authorize_trust_admin, authorize_widening_write, in_savepoint, lock_policy_shared,
    lock_tenant_enabled, read_algorithm_policy, read_available_algorithm_policy,
    require_acknowledged, require_read_committed, widening_mode,
};
use crate::algorithm_enforcement::{TRUST_SOURCE_FLAGGED, warn_flagged, warn_refused};
use crate::algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey};
use crate::jwk::Algorithm;
use crate::operation::{
    Gated, OUTCOME_SUCCESS, OperationKind, PendingRequest, Requester, Submission, UnstampedEvent,
    insert_pending,
    source_plan::{CreateSourcePlan, UpdateSourcePlan, changed_members},
};
use crate::persistence::registry::{
    AssertionProfile, AuditActor, EgressPurpose, InvariantKind, JsonObject, NewTrustSource,
    RegistryError, ReplayMode, Status, StoredBounds, TrustSource, TrustSourceChanges,
    TrustSourceKind, TrustSourceText, append_audit_event, binding_profiles_of_source,
    create_trust_source, template_fits, update_trust_source,
};
use crate::verifier::proof_bounds_hold;

/// The member name of a trust source's discovery URL, as errors name it.
pub const DISCOVERY_URL: &str = "discovery_url";

/// The member name of a trust source's TokenReview endpoint, as errors name
/// it.
pub const TOKEN_REVIEW_ENDPOINT: &str = "token_review_endpoint";

/// The member name of a trust source's algorithm allowlist, as errors name
/// it.
pub const ALGORITHMS: &str = "algorithms";

/// The audit action of `create_source` (identity-registry IR-059).
const CREATE_ACTION: &str = "trust_source.create";

/// The audit action of `update_source` (identity-registry IR-059).
const UPDATE_ACTION: &str = "trust_source.update";

/// The outcome of the event of an ungated write (inferred, as for
/// bootstrap).
const SUCCESS: &str = "success";

/// The member name of a source's status, as an update plan's `changed`
/// names it.
const STATUS_MEMBER: &str = "status";

/// The `0003` domain check of a list of names: a JSON array of non-empty
/// strings.
const STRING_LIST_CHECK: &str = "skyoauth_string_list_check";

/// The name a `proof_bounds` of the wrong shape is refused under (IR-153):
/// the `0004` check of the column, which admits any object.
const PROOF_BOUNDS_CHECK: &str = "trust_source_proof_bounds_check";

/// Step 2 of an update: the stored row, every column, locked before any
/// entry so that a concurrent update of the source waits here and holds no
/// entry lock. Its compare-and-set (step 4) then takes the row
/// `FOR UPDATE`, which blocks foreign-key inserts that reference the source
/// until the commit (see the module docs, "Order and locks"). The gate
/// reads the whole row: the class of an update (Q2) and its plan's
/// `changed` compare every mutable member, but `proof_bounds`, which is not
/// fetched at all: the statement selects an empty object in its place, a
/// placeholder that nothing may read, since the class of `proof_bounds` is
/// decided in the database alone ([`PROOF_BOUNDS_EQUAL`]). So stored bounds
/// that `serde_json` refuses (a number beyond `f64` range, nesting to its
/// recursion limit; the tasks' S4 write router note (k)) never fail the
/// lock, and the stored value, of no bound in size, is never loaded.
const LOCK_SOURCE: &str = "SELECT id, tenant_id, name, kind, exact_issuer, discovery_url, \
     jwks_keyset_id, cluster_id, token_review_endpoint, ca_bundle_ref, ca_fingerprint, \
     reviewer_credential_ref, review_timeout_ms, audiences, algorithms, \
     '{}'::jsonb AS proof_bounds, \
     assertion_profile, stale_revocation_acknowledged, replay_mode, status, revision \
     FROM trust_source WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE";

/// The `jsonb` equality of a locked source's `proof_bounds` with the
/// changes' (Q2; see [`proof_bounds_equal`]).
const PROOF_BOUNDS_EQUAL: &str =
    "SELECT proof_bounds = $3 FROM trust_source WHERE tenant_id = $1 AND id = $2";

/// Step 2 of the short disable ([`submit_disable_source`]): the source row
/// by tenant and ID `FOR NO KEY UPDATE`, as [`LOCK_SOURCE`], but its
/// revision only. The short disable reads no other member.
const LOCK_SOURCE_REVISION: &str =
    "SELECT revision FROM trust_source WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE";

/// Step 4 of the short disable: its status-only write of the row
/// [`LOCK_SOURCE_REVISION`] locked at the expected revision. It sets
/// `status` and `revision` (one more, as `trust_source_revision` requires)
/// and no other column, so every other one, the `jsonb` ones included,
/// keeps its stored bytes. Neither is a column of a unique key, so the
/// row lock it takes is `FOR NO KEY UPDATE`, not the `FOR UPDATE` of the
/// full compare-and-set (see the module docs, "Order and locks"). It
/// returns every column [`TrustSource`] reads, but `proof_bounds` as an
/// empty object and the stored one as its `jsonb` text in
/// `proof_bounds_text` ([`rendered_bounds`]).
const DISABLE_SOURCE: &str = "UPDATE trust_source \
     SET status = 'disabled', revision = revision + 1 \
     WHERE tenant_id = $1 AND id = $2 \
     RETURNING id, tenant_id, name, kind, exact_issuer, discovery_url, jwks_keyset_id, \
     cluster_id, token_review_endpoint, ca_bundle_ref, ca_fingerprint, reviewer_credential_ref, \
     review_timeout_ms, audiences, algorithms, '{}'::jsonb AS proof_bounds, \
     proof_bounds::text AS proof_bounds_text, assertion_profile, stale_revocation_acknowledged, \
     replay_mode, status, revision";

/// The largest finite `f64`, as `serde_json` writes it: the answer of a
/// stored `proof_bounds` number beyond `f64` range ([`rendered_bounds`]).
const MAX_FINITE: &str = "1.7976931348623157e+308";

/// Step 3: the entry of one purpose with exactly this destination.
const LOCK_ENTRY: &str = "SELECT id, status FROM egress_allowlist_entry \
     WHERE purpose = $1 AND exact_destination = $2 FOR SHARE";

/// What the write's audit event takes from the caller: its ID
/// (caller-generated, T10.2) and the caller's `now`, never the database's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceAudit<'a> {
    pub event_id: &'a str,
    pub now: SystemTime,
}

/// Why a trust source write ([`submit_create_source`],
/// [`submit_update_source`]) or its approval did not write. On every
/// variant the function's savepoint is rolled back; the caller rolls back
/// too. `Display` and `Debug` never contain a destination or another value
/// of the request.
///
/// The enum is `#[non_exhaustive]`: a later task may add a variant.
#[derive(Debug)]
#[non_exhaustive]
pub enum SourceWriteError {
    /// The presented credential does not authorize a `trust_admin` of the
    /// source's tenant. Every cause is this one value, with no detail.
    Unauthorized,
    /// The member, [`DISCOVERY_URL`] or [`TOKEN_REVIEW_ENDPOINT`], is not a
    /// destination the syntax rules accept (see the module docs, "Rules").
    InvalidDestination {
        /// The member's name, never its value.
        member: &'static str,
    },
    /// No enabled egress allowlist entry of the member's purpose has exactly
    /// the member's value: no entry, a disabled one, or only one of another
    /// purpose.
    EgressNotAllowed {
        /// The member's name, never its value.
        member: &'static str,
    },
    /// The member, [`ALGORITHMS`], names an algorithm that a create may not
    /// name and an update may not add (see the module docs, "Rules",
    /// "Algorithm names").
    AlgorithmName {
        /// The member's name, never the algorithm's.
        member: &'static str,
        /// Why the name is refused.
        reason: AlgorithmNameReason,
    },
    /// The caller's transaction does not run at `READ COMMITTED` (see the
    /// module docs, "Isolation"). Not retryable as is: the caller retries
    /// in a `READ COMMITTED` transaction.
    UnsupportedIsolation,
    /// A gated write that is widening was submitted without
    /// `acknowledge_widening` (proposal section 3, request step 3). Whether
    /// a write is widening is the server's decision (see the module docs,
    /// "The gate").
    WideningNotAcknowledged,
    /// A gated widening write found no `instance_security_policy` row
    /// (before bootstrap; D18).
    PolicyUnavailable,
    /// A gated create, or a gated update that is not disable-only, in a
    /// disabled tenant: such a write widens, and a disabled tenant takes no
    /// widening write (lead ruling, 2026-12-11, as for
    /// [`KeysetWriteError::TenantDisabled`](crate::trust::KeysetWriteError::TenantDisabled)).
    /// Checked after the authorization and the gate's flag and policy
    /// steps, so a caller refused before it learns nothing of the tenant's
    /// status. A disable-only update, the short disable
    /// ([`submit_disable_source`]) included, is never refused with it. The
    /// approval of a pending create or widening update in a tenant disabled
    /// since its request is refused with it too, after the approval's
    /// authorization and the operation row's checks, and the operation stays
    /// pending (see the module docs, "The gate").
    TenantDisabled,
    /// A registry error: a store failure, [`RegistryError::Retry`] (retry
    /// the whole transaction), or the write's own outcome, such as
    /// [`RegistryError::NotFound`], [`RegistryError::StaleRevision`] or a
    /// constraint of the `0004` kind checks.
    Registry(RegistryError),
}

impl fmt::Display for SourceWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => {
                f.write_str("the operator may not write this tenant's trust sources")
            }
            Self::InvalidDestination { member } => write!(
                f,
                "trust source {member} is not a canonical https URL with a host and no userinfo \
                 or fragment"
            ),
            Self::EgressNotAllowed { member } => write!(
                f,
                "trust source {member} matches no enabled egress allowlist entry of its purpose"
            ),
            Self::AlgorithmName {
                member,
                reason: AlgorithmNameReason::Unknown,
            } => write!(
                f,
                "trust source {member} names an algorithm outside the known set"
            ),
            Self::AlgorithmName {
                member,
                reason: AlgorithmNameReason::Refused,
            } => write!(
                f,
                "trust source {member} names an algorithm the signature algorithm policy refuses"
            ),
            Self::UnsupportedIsolation => {
                f.write_str("trust source writes run only at READ COMMITTED")
            }
            Self::WideningNotAcknowledged => {
                f.write_str("the trust source write is widening and was not acknowledged")
            }
            Self::PolicyUnavailable => f.write_str("the instance security policy is unavailable"),
            Self::TenantDisabled => {
                f.write_str("the trust source's tenant is disabled and takes no widening write")
            }
            Self::Registry(err) => write!(f, "trust source write failed: {err}"),
        }
    }
}

impl std::error::Error for SourceWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Registry(err) => Some(err),
            _ => None,
        }
    }
}

impl From<RegistryError> for SourceWriteError {
    fn from(err: RegistryError) -> Self {
        Self::Registry(err)
    }
}

impl From<sqlx::Error> for SourceWriteError {
    fn from(err: sqlx::Error) -> Self {
        Self::Registry(err.into())
    }
}

impl WriteError for SourceWriteError {
    const UNSUPPORTED_ISOLATION: Self = Self::UnsupportedIsolation;
    const UNAUTHORIZED: Self = Self::Unauthorized;
}

impl GatedWriteError for SourceWriteError {
    const WIDENING_NOT_ACKNOWLEDGED: Self = Self::WideningNotAcknowledged;
    const POLICY_UNAVAILABLE: Self = Self::PolicyUnavailable;
}

/// Why [`SourceWriteError::AlgorithmName`] refuses a name.
///
/// The enum is `#[non_exhaustive]`: a later rule may add a reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlgorithmNameReason {
    /// Not one of the JWS names the service knows
    /// ([`KNOWN_ALGORITHMS`](crate::jwk::KNOWN_ALGORITHMS), parsed by
    /// [`Algorithm::from_name`]): `none`, a symmetric `HS256` or any other
    /// spelling.
    Unknown,
    /// A known name every policy key of which the deployment's signature
    /// algorithm policy refuses (`docs/proposals/signature-algorithm-policy.md`,
    /// slice 2): `RS256` and `PS256` only when both `rsa` and `rsa2048` are
    /// refused.
    Refused,
}

/// A member to check: its name, the purpose of the entries that may match
/// it, and its value.
#[derive(Clone, Copy)]
struct Destination<'a> {
    member: &'static str,
    purpose: EgressPurpose,
    value: &'a str,
}

/// The members that are set, in the fixed check order: `discovery_url`,
/// then `token_review_endpoint`.
fn destinations<'a>(
    discovery_url: Option<&'a str>,
    token_review_endpoint: Option<&'a str>,
) -> Vec<Destination<'a>> {
    [
        (DISCOVERY_URL, EgressPurpose::OidcDiscovery, discovery_url),
        (
            TOKEN_REVIEW_ENDPOINT,
            EgressPurpose::TokenReview,
            token_review_endpoint,
        ),
    ]
    .into_iter()
    .filter_map(|(member, purpose, value)| {
        value.map(|value| Destination {
            member,
            purpose,
            value,
        })
    })
    .collect()
}

/// Checks the syntax of `destination` (see the module docs, "Rules").
fn check_syntax(destination: Destination<'_>) -> Result<(), SourceWriteError> {
    if is_canonical_destination(destination.value) {
        Ok(())
    } else {
        Err(SourceWriteError::InvalidDestination {
            member: destination.member,
        })
    }
}

/// Whether `raw` is an egress destination in canonical form: the rule of
/// the module docs ("Rules", "Syntax"), which the user ruled the
/// convention for egress destinations (2026-11-22, relayed by the lead), so
/// the egress entry writer ([`crate::admin::egress`]) applies it to
/// `exact_destination` as well.
pub(crate) fn is_canonical_destination(raw: &str) -> bool {
    // Characters the parser strips, drops or reads as `/`.
    if raw
        .chars()
        .any(|c| c.is_ascii_whitespace() || c.is_control() || c == '\\')
    {
        return false;
    }
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    // Canonical form: the text is what the parser serializes, so it names
    // the host, port and path that are fetched.
    if url.as_str() != raw || bad_escape(raw) {
        return false;
    }
    if url.scheme() != "https" || url.host_str().is_none_or(str::is_empty) {
        return false;
    }
    // No userinfo and no fragment, not even an empty one.
    url.username().is_empty() && url.password().is_none() && url.fragment().is_none()
}

/// Whether `raw` has a `%` that is not a valid escape of a character that
/// must stay encoded. That is either an incomplete or non-hex escape (`%`,
/// `%4`, `%zz`), which the parser keeps as it is while it reports only a
/// syntax violation, or an escape of an unreserved character (RFC 3986
/// section 2.3: a letter, a digit, `-`, `.`, `_` or `~`), which the parser
/// leaves encoded in a path or a query.
fn bad_escape(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.iter().enumerate().any(|(at, &byte)| {
        if byte != b'%' {
            return false;
        }
        let Some(&[high, low]) = bytes.get(at + 1..at + 3) else {
            return true;
        };
        let (Some(high), Some(low)) = (hex(high), hex(low)) else {
            return true;
        };
        let decoded = high << 4 | low;
        decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~')
    })
}

/// The value of one hex digit.
fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// Checks the names of `algorithms` that `stored` does not hold (see the
/// module docs, "Rules", "Algorithm names"): a create passes `None`, so
/// every name is checked; an update passes the stored list, so only an
/// added name is. Each must be a name [`Algorithm::from_name`] parses. An
/// empty name is left to the `skyoauth_string_list` domain, whose refusal
/// it keeps (D27 at a request, the database otherwise).
fn check_algorithm_names(
    algorithms: Option<&[String]>,
    stored: Option<&[String]>,
) -> Result<(), SourceWriteError> {
    for name in added_names(algorithms, stored) {
        if Algorithm::from_name(name).is_none() {
            return Err(SourceWriteError::AlgorithmName {
                member: ALGORITHMS,
                reason: AlgorithmNameReason::Unknown,
            });
        }
    }
    Ok(())
}

/// The surface a trust source create names in its WARN lines.
const CREATE_SURFACE: &str = "trust_source.create";

/// The surface a trust source update names in its WARN lines.
const UPDATE_SURFACE: &str = "trust_source.update";

/// The signature algorithm policy's check of the names of `algorithms`
/// that `stored` does not hold, as [`check_algorithm_names`] selects them
/// (`docs/proposals/signature-algorithm-policy.md`, section 2, "Per trust
/// source kind", and section 5; slice 2), after that check: a name is
/// refused when the policy refuses every policy key it verifies
/// ([`Algorithm::policy_keys`]), so `RS256` and `PS256` only when both
/// `rsa` and `rsa2048` are refused (a 2048-bit key under `rsa2048 =
/// refused` alone is refused one by one, at its keyset version), with
/// [`AlgorithmNameReason::Refused`] after a WARN on `surface`. Otherwise
/// returns the flagged policy keys of the added names, each once, in
/// canonical order (this slice's pick: a name is flagged when it verifies
/// a flagged key and is not refused). A name this check does not parse is
/// [`check_algorithm_names`]'s to refuse, so it is skipped here.
fn check_algorithm_policy(
    algorithms: Option<&[String]>,
    stored: Option<&[String]>,
    policy: &AlgorithmPolicy,
    surface: &'static str,
) -> Result<Vec<PolicyKey>, SourceWriteError> {
    let mut flagged = Vec::new();
    for name in added_names(algorithms, stored) {
        let Some(algorithm) = Algorithm::from_name(name) else {
            continue;
        };
        let keys = algorithm.policy_keys();
        let refused = |key: &PolicyKey| policy.state(*key).refuses_new_use();
        if keys.iter().all(refused) {
            for key in keys {
                warn_refused(surface, *key, policy.state(*key));
            }
            return Err(SourceWriteError::AlgorithmName {
                member: ALGORITHMS,
                reason: AlgorithmNameReason::Refused,
            });
        }
        flagged.extend(
            keys.iter()
                .filter(|key| policy.state(**key) == AlgorithmState::Flagged),
        );
    }
    flagged.sort_unstable();
    flagged.dedup();
    Ok(flagged)
}

/// The names of `algorithms` that `stored` does not hold, but an empty
/// one (see [`check_algorithm_names`]).
fn added_names<'a>(
    algorithms: Option<&'a [String]>,
    stored: Option<&'a [String]>,
) -> impl Iterator<Item = &'a String> {
    algorithms
        .unwrap_or_default()
        .iter()
        .filter(|name| !name.is_empty())
        .filter(move |name| !stored.is_some_and(|stored| stored.contains(name)))
}

/// The WARN `signature_algorithm.flagged` of each flagged key of the
/// source `source_id` (that proposal's section 4): also at a pending
/// request, which writes no event, since no row exists yet or changes.
fn warn_flagged_keys(surface: &'static str, source_id: &str, flagged: &[PolicyKey]) {
    for key in flagged {
        warn_flagged(surface, source_id, *key);
    }
}

/// The new value of a member, when it differs byte-wise from the stored one.
fn changed<'a>(new: &'a Option<String>, stored: Option<&str>) -> Option<&'a str> {
    new.as_deref().filter(|new| Some(*new) != stored)
}

/// Step 3: each destination's entry `FOR SHARE`, in order; each must be
/// enabled.
async fn check_egress(
    transaction: &mut Transaction<'_, Postgres>,
    destinations: &[Destination<'_>],
) -> Result<(), SourceWriteError> {
    for destination in destinations {
        let entry = sqlx::query(LOCK_ENTRY)
            .bind(destination.purpose.as_str())
            .bind(destination.value)
            .fetch_optional(&mut **transaction)
            .await?;
        let enabled = match entry {
            Some(row) => row.try_get::<&str, _>("status")? == Status::Enabled.as_str(),
            None => false,
        };
        if !enabled {
            return Err(SourceWriteError::EgressNotAllowed {
                member: destination.member,
            });
        }
    }
    Ok(())
}

/// A step function's event of a write by `requester` of `source`,
/// unstamped (D26): the caller stamps it with its ID, time and outcome.
fn unstamped(
    requester: &Requester,
    action: &'static str,
    previous_revision: Option<i64>,
    source: &TrustSource,
) -> UnstampedEvent {
    UnstampedEvent {
        tenant_id: Some(source.tenant_id.clone()),
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action,
        object_id: source.id.clone(),
        previous_revision,
        new_revision: Some(source.revision),
    }
}

/// Step 5: `event` stamped with the caller's ID, `now` and `outcome`,
/// through the audit head.
async fn append_stamped(
    transaction: &mut Transaction<'_, Postgres>,
    event: UnstampedEvent,
    event_id: &str,
    now: SystemTime,
    outcome: &str,
) -> Result<(), SourceWriteError> {
    append_audit_event(transaction, &event.stamp(event_id, now, outcome)).await?;
    Ok(())
}

/// The syntax of each destination of a create that is set, then every
/// algorithm name (see the module docs, "Rules"), before any statement.
fn check_create_syntax(new: &NewTrustSource) -> Result<(), SourceWriteError> {
    let destinations = destinations(
        new.discovery_url.as_deref(),
        new.token_review_endpoint.as_deref(),
    );
    for destination in &destinations {
        check_syntax(*destination)?;
    }
    check_algorithm_names(new.algorithms.as_deref(), None)
}

/// A refusal of the `0003`/`0004` `CHECK` named `constraint`, as the
/// registry maps the database's.
fn check_violation(constraint: &'static str) -> SourceWriteError {
    RegistryError::Invariant {
        kind: InvariantKind::Check,
        constraint: Some(constraint),
    }
    .into()
}

/// The bound of a source's free-text members (`0004`: its name, issuer
/// and secret references), in bytes.
const MAX_TEXT_BYTES: usize = 2048;

/// The bound of a source's ID columns (`0004`: its own ID, its keyset's
/// and its cluster's), in bytes.
const MAX_ID_BYTES: usize = 255;

/// Whether `value` holds a character `[[:space:][:cntrl:]]` matches under
/// the `"C"` collation, as the `0004` `_no_space_check`s test it: the ASCII
/// space and Unicode's `Cc` category (U+0000 to U+001F, U+007F to U+009F),
/// which holds the other ASCII whitespace.
fn has_space(value: &str) -> bool {
    value.chars().any(|c| c == ' ' || c.is_control())
}

/// The members of a source that the `0004` checks of the caller's values
/// read alone, whatever the source's kind (see the module docs, "The
/// gate"), as a create and an update share them. A member that is `None`
/// is not checked: unset, or not the request's (an update's ID, keyset and
/// cluster are the stored row's, immutable).
struct SourceValues<'a> {
    id: Option<&'a str>,
    name: &'a str,
    exact_issuer: &'a str,
    jwks_keyset_id: Option<&'a str>,
    cluster_id: Option<&'a str>,
    ca_bundle_ref: Option<&'a str>,
    ca_fingerprint: Option<&'a str>,
    reviewer_credential_ref: Option<&'a str>,
    review_timeout_ms: Option<i32>,
    audiences: &'a [String],
    algorithms: Option<&'a [String]>,
    stale_revocation_acknowledged: Option<bool>,
}

impl<'a> SourceValues<'a> {
    /// The values of the new source `new`.
    fn of_create(new: &'a NewTrustSource) -> Self {
        Self {
            id: Some(&new.id),
            name: &new.name,
            exact_issuer: &new.exact_issuer,
            jwks_keyset_id: new.jwks_keyset_id.as_deref(),
            cluster_id: new.cluster_id.as_deref(),
            ca_bundle_ref: new.ca_bundle_ref.as_deref(),
            ca_fingerprint: new.ca_fingerprint.as_deref(),
            reviewer_credential_ref: new.reviewer_credential_ref.as_deref(),
            review_timeout_ms: new.review_timeout_ms,
            audiences: &new.audiences,
            algorithms: new.algorithms.as_deref(),
            stale_revocation_acknowledged: new.stale_revocation_acknowledged,
        }
    }

    /// The values an update's `changes` send: its mutable members (the ID,
    /// the keyset and the cluster are the stored row's).
    fn of_update(changes: &'a TrustSourceChanges) -> Self {
        Self {
            id: None,
            name: &changes.name,
            exact_issuer: &changes.exact_issuer,
            jwks_keyset_id: None,
            cluster_id: None,
            ca_bundle_ref: changes.ca_bundle_ref.as_deref(),
            ca_fingerprint: changes.ca_fingerprint.as_deref(),
            reviewer_credential_ref: changes.reviewer_credential_ref.as_deref(),
            review_timeout_ms: changes.review_timeout_ms,
            audiences: &changes.audiences,
            algorithms: changes.algorithms.as_deref(),
            stale_revocation_acknowledged: changes.stale_revocation_acknowledged,
        }
    }
}

/// The members of a source row that the `0004` kind, profile and replay
/// checks read: a create's, or an update's changes over the stored row's
/// immutable `kind`, `jwks_keyset_id` and `cluster_id`.
struct SourceShape<'a> {
    kind: TrustSourceKind,
    discovery_url: Option<&'a str>,
    jwks_keyset_id: Option<&'a str>,
    cluster_id: Option<&'a str>,
    token_review_endpoint: Option<&'a str>,
    ca_bundle_ref: Option<&'a str>,
    ca_fingerprint: Option<&'a str>,
    reviewer_credential_ref: Option<&'a str>,
    review_timeout_ms: Option<i32>,
    algorithms: Option<&'a [String]>,
    assertion_profile: AssertionProfile,
    stale_revocation_acknowledged: Option<bool>,
    replay_mode: ReplayMode,
    proof_bounds: &'a JsonObject,
}

impl<'a> SourceShape<'a> {
    /// The shape of the new source `new`.
    fn of_create(new: &'a NewTrustSource) -> Self {
        Self {
            kind: new.kind,
            discovery_url: new.discovery_url.as_deref(),
            jwks_keyset_id: new.jwks_keyset_id.as_deref(),
            cluster_id: new.cluster_id.as_deref(),
            token_review_endpoint: new.token_review_endpoint.as_deref(),
            ca_bundle_ref: new.ca_bundle_ref.as_deref(),
            ca_fingerprint: new.ca_fingerprint.as_deref(),
            reviewer_credential_ref: new.reviewer_credential_ref.as_deref(),
            review_timeout_ms: new.review_timeout_ms,
            algorithms: new.algorithms.as_deref(),
            assertion_profile: new.assertion_profile,
            stale_revocation_acknowledged: new.stale_revocation_acknowledged,
            replay_mode: new.replay_mode,
            proof_bounds: &new.proof_bounds,
        }
    }

    /// The shape an update of `stored` to `changes` would write: the stored
    /// row's immutable members, the new mutable ones.
    fn of_update(stored: &'a TrustSource, changes: &'a TrustSourceChanges) -> Self {
        Self {
            kind: stored.kind,
            discovery_url: changes.discovery_url.as_deref(),
            jwks_keyset_id: stored.jwks_keyset_id.as_deref(),
            cluster_id: stored.cluster_id.as_deref(),
            token_review_endpoint: changes.token_review_endpoint.as_deref(),
            ca_bundle_ref: changes.ca_bundle_ref.as_deref(),
            ca_fingerprint: changes.ca_fingerprint.as_deref(),
            reviewer_credential_ref: changes.reviewer_credential_ref.as_deref(),
            review_timeout_ms: changes.review_timeout_ms,
            algorithms: changes.algorithms.as_deref(),
            assertion_profile: changes.assertion_profile,
            stale_revocation_acknowledged: changes.stale_revocation_acknowledged,
            replay_mode: changes.replay_mode,
            proof_bounds: &changes.proof_bounds,
        }
    }
}

/// Which of the checks of [`value_refusals`] to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checks {
    /// D27's plainly typed ones (non-empty, `> 0`, `true`), before any
    /// statement.
    Typed,
    /// All of them, before a request is queued.
    All,
}

/// The `0004` checks of the caller's values that refuse `values`, by
/// constraint name: of each free-text member (the name, the issuer, the
/// three secret references; a destination is the syntax rules' and the
/// egress entries', see [`check_create_values`]) not empty (`_check`), no
/// space or control character ([`has_space`], `_no_space_check`) and at
/// most 2048 bytes (`_octet_length_check`); the ID, the keyset's and the
/// cluster's at most 255 bytes (`_octet_length_check`) and the ID and the
/// cluster not empty (`_check`); each audience at most 2048 bytes
/// (`_octet_length_check`) and of 0x21 to 0x7E only (`_printable_check`);
/// the lists not empty, a positive
/// `review_timeout_ms`, `stale_revocation_acknowledged` true when set.
/// With [`Checks::Typed`], only the plainly typed ones: the non-empty
/// checks, the lists, the timeout and the acknowledgement.
fn value_refusals(values: &SourceValues<'_>, scope: Checks) -> Vec<&'static str> {
    let text = [
        (
            Some(values.name),
            [
                "trust_source_name_check",
                "trust_source_name_no_space_check",
                "trust_source_name_octet_length_check",
            ],
        ),
        (
            Some(values.exact_issuer),
            [
                "trust_source_exact_issuer_check",
                "trust_source_exact_issuer_no_space_check",
                "trust_source_exact_issuer_octet_length_check",
            ],
        ),
        (
            values.ca_bundle_ref,
            [
                "trust_source_ca_bundle_ref_check",
                "trust_source_ca_bundle_ref_no_space_check",
                "trust_source_ca_bundle_ref_octet_length_check",
            ],
        ),
        (
            values.ca_fingerprint,
            [
                "trust_source_ca_fingerprint_check",
                "trust_source_ca_fingerprint_no_space_check",
                "trust_source_ca_fingerprint_octet_length_check",
            ],
        ),
        (
            values.reviewer_credential_ref,
            [
                "trust_source_reviewer_credential_ref_check",
                "trust_source_reviewer_credential_ref_no_space_check",
                "trust_source_reviewer_credential_ref_octet_length_check",
            ],
        ),
    ];
    // Each check: whether it refuses, whether D27 types it plainly, its name.
    let mut checks = Vec::new();
    for (value, [non_empty, no_space, length]) in text {
        let Some(value) = value else { continue };
        checks.extend([
            (value.is_empty(), true, non_empty),
            (has_space(value), false, no_space),
            (value.len() > MAX_TEXT_BYTES, false, length),
        ]);
    }
    let empty = |value: Option<&str>| value.is_some_and(str::is_empty);
    let long = |value: Option<&str>| value.is_some_and(|value| value.len() > MAX_ID_BYTES);
    checks.extend([
        (
            values.algorithms.is_some_and(<[String]>::is_empty),
            true,
            "trust_source_algorithms_check",
        ),
        (
            values.audiences.is_empty(),
            true,
            "trust_source_audiences_check",
        ),
        (
            values.audiences.iter().any(|a| a.len() > MAX_TEXT_BYTES),
            false,
            "trust_source_audiences_octet_length_check",
        ),
        (
            // An empty string is the list domain's to refuse, first.
            values
                .audiences
                .iter()
                .any(|a| !a.bytes().all(|b| b.is_ascii_graphic())),
            false,
            "trust_source_audiences_printable_check",
        ),
        (
            empty(values.cluster_id),
            true,
            "trust_source_cluster_id_check",
        ),
        (
            long(values.cluster_id),
            false,
            "trust_source_cluster_id_octet_length_check",
        ),
        (empty(values.id), true, "trust_source_id_check"),
        (long(values.id), false, "trust_source_id_octet_length_check"),
        (
            long(values.jwks_keyset_id),
            false,
            "trust_source_jwks_keyset_id_octet_length_check",
        ),
        (
            values.review_timeout_ms.is_some_and(|ms| ms <= 0),
            true,
            "trust_source_review_timeout_ms_check",
        ),
        (
            values.stale_revocation_acknowledged == Some(false),
            true,
            "trust_source_stale_revocation_acknowledged_check",
        ),
    ]);
    checks
        .into_iter()
        .filter(|(fails, typed, _)| *fails && (*typed || scope == Checks::All))
        .map(|(_, _, name)| name)
        .collect()
}

/// The `0004` kind, profile and replay checks that refuse `shape`, by
/// constraint name: `discovery_url` set exactly for `oidc_discovery`,
/// `jwks_keyset_id` exactly for `uploaded_jwks`, the six TokenReview
/// members all set for `kubernetes_token_review` and none for another
/// kind, `algorithms` set exactly for a kind other than
/// `kubernetes_token_review`, which takes only `projected_service_account`;
/// `stale_revocation_acknowledged` set exactly for
/// `projected_service_account` on `oidc_discovery` or `uploaded_jwks`; and
/// `single_use` only with `on_demand_jwt` on those two kinds.
fn shape_refusals(shape: &SourceShape<'_>) -> Vec<&'static str> {
    let review = shape.kind == TrustSourceKind::KubernetesTokenReview;
    let local = !review;
    let token_review_fields = [
        shape.cluster_id.is_some(),
        shape.token_review_endpoint.is_some(),
        shape.ca_bundle_ref.is_some(),
        shape.ca_fingerprint.is_some(),
        shape.reviewer_credential_ref.is_some(),
        shape.review_timeout_ms.is_some(),
    ];
    let projected = shape.assertion_profile == AssertionProfile::ProjectedServiceAccount;
    let checks = [
        (
            shape.algorithms.is_some() != local,
            "trust_source_algorithms_kind_check",
        ),
        (
            shape.discovery_url.is_some() != (shape.kind == TrustSourceKind::OidcDiscovery),
            "trust_source_discovery_url_kind_check",
        ),
        (
            shape.jwks_keyset_id.is_some() != (shape.kind == TrustSourceKind::UploadedJwks),
            "trust_source_jwks_keyset_id_kind_check",
        ),
        (
            !(shape.replay_mode == ReplayMode::Reusable
                || (shape.assertion_profile == AssertionProfile::OnDemandJwt && local)),
            "trust_source_single_use_replay_check",
        ),
        (
            shape.stale_revocation_acknowledged.is_some() != (local && projected),
            "trust_source_stale_revocation_kind_check",
        ),
        (
            !proof_bounds_hold(shape.kind, shape.proof_bounds),
            PROOF_BOUNDS_CHECK,
        ),
        (
            !token_review_fields.iter().all(|set| *set == review),
            "trust_source_token_review_fields_kind_check",
        ),
        (
            review && !projected,
            "trust_source_token_review_profile_check",
        ),
    ];
    checks
        .into_iter()
        .filter(|(fails, _)| *fails)
        .map(|(_, name)| name)
        .collect()
}

/// The `skyoauth_string_list` domain of `audiences` and `algorithms` (each
/// name a non-empty string; a member being a string is the type's), then
/// the first of `refused` by name, each with the refusal the database
/// gives: PostgreSQL coerces a value to the column's domain before it runs
/// the table's checks, and runs those by name (inferred order, as D27's).
fn first_refusal(
    (audiences, algorithms): (&[String], Option<&[String]>),
    refused: impl IntoIterator<Item = &'static str>,
) -> Result<(), SourceWriteError> {
    let lists = std::iter::once(audiences).chain(algorithms);
    if lists.flatten().any(String::is_empty) {
        return Err(check_violation(STRING_LIST_CHECK));
    }
    match refused.into_iter().min() {
        Some(constraint) => Err(check_violation(constraint)),
        None => Ok(()),
    }
}

/// The pure checks of a gated create, before any statement: the syntax of
/// its destinations and its algorithm names, then D27, the plainly typed
/// `0003`/`0004` checks of its values ([`value_refusals`] with
/// [`Checks::Typed`]), the domain first and then by name
/// ([`first_refusal`]).
fn check_create_request(new: &NewTrustSource) -> Result<(), SourceWriteError> {
    check_create_syntax(new)?;
    let values = SourceValues::of_create(new);
    first_refusal(
        (&new.audiences, new.algorithms.as_deref()),
        value_refusals(&values, Checks::Typed),
    )
}

/// Every `0003`/`0004` check of a create's own values ([`value_refusals`]
/// with [`Checks::All`], and the kind, profile and replay checks,
/// [`shape_refusals`]), the domain first and then by name
/// ([`first_refusal`]), as the insert would refuse them: run where the
/// insert would, after the egress entries, before a pending create is
/// queued, so that a create no approve could insert is never queued and is
/// refused the same with the gate on or off. An applied create, and the
/// approve of a pending one, run them too, before the insert: the shape of
/// `proof_bounds` (IR-153) is checked here alone, not by the database. A
/// destination is left to the
/// syntax rules, which refuse an empty one and one with a space or a
/// control character (inferred), and to its egress entry, which no
/// destination over 2048 bytes matches (the bound of
/// `egress_allowlist_entry.exact_destination`), so neither destination
/// reaches its own `0004` checks; the tenant is the authorization's, which
/// no tenant ID over 255 bytes passes.
fn check_create_values(new: &NewTrustSource) -> Result<(), SourceWriteError> {
    let mut refused = value_refusals(&SourceValues::of_create(new), Checks::All);
    refused.extend(shape_refusals(&SourceShape::of_create(new)));
    first_refusal((&new.audiences, new.algorithms.as_deref()), refused)
}

/// The pure checks of a gated update, before any statement: the `0003`
/// domain, then D27, the plainly typed `0004` checks of its values
/// ([`value_refusals`] with [`Checks::Typed`]), by name. The others wait
/// for the stored row ([`check_update_values`]), and the destinations and
/// the algorithm names are checked once the stored row says which changed
/// or which are added (see the module docs, "Rules").
fn check_update_request(changes: &TrustSourceChanges) -> Result<(), SourceWriteError> {
    let lists = (&changes.audiences[..], changes.algorithms.as_deref());
    first_refusal(
        lists,
        value_refusals(&SourceValues::of_update(changes), Checks::Typed),
    )
}

/// Every `0003`/`0004` check of the values a widening update of `stored`
/// to `changes` would write ([`value_refusals`] with [`Checks::All`] of
/// the members it sends, and [`shape_refusals`] on the stored kind, keyset
/// and cluster, which are immutable), the domain first and then by name,
/// as its compare-and-set would refuse them: run where that would, after
/// the egress entries, before a pending update is queued, so that an
/// update no approve could apply is never queued and is refused the same
/// with the gate on or off. An applied widening update, and the approve of
/// a pending one, run them too, before the compare-and-set: the shape of
/// `proof_bounds` (IR-153) is checked here alone, not by the database. A
/// disable-only one runs none (it writes the stored members and keeps the
/// stored `proof_bounds`).
fn check_update_values(
    stored: &TrustSource,
    changes: &TrustSourceChanges,
) -> Result<(), SourceWriteError> {
    let mut refused = value_refusals(&SourceValues::of_update(changes), Checks::All);
    refused.extend(shape_refusals(&SourceShape::of_update(stored, changes)));
    let lists = (&changes.audiences[..], changes.algorithms.as_deref());
    first_refusal(lists, refused)
}

/// When `changes` moves the exact issuer or the `assertion_profile` of
/// `stored`, checks that every binding of the source still fits it
/// (ADR-016 item 4; [`template_fits`]).
///
/// A binding's writer locks the source `FOR KEY SHARE` before its write.
/// An applying update calls this after its compare-and-set, which holds
/// the row `FOR UPDATE` (module docs, step 4): the compare-and-set has
/// waited for every earlier writer, whose binding this read then sees, and
/// a later writer waits for the commit and checks the new row. The short
/// disable's `FOR NO KEY UPDATE` conflicts with neither. A pending update
/// calls this before any write, so its answer is advisory: the approve
/// checks again.
async fn check_bindings_fit(
    transaction: &mut Transaction<'_, Postgres>,
    stored: &TrustSource,
    changes: &TrustSourceChanges,
) -> Result<(), SourceWriteError> {
    if changes.exact_issuer == stored.exact_issuer
        && changes.assertion_profile == stored.assertion_profile
    {
        return Ok(());
    }
    let profiles =
        binding_profiles_of_source(&mut **transaction, &stored.tenant_id, &stored.id).await?;
    let fits = profiles.into_iter().all(|profile| {
        template_fits(
            profile,
            &changes.exact_issuer,
            stored.kind,
            changes.assertion_profile,
        )
    });
    if fits {
        Ok(())
    } else {
        Err(RegistryError::TemplateMisfit.into())
    }
}

/// The post-authorization steps of a create (D26): steps 3 and 4, by
/// `requester`, whom the caller authorized: the syntax of the destinations
/// and the algorithm names (again, for the approve, whose plan no request
/// checked in this transaction), each entry `FOR SHARE` and the insert.
/// Returns the row and
/// its `trust_source.create` event, unstamped; the caller appends it.
///
/// With `policy`, the row's signature algorithm policy that the gated
/// request or the approval read, the names are checked against it after
/// the syntax and before the entries ([`check_algorithm_policy`]); the
/// flagged policy keys are returned with the row, and their WARN logged.
/// The ungated `create_source`, test-only, passes none: it applies no
/// gate either.
pub(crate) async fn apply_create_source(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    new: &NewTrustSource,
    policy: Option<&AlgorithmPolicy>,
) -> Result<SourceApplied, SourceWriteError> {
    check_create_syntax(new)?;
    let flagged = match policy {
        Some(policy) => {
            check_algorithm_policy(new.algorithms.as_deref(), None, policy, CREATE_SURFACE)?
        }
        None => Vec::new(),
    };
    let destinations = destinations(
        new.discovery_url.as_deref(),
        new.token_review_endpoint.as_deref(),
    );
    check_egress(transaction, &destinations).await?;
    // The insert's checks of the values, and the shape of `proof_bounds`,
    // which only this service checks.
    check_create_values(new)?;
    let source = create_trust_source(&mut **transaction, new).await?;
    let event = unstamped(requester, CREATE_ACTION, None, &source);
    warn_flagged_keys(CREATE_SURFACE, &source.id, &flagged);
    Ok((source, event, flagged))
}

/// A write's row, its event (unstamped) and the policy keys of the
/// flagged algorithm names it added.
pub(crate) type SourceApplied = (TrustSource, UnstampedEvent, Vec<PolicyKey>);

/// A direct write's flagged-use event: after the write's own event, when
/// `flagged` holds a key, its `trust_source.use_flagged_algorithm` event
/// `flagged_use` with `event_id` (that proposal's section 4).
async fn append_flagged_names(
    transaction: &mut Transaction<'_, Postgres>,
    flagged: &[PolicyKey],
    flagged_use: UnstampedEvent,
    (event_id, now): (Option<&str>, SystemTime),
) -> Result<(), SourceWriteError> {
    if flagged.is_empty() {
        return Ok(());
    }
    append_flagged_use(transaction, flagged_use, event_id, now).await
}

/// Creates the trust source `new` at revision 1 for the operator whose
/// credential has `public_identity`, after the IR-152 egress check of its
/// `discovery_url` and `token_review_endpoint`, and appends its
/// `trust_source.create` event last, in `transaction` (see the module docs
/// for the rules, the order and the locks). Runs only under
/// `READ COMMITTED`. The caller commits on `Ok` and rolls back on `Err`.
///
/// Ungated: it applies a widening write on one operator's authority, so it
/// is visible only within `trust` (see the module docs, "Not done here");
/// [`submit_create_source`] is the gated write. Nothing in the crate calls
/// it outside tests: the integration tests reach it through
/// `trust::test_support` (the `test-support` feature).
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "ungated: tests only, through test_support")
)]
pub(super) async fn create_source(
    transaction: &mut Transaction<'_, Postgres>,
    public_identity: &str,
    new: &NewTrustSource,
    audit: &SourceAudit<'_>,
) -> Result<TrustSource, SourceWriteError> {
    check_create_syntax(new)?;
    in_savepoint(transaction, async |savepoint| {
        create_steps(savepoint, public_identity, new, audit).await
    })
    .await
}

/// Steps 0 to 5 of `create_source`, in its savepoint.
async fn create_steps(
    transaction: &mut Transaction<'_, Postgres>,
    public_identity: &str,
    new: &NewTrustSource,
    audit: &SourceAudit<'_>,
) -> Result<TrustSource, SourceWriteError> {
    require_read_committed::<SourceWriteError>(transaction).await?;
    let requester =
        authorize_trust_admin::<SourceWriteError>(transaction, public_identity, &new.tenant_id)
            .await?;
    let (source, event, _) = apply_create_source(transaction, &requester, new, None).await?;
    append_stamped(transaction, event, audit.event_id, audit.now, SUCCESS).await?;
    Ok(source)
}

/// Requests the create of the trust source `new` (proposal section 3,
/// "Request"): a widening write, enabled or disabled, for the `trust_admin`
/// of `new.tenant_id` whose credential has `submission.public_identity`.
///
/// Before any statement: the syntax of its destinations, its algorithm
/// names and D27. Then, in a savepoint, only under `READ COMMITTED`: the
/// requester's rows
/// `FOR SHARE` (with its instance `security_admin` binding, if any; Q4),
/// `acknowledge_widening` ([`SourceWriteError::WideningNotAcknowledged`]),
/// the policy row `FOR SHARE` ([`SourceWriteError::PolicyUnavailable`]),
/// the tenant row `FOR SHARE` ([`SourceWriteError::TenantDisabled`] for a
/// disabled tenant, whatever the mode), and the mode:
///
/// - `widening_second_approver` off: applied at once, as
///   `create_source`, with the event's outcome `success_widening` (D23);
/// - on, `single_actor_mode` on and the requester also an instance
///   `security_admin`: applied at once, outcome `success_single_actor`
///   (Q4);
/// - otherwise the create's checks (each destination's entry `FOR SHARE`,
///   enabled), then every `0003`/`0004` check of its own values, as the
///   insert would refuse them (see the module docs, "The gate"), then a
///   pending `trust_source_create` operation at expected revision 0, whose
///   plan holds the source's members. No source is written.
///
/// The caller commits on `Ok` and rolls back on `Err`.
pub async fn submit_create_source(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    new: &NewTrustSource,
) -> Result<Gated<TrustSource>, SourceWriteError> {
    submit_create_source_with_flagged_event(transaction, submission, new, None).await
}

/// [`submit_create_source`] with the signature algorithm policy's
/// flagged-use event ID (`docs/proposals/signature-algorithm-policy.md`,
/// sections 4 and 5; slice 2). Both read the policy from the row the
/// request locked at step 4 and check every algorithm name against it
/// (`check_algorithm_policy`), at an applied and at a pending request
/// alike, after the names' parse and before the entries: a name whose
/// every policy key is `refused` is [`SourceWriteError::AlgorithmName`]
/// with [`AlgorithmNameReason::Refused`], and nothing is written. A name
/// on a `flagged` key is accepted with a WARN; an applied create appends
/// its `trust_source.use_flagged_algorithm` event after its own, with
/// `flagged_event_id`, or without one (as [`submit_create_source`]) an ID
/// from the production generator, and a pending one appends none. This
/// entry point exists so a caller (the admin API, which draws the ID with
/// the write's others, and tests) names that event.
pub async fn submit_create_source_with_flagged_event(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    new: &NewTrustSource,
    flagged_event_id: Option<&str>,
) -> Result<Gated<TrustSource>, SourceWriteError> {
    check_create_request(new)?;
    in_savepoint(transaction, async |savepoint| {
        submit_create_steps(savepoint, submission, new, flagged_event_id).await
    })
    .await
}

/// Request steps 0 to 8 of [`submit_create_source`], in its savepoint.
async fn submit_create_steps(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    new: &NewTrustSource,
    flagged_event_id: Option<&str>,
) -> Result<Gated<TrustSource>, SourceWriteError> {
    require_read_committed::<SourceWriteError>(transaction).await?;
    let (requester, mode) =
        authorize_widening_write::<SourceWriteError>(transaction, submission, &new.tenant_id)
            .await?;
    // A create widens: the tenant row `FOR SHARE` after the policy row and
    // before the names, the entries and the insert, whatever the mode.
    require_enabled_tenant(transaction, &new.tenant_id).await?;
    let policy = read_algorithm_policy::<SourceWriteError>(transaction).await?;
    match mode {
        Mode::Apply(outcome) => {
            let (source, event, flagged) =
                apply_create_source(transaction, &requester, new, Some(&policy)).await?;
            let flagged_use = event.flagged_use(TRUST_SOURCE_FLAGGED);
            append_stamped(
                transaction,
                event,
                submission.event_id,
                submission.now,
                outcome,
            )
            .await?;
            let flagged_id = (flagged_event_id, submission.now);
            append_flagged_names(transaction, &flagged, flagged_use, flagged_id).await?;
            Ok(Gated::Applied(source))
        }
        Mode::Pending => {
            let flagged =
                check_algorithm_policy(new.algorithms.as_deref(), None, &policy, CREATE_SURFACE)?;
            let destinations = destinations(
                new.discovery_url.as_deref(),
                new.token_review_endpoint.as_deref(),
            );
            check_egress(transaction, &destinations).await?;
            // The insert's checks of the create's own values, where the
            // insert would run them: none is queued that no approve can
            // insert.
            check_create_values(new)?;
            let plan = CreateSourcePlan::new(&requester.credential_id, new);
            let request = PendingRequest {
                kind: OperationKind::TrustSourceCreate,
                tenant_id: Some(&new.tenant_id),
                // A create has no target revision (migrations README, "What 0005
                // adds": `expected_revision` is 0 for a create).
                expected_revision: 0,
                plan: plan.to_plan(),
            };
            let pending =
                insert_pending::<SourceWriteError>(transaction, submission, &requester, request)
                    .await?;
            warn_flagged_keys(CREATE_SURFACE, &new.id, &flagged);
            Ok(Gated::Pending(pending))
        }
    }
}

/// The tenant check of a widening write (lead ruling, 2026-12-11; see the
/// module docs, "The gate"): the tenant row `FOR SHARE`
/// ([`lock_tenant_enabled`], the statement of [`crate::trust::keyset`]'s
/// tenant check, held until the transaction ends once the write succeeds);
/// a disabled tenant is
/// [`SourceWriteError::TenantDisabled`]. A gated create runs it after the
/// authorization, the flag and the policy row, before the algorithm names
/// and the entries; the approval of a pending create, or of a pending
/// update whose plan is not disable-only, runs it after both operators'
/// rows, the operation row and the policy row, before the source row and
/// the entries.
pub(crate) async fn require_enabled_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<(), SourceWriteError> {
    if lock_tenant_enabled::<SourceWriteError>(transaction, tenant_id).await? {
        Ok(())
    } else {
        Err(SourceWriteError::TenantDisabled)
    }
}

/// Step 2 of an update: the stored row of the source `id` of `tenant_id`,
/// every column, `FOR NO KEY UPDATE`, before any entry lock, so that a
/// concurrent update of the source waits here and holds no entry lock. A
/// missing row is [`RegistryError::NotFound`] and another revision than
/// `expected_revision` [`RegistryError::StaleRevision`].
///
/// The stored `proof_bounds` is never fetched (the tasks' S4 write router
/// note (k)): the returned row's `proof_bounds` is an empty object, a
/// placeholder that callers must not read, so a full replace or its
/// approval reaches every stored row, also one whose bounds `serde_json`
/// refuses. Nothing in the update reads it: the class and the plan's
/// `changed` take [`proof_bounds_equal`], the database's `jsonb` equality
/// of the stored column, and the write and its answer and event are the
/// new row's.
pub(crate) async fn lock_source(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<TrustSource, SourceWriteError> {
    let stored: TrustSource = sqlx::query_as(LOCK_SOURCE)
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or(RegistryError::NotFound)?;
    if stored.revision != expected_revision {
        return Err(RegistryError::StaleRevision.into());
    }
    Ok(stored)
}

/// Step 2 of the short disable ([`submit_disable_source`]), as
/// [`lock_source`]'s, but it reads the revision alone: the row of the
/// source `id` of `tenant_id` `FOR NO KEY UPDATE`; a missing row is
/// [`RegistryError::NotFound`] and another revision than
/// `expected_revision` [`RegistryError::StaleRevision`]. No other column
/// is read, so no stored value can fail to decode or be rounded.
async fn lock_source_revision(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<(), SourceWriteError> {
    let revision: i64 = sqlx::query_scalar(LOCK_SOURCE_REVISION)
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or(RegistryError::NotFound)?;
    if revision != expected_revision {
        return Err(RegistryError::StaleRevision.into());
    }
    Ok(())
}

/// A source read with its `proof_bounds` as text (the row
/// [`DISABLE_SOURCE`] returns, and the admin API's trust source reads,
/// [`TrustSourceText`]), as the short disable and those reads answer it:
/// every column as [`TrustSource`] reads it, but `proof_bounds`, which
/// [`rendered_bounds`] reads from its `jsonb` text.
///
/// Any other column that does not decode has failed the read already, as
/// for any read (the short disable then rolls back, a read is 500). Stored
/// bounds that cannot be rendered are no error: the source is answered with
/// [`DisabledSource::proof_bounds_rendered`] false and an empty
/// `proof_bounds`, and the short disable stands; a page of the list loses
/// no other source for it.
pub(crate) fn rendered_source(stored: TrustSourceText) -> DisabledSource {
    let TrustSourceText {
        mut source,
        proof_bounds,
    } = stored;
    let rendered = rendered_bounds(&proof_bounds);
    let proof_bounds_rendered = rendered.is_some();
    source.proof_bounds = rendered.unwrap_or_default();
    DisabledSource {
        source,
        proof_bounds_rendered,
    }
}

/// The answer of a stored `proof_bounds`, the short disable's and the trust
/// source reads', from its `jsonb` text (lead ruling, 2026-12-11): as every
/// answer renders it through `serde_json` (without `arbitrary_precision`),
/// an integer written without a fraction or an exponent from `i64::MIN` to
/// `u64::MAX` exact (`9007199254740993` answers `9007199254740993`), and
/// any other number, an integer beyond those or one with a fraction or an
/// exponent, the nearest `f64`; but a number beyond `f64` range, which
/// `serde_json` refuses and only a row written outside the service holds,
/// renders as the largest finite `f64` of its sign ([`saturated_numbers`]).
/// The stored value is never written: the answer may show a rounded or
/// clamped number, the row keeps the stored one.
///
/// `None` when the text still does not parse into a JSON object: nesting
/// that reaches `serde_json`'s recursion limit (128 levels; 127 parse, and
/// PostgreSQL's `jsonb` takes far deeper), or any other parse failure (lead
/// ruling, 2026-12-11: the disable always applies, and its answer then
/// carries `null`; a read answers `null` for that source alone).
fn rendered_bounds(text: &str) -> Option<JsonObject> {
    rendered_json(text)
}

/// The answer of a stored free-form `jsonb` value of type `T` from its
/// text, by the rule of [`rendered_bounds`]: a number beyond `f64` range
/// clamped to the largest finite `f64` of its sign, any other number as
/// `serde_json` reads it, and `None` when the text still does not parse
/// into a `T` (nesting that reaches `serde_json`'s recursion limit of 128,
/// or any other parse failure). The workload objects' free-form members
/// are rendered by it too (`persistence::registry::Rendered`; the proposal
/// `docs/proposals/workload-admin-routes.md`, "Objects are built member by
/// member": the trust sources' rule).
pub(crate) fn rendered_json<T: DeserializeOwned>(text: &str) -> Option<T> {
    serde_json::from_str(&saturated_numbers(text)).ok()
}

/// `text`, JSON, with each number token outside every string whose value
/// is beyond `f64` range (it parses to an infinity) replaced by the largest
/// finite `f64` of its sign ([`MAX_FINITE`]); every other byte, every
/// string (an object's keys included) and every other number unchanged. A
/// string is skipped from its opening quote to the first unescaped closing
/// one; a backslash escapes the byte after it. Both are ASCII, so no byte
/// of a multi-byte UTF-8 character is taken for one. A number token starts
/// at a `-` or a digit outside a string and runs over the bytes a JSON
/// number may hold (digits, `-`, `+`, `.`, `e`, `E`); one that is not a
/// number Rust parses is left as it is, for `serde_json` to refuse.
fn saturated_numbers(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut saturated = String::new();
    let (mut copied, mut at) = (0, 0);
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'"' => {
                at += 1;
                while let Some(&byte) = bytes.get(at) {
                    at += if byte == b'\\' { 2 } else { 1 };
                    if byte == b'"' {
                        break;
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = at;
                while bytes.get(at).is_some_and(|byte| {
                    matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                }) {
                    at += 1;
                }
                let token = &text[start..at];
                if token.parse::<f64>().is_ok_and(f64::is_infinite) {
                    saturated.push_str(&text[copied..start]);
                    if token.starts_with('-') {
                        saturated.push('-');
                    }
                    saturated.push_str(MAX_FINITE);
                    copied = at;
                }
            }
            _ => at += 1,
        }
    }
    if copied == 0 {
        Cow::Borrowed(text)
    } else {
        saturated.push_str(&text[copied..]);
        Cow::Owned(saturated)
    }
}

/// Step 3 of an update of `stored`: each destination of `changes` that
/// differs byte-wise from the stored one, its syntax; each algorithm name
/// that the stored list does not hold; then each changed destination's
/// entry `FOR SHARE`, enabled. A gated update's pending request runs
/// exactly this (D7).
///
/// With `policy`, the row's signature algorithm policy that the gated
/// request or the approval read, each added name is checked against it
/// after the names' parse and before the entries
/// ([`check_algorithm_policy`]); a name the stored list holds is never
/// refused, so a disable-only update stays possible. Returns the flagged
/// policy keys of the added names. The ungated `update_source`, test-only,
/// passes none.
async fn check_update(
    transaction: &mut Transaction<'_, Postgres>,
    stored: &TrustSource,
    changes: &TrustSourceChanges,
    policy: Option<&AlgorithmPolicy>,
) -> Result<Vec<PolicyKey>, SourceWriteError> {
    let destinations = destinations(
        changed(&changes.discovery_url, stored.discovery_url.as_deref()),
        changed(
            &changes.token_review_endpoint,
            stored.token_review_endpoint.as_deref(),
        ),
    );
    for destination in &destinations {
        check_syntax(*destination)?;
    }
    let (algorithms, stored_algorithms) =
        (changes.algorithms.as_deref(), stored.algorithms.as_deref());
    check_algorithm_names(algorithms, stored_algorithms)?;
    let flagged = match policy {
        Some(policy) => {
            check_algorithm_policy(algorithms, stored_algorithms, policy, UPDATE_SURFACE)?
        }
        None => Vec::new(),
    };
    check_egress(transaction, &destinations).await?;
    Ok(flagged)
}

/// Steps 3 and 4 of an update of `stored`, the row [`lock_source`]
/// locked, by `requester`: [`check_update`] (with `policy`), then the
/// compare-and-set at the stored revision. Returns the row, its
/// `trust_source.update` event, unstamped (D26), and the flagged policy
/// keys of the names it added, whose WARN it has logged.
pub(crate) async fn apply_locked_update(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    stored: &TrustSource,
    (changes, policy): (&TrustSourceChanges, Option<&AlgorithmPolicy>),
) -> Result<SourceApplied, SourceWriteError> {
    let flagged = check_update(transaction, stored, changes, policy).await?;
    // As a create's, but a disable-only update keeps the stored
    // `proof_bounds`, of any shape, and always applies.
    let equal = proof_bounds_equal(transaction, stored, &changes.proof_bounds).await?;
    let bounds = match classify_source_update(stored, changes, equal) {
        UpdateClass::DisableOnly => StoredBounds::Keep,
        UpdateClass::Widening => {
            check_update_values(stored, changes)?;
            StoredBounds::Replace
        }
    };
    let source = update_trust_source(
        &mut **transaction,
        &stored.tenant_id,
        &stored.id,
        stored.revision,
        changes,
        bounds,
    )
    .await?;
    // After the compare-and-set, for its row lock (`check_bindings_fit`);
    // a disable-only update moves neither member.
    check_bindings_fit(transaction, stored, changes).await?;
    let event = unstamped(requester, UPDATE_ACTION, Some(stored.revision), &source);
    warn_flagged_keys(UPDATE_SURFACE, &source.id, &flagged);
    Ok((source, event, flagged))
}

/// What a source update is (Q2, ruled by the user, 2026-11-23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpdateClass {
    /// `status` set to `disabled` and every other member equal to the
    /// stored one: not widening, so it lands at once with outcome
    /// `success`, whatever the policy.
    DisableOnly,
    /// Anything else: an enable or re-enable, a disable that also changes
    /// another member, any other change, and a write that changes nothing
    /// on an enabled source.
    Widening,
}

/// Whether the `proof_bounds` of the source `stored`, which this
/// transaction has locked, equals `proof_bounds` under the database's
/// `jsonb` equality: exact for every stored number, also one beyond `f64`
/// precision that a read into [`TrustSource`] would round (the locked row
/// holds no stored bounds: [`lock_source`]); key order
/// does not count, and numbers compare by value (`1` equals `1.0`). It
/// never decodes the stored value, so stored bounds beyond `f64` range or
/// nested too deep for `serde_json` compare too: unequal to any
/// `proof_bounds` a request carries.
pub(crate) async fn proof_bounds_equal(
    transaction: &mut Transaction<'_, Postgres>,
    stored: &TrustSource,
    proof_bounds: &JsonObject,
) -> Result<bool, SourceWriteError> {
    let equal = sqlx::query_scalar(PROOF_BOUNDS_EQUAL)
        .bind(&stored.tenant_id)
        .bind(&stored.id)
        .bind(Json(proof_bounds))
        .fetch_one(&mut **transaction)
        .await?;
    Ok(equal)
}

/// The class of an update of `stored` to `changes` (Q2), decided by the
/// server from the stored row, never by the caller: disable-only when
/// `changes.status` is `disabled` and [`changed_members`] names no other
/// member, `proof_bounds_equal` being [`proof_bounds_equal`]'s answer. A
/// source already disabled and written with the same members is
/// disable-only too (inferred: it widens nothing).
pub(crate) fn classify_source_update(
    stored: &TrustSource,
    changes: &TrustSourceChanges,
    proof_bounds_equal: bool,
) -> UpdateClass {
    update_class(
        changes.status,
        &changed_members(stored, changes, proof_bounds_equal),
    )
}

/// The class (Q2) of an update to `status` that changes the members
/// `changed`: disable-only when `status` is `disabled` and `changed` names
/// no member but `status`. [`classify_source_update`] passes the members
/// that differ from the locked row; the approval of a pending update passes
/// its plan's `changed` and new `status`, before it locks the row, to decide
/// whether it reads the tenant's status, and then refuses the plan unless
/// its `changed` is what its changes change on the row it locks at the
/// operation's revision, so the class it decided on is the locked row's.
pub(crate) fn update_class<M: AsRef<str>>(status: Status, changed: &[M]) -> UpdateClass {
    let others_unchanged = changed
        .iter()
        .all(|member| member.as_ref() == STATUS_MEMBER);
    if status == Status::Disabled && others_unchanged {
        UpdateClass::DisableOnly
    } else {
        UpdateClass::Widening
    }
}

/// Replaces the mutable columns of the trust source `id` of `tenant_id` at
/// `expected_revision` with `changes` for the operator whose credential has
/// `public_identity`, after the IR-152 egress check of each of
/// `discovery_url` and `token_review_endpoint` that changes and the check
/// of each algorithm name it adds, and appends its `trust_source.update`
/// event last, in `transaction` (see the module docs). A member or name
/// left unchanged is not checked. Runs only under
/// `READ COMMITTED`. The caller commits on `Ok` and rolls back on `Err`,
/// promptly: until then the source row is locked `FOR UPDATE`, and every
/// `principal_binding` or `consumed_assertion` insert that references the
/// source waits.
///
/// Ungated (an update, a widening one or not, without the gate) and
/// `pub(super)`, as `create_source`;
/// [`submit_update_source`] is the gated write.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "ungated: tests only, through test_support")
)]
pub(super) async fn update_source(
    transaction: &mut Transaction<'_, Postgres>,
    public_identity: &str,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustSourceChanges,
    audit: &SourceAudit<'_>,
) -> Result<TrustSource, SourceWriteError> {
    let target = (tenant_id, id, expected_revision);
    in_savepoint(transaction, async |savepoint| {
        update_steps(savepoint, public_identity, target, changes, audit).await
    })
    .await
}

/// Steps 0 to 5 of `update_source`, in its savepoint. `target` is the
/// tenant, the ID and the expected revision.
async fn update_steps(
    transaction: &mut Transaction<'_, Postgres>,
    public_identity: &str,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    changes: &TrustSourceChanges,
    audit: &SourceAudit<'_>,
) -> Result<TrustSource, SourceWriteError> {
    require_read_committed::<SourceWriteError>(transaction).await?;
    let requester =
        authorize_trust_admin::<SourceWriteError>(transaction, public_identity, tenant_id).await?;
    let stored = lock_source(transaction, tenant_id, id, expected_revision).await?;
    let (source, event, _) =
        apply_locked_update(transaction, &requester, &stored, (changes, None)).await?;
    append_stamped(transaction, event, audit.event_id, audit.now, SUCCESS).await?;
    Ok(source)
}

/// Requests the update of the trust source `id` of `tenant_id` at
/// `expected_revision` to `changes` (proposal section 3, "Request"), for
/// the `trust_admin` whose credential has `submission.public_identity`.
///
/// Before any statement: D27 on `changes`. Then, in a savepoint, only
/// under `READ COMMITTED`: the requester's rows `FOR SHARE` (with its
/// instance `security_admin` binding, if any; Q4), the policy row
/// `FOR SHARE`, the tenant row `FOR SHARE`, the stored row
/// ([`RegistryError::NotFound`], [`RegistryError::StaleRevision`]), and
/// the class (Q2):
///
/// - disable-only: applied at once, as `update_source`, outcome
///   `success`, whatever the policy, the flag and the tenant's status;
/// - widening: without `acknowledge_widening`,
///   [`SourceWriteError::WideningNotAcknowledged`]; with no policy row,
///   [`SourceWriteError::PolicyUnavailable`]; in a disabled tenant,
///   [`SourceWriteError::TenantDisabled`]; then the mode, as
///   [`submit_create_source`]'s: applied at once with `success_widening` or
///   `success_single_actor`, or the update's checks (each changed
///   destination's syntax, each added algorithm name, each changed
///   destination's entry), every `0003`/`0004` check of the values it would
///   write, on the stored kind, as the compare-and-set would refuse them
///   ([`RegistryError::Invariant`]; see the module docs, "The gate"), and a
///   pending `trust_source_update` operation at the stored revision, whose
///   plan holds the changes and the names of the members they change. The
///   source is not written.
///
/// The caller commits on `Ok` and rolls back on `Err`.
pub async fn submit_update_source(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustSourceChanges,
) -> Result<Gated<TrustSource>, SourceWriteError> {
    let target = (tenant_id, id, expected_revision);
    submit_update_source_with_flagged_event(transaction, submission, target, changes, None).await
}

/// [`submit_update_source`] of `target` (the tenant, the ID and the
/// expected revision) with the signature algorithm policy's flagged-use
/// event ID, as [`submit_create_source_with_flagged_event`]: when the
/// policy row exists, both read the signature algorithm policy from it
/// right after its `FOR SHARE` read, before the source row, and check each
/// name the update adds (`check_update`): a refused one is
/// [`SourceWriteError::AlgorithmName`] with
/// [`AlgorithmNameReason::Refused`], an echoed one never is; an applied
/// update that adds a flagged name appends its
/// `trust_source.use_flagged_algorithm` event after its own, with
/// `flagged_event_id` or, without one (as [`submit_update_source`]), an ID
/// from the production generator.
pub async fn submit_update_source_with_flagged_event(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    target: (&str, &str, i64),
    changes: &TrustSourceChanges,
    flagged_event_id: Option<&str>,
) -> Result<Gated<TrustSource>, SourceWriteError> {
    check_update_request(changes)?;
    let members = UpdateMembers::Replace(changes);
    in_savepoint(transaction, async |savepoint| {
        submit_update_steps(savepoint, submission, target, members, flagged_event_id)
            .await
            .map(|(gated, _)| gated)
    })
    .await
}

/// The short disable of the trust source `PATCH` (public-api API-157's
/// exception) of `target` (the tenant, the ID and the expected revision),
/// which names no member but the status and the revision: a status-only
/// update, disable-only by construction (lead ruling, 2026-12-11).
///
/// In a savepoint, only under `READ COMMITTED`, it takes the locks of
/// [`submit_update_source`] in its order: the requester's rows `FOR SHARE`
/// (with its instance `security_admin` binding, if any), the policy row
/// `FOR SHARE`, the tenant row `FOR SHARE` (deliberately, for the one lock
/// order; never refused), then the source row `FOR NO KEY UPDATE`, of
/// which it reads the revision alone ([`RegistryError::NotFound`],
/// [`RegistryError::StaleRevision`]). It then sets `status` to `disabled`
/// and the revision one more, and no other column, and appends the
/// `trust_source.update` event with outcome `success`: applied at once,
/// whatever the gate, the policy and the tenant's status, an already
/// disabled source included. It locks no egress entry (no destination
/// changes) and reads no signature algorithm policy (no name is added).
///
/// It never reads, compares or classifies the other members: no class, no
/// acknowledgement (`submission.acknowledge_widening` is not read), no
/// tenant check, never pending, and D27 has nothing to check. So stored
/// `proof_bounds` holding a number beyond `f64` precision or range, or
/// nested deeper than `serde_json` reads (only a row written outside the
/// service holds either), keep their stored bytes, and the row is still
/// disabled. The answer is the row as written, as every answer renders it,
/// but `proof_bounds` from its `jsonb` text: an integer from `i64::MIN` to
/// `u64::MAX` exact, any other number beyond `f64` precision rounded, one
/// beyond range clamped to the largest finite `f64` of its sign; bounds that still cannot be rendered (nesting that reaches
/// `serde_json`'s recursion limit of 128, or any other parse failure) are
/// no error: the disable is written all the same, and the answer says so
/// ([`DisabledSource::proof_bounds_rendered`] false, answered `null`; see
/// the module docs, "The short disable"). Any other column that fails to
/// decode is an error, and the savepoint rolls back.
pub async fn submit_disable_source(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    target: (&str, &str, i64),
) -> Result<DisabledSource, SourceWriteError> {
    let (gated, proof_bounds_rendered) = in_savepoint(transaction, async |savepoint| {
        submit_update_steps(savepoint, submission, target, UpdateMembers::Disable, None).await
    })
    .await?;
    match gated {
        Gated::Applied(source) => Ok(DisabledSource {
            source,
            proof_bounds_rendered,
        }),
        Gated::Pending(_) => unreachable!("the short disable has no class and never goes pending"),
    }
}

/// What the short disable ([`submit_disable_source`]) answers: the source
/// as written, and whether its stored `proof_bounds` could be rendered.
/// The admin API's trust source reads answer each source they read the same
/// way (`rendered_source`).
#[derive(Debug, Clone, PartialEq)]
pub struct DisabledSource {
    /// The row as written (or read). Its `proof_bounds` is the stored value
    /// as the answer renders it (an integer from `i64::MIN` to `u64::MAX`
    /// exact, any other number beyond `f64` precision rounded, one beyond
    /// its range clamped), or, when `proof_bounds_rendered` is false, an
    /// empty object that stands for nothing stored.
    pub source: TrustSource,
    /// False when the stored `proof_bounds` cannot be rendered (nesting
    /// that reaches `serde_json`'s recursion limit of 128, or any other
    /// parse failure): the
    /// answer then carries `null` for it. The stored value is unchanged
    /// either way.
    pub proof_bounds_rendered: bool,
}

/// What an update writes: the caller's members (a full replace), or the
/// status `disabled` alone ([`submit_disable_source`]).
#[derive(Clone, Copy)]
enum UpdateMembers<'a> {
    Replace(&'a TrustSourceChanges),
    Disable,
}

/// Request steps 0 to 8 of [`submit_update_source`] and
/// [`submit_disable_source`], in its savepoint. The short disable is a
/// branch of its own after the policy row, which shares only the audit
/// append with the full replace. Returns the write and whether the
/// answer's `proof_bounds` could be rendered (true but for a short disable
/// of stored bounds that cannot be: [`DisabledSource`]).
async fn submit_update_steps(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    members: UpdateMembers<'_>,
    flagged_event_id: Option<&str>,
) -> Result<(Gated<TrustSource>, bool), SourceWriteError> {
    require_read_committed::<SourceWriteError>(transaction).await?;
    let gated =
        authorize_gated_requester::<SourceWriteError>(transaction, submission, tenant_id).await?;
    // The policy row before the source row, in the lock order, for every
    // update, a disable-only one included (inferred: one lock order
    // whatever the class, which only the stored row decides).
    let policy = lock_policy_shared::<SourceWriteError>(transaction).await?;
    let requester = &gated.requester;
    let (source, event, flagged, outcome, proof_bounds_rendered) = match members {
        UpdateMembers::Disable => {
            // The short disable, status-only (lead ruling, 2026-12-11): the
            // tenant row `FOR SHARE`, for the one lock order, never refused;
            // the source row's revision under `FOR NO KEY UPDATE`; then the
            // status and the revision alone. Nothing else of the row is read
            // before the write; its returned row is read for the answer only.
            lock_tenant_enabled::<SourceWriteError>(transaction, tenant_id).await?;
            lock_source_revision(transaction, tenant_id, id, expected_revision).await?;
            let row: TrustSourceText = sqlx::query_as(DISABLE_SOURCE)
                .bind(tenant_id)
                .bind(id)
                .fetch_one(&mut **transaction)
                .await?;
            // Stored bounds the answer cannot render are no error: the
            // disable stands, its event too, and the answer says so.
            let DisabledSource {
                source,
                proof_bounds_rendered,
            } = rendered_source(row);
            let event = unstamped(requester, UPDATE_ACTION, Some(expected_revision), &source);
            let flagged = Vec::new();
            (
                source,
                event,
                flagged,
                OUTCOME_SUCCESS,
                proof_bounds_rendered,
            )
        }
        UpdateMembers::Replace(changes) => {
            // Its signature algorithm policy under the same lock. A value
            // that is not canonical is no policy at all, as a missing row
            // (that proposal's section 2, "Fail closed on a bad value"): a
            // widening update is then refused below with
            // `PolicyUnavailable`, and a disable-only one, which adds no
            // name, still applies.
            let algorithms = match policy {
                Some(_) => read_available_algorithm_policy::<SourceWriteError>(transaction).await?,
                None => None,
            };
            let policy = policy.filter(|_| algorithms.is_some());
            // The tenant row `FOR SHARE` after the policy row and before the
            // source row, for every update, as the policy row: only the
            // stored row decides the class, and one lock order holds
            // whatever it is. Only a widening update is refused for a
            // disabled tenant, below; a disable-only one never is.
            let tenant_enabled =
                lock_tenant_enabled::<SourceWriteError>(transaction, tenant_id).await?;
            let stored = lock_source(transaction, tenant_id, id, expected_revision).await?;
            let equal = proof_bounds_equal(transaction, &stored, &changes.proof_bounds).await?;
            let mode = match classify_source_update(&stored, changes, equal) {
                UpdateClass::DisableOnly => Mode::Apply(OUTCOME_SUCCESS),
                UpdateClass::Widening => {
                    require_acknowledged::<SourceWriteError>(submission)?;
                    let mode = widening_mode::<SourceWriteError>(&gated, policy.as_ref())?;
                    if !tenant_enabled {
                        return Err(SourceWriteError::TenantDisabled);
                    }
                    mode
                }
            };
            match mode {
                Mode::Apply(outcome) => {
                    let update = (changes, algorithms.as_ref());
                    let (source, event, flagged) =
                        apply_locked_update(transaction, requester, &stored, update).await?;
                    (source, event, flagged, outcome, true)
                }
                Mode::Pending => {
                    let flagged =
                        check_update(transaction, &stored, changes, algorithms.as_ref()).await?;
                    // The compare-and-set's checks of the values it would
                    // write, where it would run them: none is queued that
                    // no approve can apply.
                    check_update_values(&stored, changes)?;
                    check_bindings_fit(transaction, &stored, changes).await?;
                    let plan =
                        UpdateSourcePlan::new(&requester.credential_id, &stored, changes, equal);
                    let request = PendingRequest {
                        kind: OperationKind::TrustSourceUpdate,
                        tenant_id: Some(tenant_id),
                        expected_revision: stored.revision,
                        plan: plan.to_plan(),
                    };
                    let pending = insert_pending::<SourceWriteError>(
                        transaction,
                        submission,
                        requester,
                        request,
                    )
                    .await?;
                    warn_flagged_keys(UPDATE_SURFACE, &stored.id, &flagged);
                    return Ok((Gated::Pending(pending), true));
                }
            }
        }
    };
    let flagged_use = event.flagged_use(TRUST_SOURCE_FLAGGED);
    append_stamped(
        transaction,
        event,
        submission.event_id,
        submission.now,
        outcome,
    )
    .await?;
    let flagged_id = (flagged_event_id, submission.now);
    append_flagged_names(transaction, &flagged, flagged_use, flagged_id).await?;
    Ok((Gated::Applied(source), proof_bounds_rendered))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::registry::{AssertionProfile, ReplayMode, TrustSourceKind};
    use crate::trust::write::TENANT_ENABLED;

    fn check(member: &'static str, value: &str) -> Result<(), SourceWriteError> {
        let purpose = EgressPurpose::OidcDiscovery;
        check_syntax(Destination {
            member,
            purpose,
            value,
        })
    }

    #[test]
    fn canonical_https_urls_with_a_host_pass() {
        for value in [
            "https://issuer.example/.well-known/openid-configuration",
            "https://issuer.example/",
            "https://k3s.internal.example:6443/",
            "https://[::1]:8443/x",
            "https://[2001:db8::1]/x",
            "https://192.0.2.1/x",
            "https://issuer.example/x?y=1",
            "https://issuer.example/X/Y",
            "https://xn--bcher-kva.example/",
            "https://issuer.example/a%2Fb",
            "https://issuer.example/a%2fb",
            "https://issuer.example/a%20b",
            "https://issuer.example/a%5Eb",
            "https://issuer.example./x",
        ] {
            assert!(check(DISCOVERY_URL, value).is_ok(), "{value}");
            assert!(check(TOKEN_REVIEW_ENDPOINT, value).is_ok(), "{value}");
        }
    }

    /// Spellings that the parser would fetch as another text: each is
    /// refused, naming only the member.
    #[test]
    fn non_canonical_spellings_are_refused() {
        for (case, value) in [
            ("fullwidth letter", "https://ｉssuer.example/x"),
            ("fullwidth dot", "https://issuer．example/x"),
            ("ideographic dot", "https://issuer。example/x"),
            ("halfwidth ideographic dot", "https://issuer｡example/x"),
            ("zero-width space", "https://iss\u{200B}uer.example/x"),
            ("zero-width joiner", "https://iss\u{200D}uer.example/x"),
            ("soft hyphen", "https://iss\u{AD}uer.example/x"),
            ("U-label", "https://bücher.example/x"),
            ("upper-case U-label", "https://BÜCHER.example/x"),
            ("literal caret in the path", "https://issuer.example/a^b"),
            ("hex IPv4", "https://0x7f.0.0.1/x"),
            ("hex IPv4 number", "https://0x7f000001/x"),
            ("octal IPv4", "https://0177.0.0.1/x"),
            ("short IPv4", "https://127.1/x"),
            ("decimal IPv4 number", "https://2130706433/x"),
            ("uncompressed IPv6", "https://[0:0:0:0:0:0:0:1]/x"),
            ("leading-zero IPv6", "https://[2001:0db8::1]/x"),
            ("upper-case IPv6", "https://[2001:DB8::1]/x"),
            ("mapped IPv4 in IPv6", "https://[::ffff:127.0.0.1]/x"),
            ("empty port", "https://issuer.example:/x"),
            ("zero-padded port", "https://issuer.example:06443/x"),
            ("default port", "https://issuer.example:443/x"),
            ("no path", "https://h.example:6443"),
            ("no path, default port", "https://issuer.example:443"),
            ("dot-dot segment", "https://issuer.example/a/../b"),
            ("dot segment", "https://issuer.example/./x"),
            ("encoded dot segment", "https://issuer.example/a/%2e%2e/b"),
            ("encoded host letter", "https://%67ood.example/x"),
            ("encoded path letter", "https://issuer.example/%67"),
            (
                "encoded hyphen",
                "https://issuer.example/openid%2Dconfiguration",
            ),
            ("encoded tilde", "https://issuer.example/%7Euser"),
            ("encoded digit", "https://issuer.example/v%31"),
            ("encoded query letter", "https://issuer.example/x?a=%62"),
            ("upper-case host", "https://ISSUER.example/x"),
            ("mixed-case host", "https://Issuer.Example/x"),
            ("upper-case scheme", "HTTPS://issuer.example/x"),
            ("mixed-case scheme", "Https://issuer.example/x"),
            ("unencoded path character", "https://issuer.example/ü"),
            ("unencoded quote in query", "https://issuer.example/x?a='b'"),
            ("trailing space", "https://issuer.example/x "),
            ("leading space", " https://issuer.example/x"),
            ("trailing tab", "https://issuer.example/x\t"),
            ("inner tab", "https://issuer.example/a\tb"),
            ("trailing newline", "https://issuer.example/x\n"),
            ("inner newline", "https://issuer.ex\nample/x"),
            ("carriage return", "https://issuer.example/x\r"),
            ("trailing NUL", "https://issuer.example/x\0"),
            ("inner NUL", "https://issuer.example\0/x"),
            ("C1 control", "https://issuer.example/x\u{85}"),
            ("backslash", "https://a\\b"),
            ("backslash path", "https://issuer.example\\x"),
            ("backslash in path", "https://issuer.example/a\\b"),
            // The parser keeps this one: only the character check refuses
            // it.
            ("backslash in query", "https://issuer.example/x?a\\b"),
            // Incomplete or non-hex escapes, which the parser keeps.
            ("bare % in path", "https://issuer.example/a%b"),
            ("trailing % in path", "https://issuer.example/a%"),
            ("incomplete escape in path", "https://issuer.example/a%4"),
            (
                "incomplete escape mid-segment",
                "https://issuer.example/a%4/b",
            ),
            ("non-hex escape in path", "https://issuer.example/a%zzb"),
            ("half-hex escape in path", "https://issuer.example/a%4g"),
            ("bare % in query", "https://issuer.example/x?a=%&b"),
            ("trailing % in query", "https://issuer.example/x?a=%"),
            (
                "incomplete escape in query",
                "https://issuer.example/x?a=%4",
            ),
            ("non-hex escape in query", "https://issuer.example/x?a=%zz"),
            ("non-hex letters g-z in path", "https://issuer.example/a%gg"),
            (
                "non-hex letters g-z in query",
                "https://issuer.example/x?a=%gg",
            ),
            (
                "bad escape after a valid one",
                "https://issuer.example/%2F%zz",
            ),
            (
                "trailing % after a valid escape",
                "https://issuer.example/a%20b%",
            ),
        ] {
            for member in [DISCOVERY_URL, TOKEN_REVIEW_ENDPOINT] {
                let err = check(member, value).expect_err(case);
                assert!(
                    matches!(err, SourceWriteError::InvalidDestination { member: m } if m == member),
                    "{case}: {err:?}"
                );
                for text in [err.to_string(), format!("{err:?}")] {
                    assert!(!text.contains(value), "{case}: {text}");
                    assert!(!text.contains("example"), "{case}: {text}");
                }
            }
        }
    }

    #[test]
    fn other_destinations_are_refused_naming_only_the_member() {
        for value in [
            "",
            "not a url",
            "issuer.example/x",
            "http://issuer.example/x",
            "ftp://issuer.example/x",
            "HTTPS://issuer.example/x",
            "https:issuer.example/x",
            "https:/issuer.example/x",
            "https:\\\\issuer.example\\x",
            "https:///x",
            "https://:443/x",
            "https://user@issuer.example/x",
            "https://user:pw@issuer.example/x",
            "https://@issuer.example/x",
            "https://:@issuer.example/x",
            "https://issuer.example/x#frag",
            "https://issuer.example/x#",
            "https://issuer.example",
            "https://issuer.example:443",
            "https://issuer.example?x",
            "https://issuer.example#x",
            "https://issuer.example\\x",
            "https://iss uer.example/x",
            "https://ISSUER.example/X",
        ] {
            for member in [DISCOVERY_URL, TOKEN_REVIEW_ENDPOINT] {
                let err = check(member, value).expect_err(value);
                assert!(
                    matches!(err, SourceWriteError::InvalidDestination { member: m } if m == member),
                    "{value}: {err:?}"
                );
                for text in [err.to_string(), format!("{err:?}")] {
                    assert!(text.contains(member), "{text}");
                    assert!(value.is_empty() || !text.contains(value), "{text}");
                    assert!(!text.contains("issuer.example"), "{text}");
                }
            }
        }
    }

    #[test]
    fn destinations_keep_the_fixed_order_and_skip_unset_members() {
        fn names(d: Vec<Destination<'_>>) -> Vec<(&'static str, EgressPurpose, &str)> {
            d.iter().map(|d| (d.member, d.purpose, d.value)).collect()
        }
        assert_eq!(
            names(destinations(Some("a"), Some("b"))),
            [
                (DISCOVERY_URL, EgressPurpose::OidcDiscovery, "a"),
                (TOKEN_REVIEW_ENDPOINT, EgressPurpose::TokenReview, "b"),
            ]
        );
        assert_eq!(
            names(destinations(None, Some("b"))),
            [(TOKEN_REVIEW_ENDPOINT, EgressPurpose::TokenReview, "b")]
        );
        assert!(destinations(None, None).is_empty());
    }

    #[test]
    fn the_locks_name_their_rows_exactly() {
        assert_eq!(
            LOCK_ENTRY,
            "SELECT id, status FROM egress_allowlist_entry \
             WHERE purpose = $1 AND exact_destination = $2 FOR SHARE"
        );
        assert!(LOCK_SOURCE.ends_with("WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE"));
        // The tenant row of a widening write, `FOR SHARE`, by its ID.
        assert_eq!(
            TENANT_ENABLED,
            "SELECT status = 'enabled' FROM tenant WHERE id = $1 FOR SHARE"
        );
        // The full stored row: every column `TrustSource` reads, but
        // `proof_bounds`, which is not fetched: an empty object in its place,
        // a placeholder nothing reads (the tasks' S4 write router note (k)).
        assert!(LOCK_SOURCE.starts_with(
            "SELECT id, tenant_id, name, kind, exact_issuer, discovery_url, jwks_keyset_id, \
             cluster_id, token_review_endpoint, ca_bundle_ref, ca_fingerprint, \
             reviewer_credential_ref, review_timeout_ms, audiences, algorithms, \
             '{}'::jsonb AS proof_bounds, \
             assertion_profile, stale_revocation_acknowledged, replay_mode, status, revision \
             FROM trust_source "
        ));
        // The stored column is named once, as the placeholder's alias: no
        // `proof_bounds::text`, no other read of the stored value.
        assert_eq!(LOCK_SOURCE.matches("proof_bounds").count(), 1);
        assert!(LOCK_SOURCE.contains("'{}'::jsonb AS proof_bounds,"));
    }

    fn object(value: serde_json::Value) -> crate::persistence::registry::JsonObject {
        match value {
            serde_json::Value::Object(members) => members,
            other => panic!("not an object: {other}"),
        }
    }

    fn stored(status: Status) -> TrustSource {
        TrustSource {
            id: "src_1".into(),
            tenant_id: "ten_a".into(),
            name: "source-1".into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: "https://issuer.example".into(),
            discovery_url: Some("https://issuer.example/.well-known/openid-configuration".into()),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec!["aud_a".into()],
            algorithms: Some(vec!["ES256".into()]),
            proof_bounds: object(serde_json::json!({"a": 1, "b": [true]})),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status,
            revision: 4,
        }
    }

    fn same(stored: &TrustSource) -> TrustSourceChanges {
        TrustSourceChanges {
            name: stored.name.clone(),
            exact_issuer: stored.exact_issuer.clone(),
            discovery_url: stored.discovery_url.clone(),
            token_review_endpoint: stored.token_review_endpoint.clone(),
            ca_bundle_ref: stored.ca_bundle_ref.clone(),
            ca_fingerprint: stored.ca_fingerprint.clone(),
            reviewer_credential_ref: stored.reviewer_credential_ref.clone(),
            review_timeout_ms: stored.review_timeout_ms,
            audiences: stored.audiences.clone(),
            algorithms: stored.algorithms.clone(),
            proof_bounds: stored.proof_bounds.clone(),
            assertion_profile: stored.assertion_profile,
            stale_revocation_acknowledged: stored.stale_revocation_acknowledged,
            replay_mode: stored.replay_mode,
            status: stored.status,
        }
    }

    /// [`classify_source_update`] with `serde_json`'s equality of the proof
    /// bounds standing in for the database's `jsonb` equality, which agrees
    /// with it on every value here.
    fn classify(stored: &TrustSource, changes: &TrustSourceChanges) -> UpdateClass {
        classify_source_update(stored, changes, stored.proof_bounds == changes.proof_bounds)
    }

    /// The short disable's statements: the lock reads the revision alone,
    /// `FOR NO KEY UPDATE`, by tenant and ID; the write sets `status` and
    /// `revision` and no other column, by tenant and ID, and returns every
    /// column `TrustSource` reads, `proof_bounds` as text beside it.
    #[test]
    fn the_short_disable_sets_the_status_and_the_revision_alone() {
        assert_eq!(
            LOCK_SOURCE_REVISION,
            "SELECT revision FROM trust_source WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE"
        );
        let (set, returning) = DISABLE_SOURCE.split_once(" RETURNING ").unwrap();
        assert_eq!(
            set,
            "UPDATE trust_source SET status = 'disabled', revision = revision + 1 \
             WHERE tenant_id = $1 AND id = $2"
        );
        assert_eq!(
            returning,
            "id, tenant_id, name, kind, exact_issuer, discovery_url, jwks_keyset_id, \
             cluster_id, token_review_endpoint, ca_bundle_ref, ca_fingerprint, \
             reviewer_credential_ref, review_timeout_ms, audiences, algorithms, \
             '{}'::jsonb AS proof_bounds, proof_bounds::text AS proof_bounds_text, \
             assertion_profile, stale_revocation_acknowledged, replay_mode, status, revision"
        );
    }

    /// [`MAX_FINITE`] is how `serde_json` writes the largest finite `f64`,
    /// and reads back as it.
    #[test]
    fn the_clamp_is_the_largest_finite_f64() {
        assert_eq!(serde_json::to_string(&f64::MAX).unwrap(), MAX_FINITE);
        assert_eq!(MAX_FINITE.parse::<f64>().unwrap(), f64::MAX);
    }

    /// `n` zeros after `head`: a number as PostgreSQL writes a `numeric`
    /// beyond `f64` range (`1e400` is `1` and 400 zeros), never with an
    /// exponent.
    fn digits(head: &str, n: usize) -> String {
        format!("{head}{}", "0".repeat(n))
    }

    /// The scan replaces exactly the number tokens beyond `f64` range, of
    /// either sign, plain or with an exponent, anywhere in the value
    /// (nested in arrays and objects, next to every delimiter), and leaves
    /// every other byte as it is.
    #[test]
    fn the_scan_clamps_each_number_beyond_range() {
        let huge = digits("1", 400);
        let cases = [
            (huge.clone(), MAX_FINITE.to_owned()),
            (format!("-{huge}"), format!("-{MAX_FINITE}")),
            ("1e400".into(), MAX_FINITE.into()),
            ("1E+400".into(), MAX_FINITE.into()),
            ("-2.5e309".into(), format!("-{MAX_FINITE}")),
            (
                format!("{{\"a\": {huge}, \"b\": 1}}"),
                format!("{{\"a\": {MAX_FINITE}, \"b\": 1}}"),
            ),
            (
                format!("{{\"a\":[{huge},[-{huge}]],\"b\":{{\"c\":{{\"d\":1e999}}}}}}"),
                format!(
                    "{{\"a\":[{MAX_FINITE},[-{MAX_FINITE}]],\"b\":{{\"c\":{{\"d\":{MAX_FINITE}}}}}}}"
                ),
            ),
            (
                format!("[{huge},{huge}]"),
                format!("[{MAX_FINITE},{MAX_FINITE}]"),
            ),
            (
                "{\"k\":\"1e400\",\"n\":1e400}".to_owned(),
                format!("{{\"k\":\"1e400\",\"n\":{MAX_FINITE}}}"),
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(saturated_numbers(&text), expected, "{text}");
        }
    }

    /// The scan leaves every string as it is, an object's keys included:
    /// one that holds a number beyond range, one that ends in an escaped
    /// backslash or holds an escaped quote before such a number, and one
    /// with multi-byte characters; and every number within range: beyond
    /// `f64` precision, the largest finite `f64` itself, one that
    /// underflows to zero, and negative ones. A token that is no number is
    /// left for `serde_json` to refuse.
    #[test]
    fn the_scan_leaves_strings_and_numbers_within_range() {
        let huge = digits("1", 400);
        let max = digits("17976931348623157", 292);
        let unchanged = [
            format!("{{\"{huge}\": 1}}"),
            format!("{{\"a\": \"{huge}\"}}"),
            "{\"1e400\": \"-1e400\"}".to_owned(),
            format!("{{\"a\": \"x\\\" {huge} \\\"\"}}"),
            format!("{{\"a\\\\\": \"\\\\\", \"b\": \"\\u0022{huge}\"}}"),
            format!("{{\"é{huge}ü\": \"✓ {huge}\"}}"),
            "{\"skew\": 0.10000000000000000001, \"max_ttl_s\": 18446744073709551617}".to_owned(),
            format!("{{\"a\": {max}, \"b\": -{max}}}"),
            format!("{{\"a\": 0.{}1}}", "0".repeat(400)),
            "[-1, -0, 0, 1.5e3, -2E-3, true, false, null]".to_owned(),
            "{\"a\": 1e, \"b\": --1}".to_owned(),
            String::new(),
            "\"unterminated \\".to_owned(),
        ];
        for text in unchanged {
            assert!(
                matches!(saturated_numbers(&text), Cow::Borrowed(same) if same == text),
                "{text}"
            );
        }
        // After an escaped backslash ends a string, the number after it is
        // a token again.
        assert_eq!(
            saturated_numbers(&format!("{{\"a\\\\\": {huge}}}")),
            format!("{{\"a\\\\\": {MAX_FINITE}}}")
        );
    }

    /// The answer of stored bounds: within range, exactly what the read of
    /// the `jsonb` column gives (`serde_json` of the same text); beyond
    /// range, the largest finite `f64`; a string beyond range is a string.
    /// Text that is not a JSON object is not rendered (`None`), never a
    /// panic.
    #[test]
    fn the_rendered_bounds_clamp_only_numbers_beyond_range() {
        let huge = digits("1", 400);
        let stored = "{\"skew\": 0.10000000000000000001, \"max_ttl_s\": 18446744073709551617}";
        assert_eq!(
            rendered_bounds(stored).unwrap(),
            serde_json::from_str::<JsonObject>(stored).unwrap()
        );
        assert!(serde_json::from_str::<JsonObject>(&format!("{{\"a\": {huge}}}")).is_err());
        let clamped =
            rendered_bounds(&format!("{{\"a\": [{huge}, -{huge}], \"s\": \"{huge}\"}}")).unwrap();
        assert_eq!(
            serde_json::Value::Object(clamped),
            serde_json::json!({"a": [f64::MAX, -f64::MAX], "s": huge})
        );
        for text in [
            "[1]",
            "{\"a\": 1e}",
            "",
            "{\"a\": 1} x",
            "\"unterminated \\",
        ] {
            assert_eq!(rendered_bounds(text), None, "{text}");
        }
    }

    /// An integer from `i64::MIN` to `u64::MAX` renders exact, beyond `f64`
    /// precision too; an integer beyond them, and a number with a fraction
    /// or an exponent, renders as the nearest `f64`.
    #[test]
    fn the_rendered_bounds_keep_64_bit_integers_exact() {
        let rendered = rendered_bounds(
            "{\"a\": 9007199254740993, \"b\": 18446744073709551615, \
             \"c\": -9223372036854775808, \"d\": 18446744073709551616, \
             \"e\": -9223372036854775809, \"f\": 9007199254740993.0, \"g\": 9007199254740993e0}",
        )
        .unwrap();
        let text = serde_json::to_string(&rendered).unwrap();
        assert_eq!(
            text,
            "{\"a\":9007199254740993,\"b\":18446744073709551615,\
             \"c\":-9223372036854775808,\"d\":1.8446744073709552e+19,\
             \"e\":-9.223372036854776e+18,\"f\":9007199254740992.0,\"g\":9007199254740992.0}"
        );
    }

    /// `{"a": ` then `depth` nested arrays, as `jsonb` prints them: the
    /// object is one more level.
    fn nested(depth: usize, inner: &str) -> String {
        format!(
            "{{\"a\": {}{inner}{}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        )
    }

    /// Bounds nested to `serde_json`'s recursion limit (128) or beyond are
    /// not rendered (`None`), whatever they hold, and nothing panics or
    /// overflows the stack; bounds within it are, beyond-range numbers
    /// clamped. The edge is `serde_json`'s: its limit of 128 counts the
    /// level that reaches it, so 127 levels render and 128 do not.
    #[test]
    fn the_rendered_bounds_of_nesting_beyond_the_recursion_limit_are_none() {
        let huge = digits("1", 400);
        for depth in [127, 199, 10_000] {
            assert_eq!(rendered_bounds(&nested(depth, "1")), None, "{depth}");
            assert_eq!(rendered_bounds(&nested(depth, &huge)), None, "{depth}");
        }
        let within = rendered_bounds(&nested(126, &huge)).unwrap();
        let mut value = &within["a"];
        for _ in 0..126 {
            value = &value[0];
        }
        assert_eq!(value.as_f64(), Some(f64::MAX));
        assert_eq!(
            rendered_bounds(&nested(100, "1")).unwrap(),
            serde_json::from_str::<JsonObject>(&nested(100, "1")).unwrap()
        );
    }

    /// A source read with its `proof_bounds` as text, as the short disable
    /// and the trust source reads answer it: every other column as read,
    /// `proof_bounds` rendered (a number beyond range clamped) and
    /// `proof_bounds_rendered` true, or, for bounds that cannot be rendered,
    /// an empty object and `proof_bounds_rendered` false; the read's
    /// placeholder never shows through.
    #[test]
    fn a_source_read_as_text_renders_its_bounds_or_says_it_cannot() {
        let huge = digits("1", 400);
        let read = |text: String| {
            let mut source = stored(Status::Disabled);
            source.proof_bounds = object(serde_json::json!({"placeholder": true}));
            rendered_source(TrustSourceText {
                source,
                proof_bounds: text,
            })
        };
        let expected = |bounds: serde_json::Value| {
            let mut source = stored(Status::Disabled);
            source.proof_bounds = object(bounds);
            source
        };
        let text =
            format!("{{\"max_ttl_s\": {huge}, \"skew\": [-{huge}, 1.5], \"s\": \"{huge}\"}}");
        assert_eq!(
            read(text),
            DisabledSource {
                source: expected(serde_json::json!({
                    "max_ttl_s": f64::MAX, "skew": [-f64::MAX, 1.5], "s": huge
                })),
                proof_bounds_rendered: true,
            }
        );
        assert_eq!(
            read("{\"a\": 1, \"b\": [true]}".to_owned()),
            DisabledSource {
                source: stored(Status::Disabled),
                proof_bounds_rendered: true,
            }
        );
        for text in [nested(127, "1"), nested(199, &huge), "[1]".to_owned()] {
            assert_eq!(
                read(text.clone()),
                DisabledSource {
                    source: expected(serde_json::json!({})),
                    proof_bounds_rendered: false,
                },
                "{text}"
            );
        }
    }

    /// Q2: a disable that changes nothing else is not widening; an enable,
    /// a re-enable, a write that changes nothing on an enabled source and a
    /// disable that changes any other member are.
    #[test]
    fn only_a_disable_that_changes_nothing_else_is_disable_only() {
        let enabled = stored(Status::Enabled);
        let disabled = stored(Status::Disabled);
        let mut disable = same(&enabled);
        disable.status = Status::Disabled;
        assert_eq!(classify(&enabled, &disable), UpdateClass::DisableOnly);
        assert_eq!(
            classify(&disabled, &same(&disabled)),
            UpdateClass::DisableOnly
        );
        // The key order of the proof bounds is no change.
        let mut reordered = disable.clone();
        reordered.proof_bounds = object(serde_json::json!({"b": [true], "a": 1}));
        assert_eq!(classify(&enabled, &reordered), UpdateClass::DisableOnly);
        assert_eq!(classify(&enabled, &same(&enabled)), UpdateClass::Widening);
        let mut enable = same(&disabled);
        enable.status = Status::Enabled;
        assert_eq!(classify(&disabled, &enable), UpdateClass::Widening);
        type Change = fn(&mut TrustSourceChanges);
        let others: [Change; 14] = [
            |c| c.name.push('x'),
            |c| c.exact_issuer.push('x'),
            |c| c.discovery_url = Some("https://other.example/".into()),
            |c| c.token_review_endpoint = Some("https://other.example/".into()),
            |c| c.ca_bundle_ref = Some("ca".into()),
            |c| c.ca_fingerprint = Some("sha256:ca".into()),
            |c| c.reviewer_credential_ref = Some("reviewer".into()),
            |c| c.review_timeout_ms = Some(1000),
            |c| c.audiences.push("aud_b".into()),
            |c| c.algorithms = None,
            |c| c.proof_bounds = object(serde_json::json!({"a": 2, "b": [true]})),
            |c| c.assertion_profile = AssertionProfile::ReusableJwt,
            |c| c.stale_revocation_acknowledged = Some(true),
            |c| c.replay_mode = ReplayMode::SingleUse,
        ];
        for (index, change) in others.into_iter().enumerate() {
            for (row, base) in [(&enabled, &disable), (&disabled, &same(&disabled))] {
                let mut changes = base.clone();
                change(&mut changes);
                assert_eq!(
                    classify(row, &changes),
                    UpdateClass::Widening,
                    "change {index} of a {:?} source",
                    row.status
                );
            }
        }
    }

    /// The class of an approval's plan, from its `status` and `changed`
    /// alone (the tenant check's decision): disable-only exactly when the
    /// status is `disabled` and `changed` names no other member; a re-enable
    /// whose `changed` is only `status` is widening, and so is any other
    /// member named beside it.
    #[test]
    fn a_plans_class_is_its_status_and_its_changed_members() {
        let none: [&str; 0] = [];
        for (status, changed, class) in [
            (Status::Disabled, &["status"][..], UpdateClass::DisableOnly),
            (Status::Disabled, &none[..], UpdateClass::DisableOnly),
            (Status::Enabled, &["status"][..], UpdateClass::Widening),
            (Status::Enabled, &none[..], UpdateClass::Widening),
            (
                Status::Disabled,
                &["name", "status"][..],
                UpdateClass::Widening,
            ),
            (
                Status::Disabled,
                &["proof_bounds"][..],
                UpdateClass::Widening,
            ),
            (Status::Disabled, &["Status"][..], UpdateClass::Widening),
        ] {
            assert_eq!(
                update_class(status, changed),
                class,
                "{status:?} {changed:?}"
            );
            let owned: Vec<String> = changed.iter().map(|&name| name.to_owned()).collect();
            assert_eq!(update_class(status, &owned), class, "{status:?} {owned:?}");
        }
        // The request's classifier is the same function on the members that
        // differ from the row.
        let enabled = stored(Status::Enabled);
        let mut disable = same(&enabled);
        disable.status = Status::Disabled;
        let changed = changed_members(&enabled, &disable, true);
        assert_eq!(changed, ["status"]);
        assert_eq!(
            update_class(disable.status, &changed),
            classify(&enabled, &disable)
        );
    }

    fn constraint(result: Result<(), SourceWriteError>) -> Option<&'static str> {
        match result {
            Ok(()) => None,
            Err(SourceWriteError::Registry(RegistryError::Invariant {
                kind: InvariantKind::Check,
                constraint,
            })) => constraint,
            Err(other) => panic!("not a check: {other:?}"),
        }
    }

    fn k8s_new() -> NewTrustSource {
        NewTrustSource {
            id: "src_2".into(),
            tenant_id: "ten_a".into(),
            name: "k8s".into(),
            kind: TrustSourceKind::KubernetesTokenReview,
            exact_issuer: "https://kubernetes.default.svc".into(),
            discovery_url: None,
            jwks_keyset_id: None,
            cluster_id: Some("cluster_1".into()),
            token_review_endpoint: Some("https://k3s.internal.example:6443/".into()),
            ca_bundle_ref: Some("ca".into()),
            ca_fingerprint: Some("sha256:ca".into()),
            reviewer_credential_ref: Some("reviewer".into()),
            review_timeout_ms: Some(5000),
            audiences: vec!["aud_a".into()],
            algorithms: None,
            proof_bounds: object(serde_json::json!({})),
            assertion_profile: AssertionProfile::ProjectedServiceAccount,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
        }
    }

    /// OQ-IR-9: an audience is 1 to 2048 bytes of 0x21 to 0x7E. Both
    /// checks run before a request is queued, not before its statements.
    #[test]
    fn an_audience_is_printable_ascii_without_space() {
        let with = |audience: String| {
            let mut new = k8s_new();
            new.audiences.push(audience);
            assert_eq!(constraint(check_create_request(&new)), None);
            constraint(check_create_values(&new))
        };
        let every: String = ('!'..='~').collect();
        for fine in [every, "a".repeat(2048)] {
            assert_eq!(with(fine), None);
        }
        for bad in [" ", "a b", "a\t", "a\n", "a\u{7f}", "a\u{85}", "caf\u{e9}"] {
            assert_eq!(
                with(bad.into()),
                Some("trust_source_audiences_printable_check"),
                "{bad:?}"
            );
        }
        for long in ["a".repeat(2049), "\u{e9}".repeat(1025)] {
            assert_eq!(
                with(long),
                Some("trust_source_audiences_octet_length_check")
            );
        }
    }

    /// D27: each plainly typed check is refused as the database refuses
    /// it, the domain first and then the table's checks by name; the
    /// destinations are the syntax rules'.
    #[test]
    fn the_typed_checks_refuse_as_the_database_does() {
        assert_eq!(constraint(check_create_request(&k8s_new())), None);
        type Change = fn(&mut NewTrustSource);
        let cases: [(Change, &str); 14] = [
            (|n| n.id.clear(), "trust_source_id_check"),
            (|n| n.name.clear(), "trust_source_name_check"),
            (
                |n| n.exact_issuer.clear(),
                "trust_source_exact_issuer_check",
            ),
            (
                |n| n.cluster_id = Some(String::new()),
                "trust_source_cluster_id_check",
            ),
            (
                |n| n.ca_bundle_ref = Some(String::new()),
                "trust_source_ca_bundle_ref_check",
            ),
            (
                |n| n.ca_fingerprint = Some(String::new()),
                "trust_source_ca_fingerprint_check",
            ),
            (
                |n| n.reviewer_credential_ref = Some(String::new()),
                "trust_source_reviewer_credential_ref_check",
            ),
            (
                |n| n.review_timeout_ms = Some(0),
                "trust_source_review_timeout_ms_check",
            ),
            (
                |n| n.review_timeout_ms = Some(-1),
                "trust_source_review_timeout_ms_check",
            ),
            (|n| n.audiences.clear(), "trust_source_audiences_check"),
            (|n| n.audiences.push(String::new()), STRING_LIST_CHECK),
            (
                |n| n.algorithms = Some(Vec::new()),
                "trust_source_algorithms_check",
            ),
            (
                |n| n.algorithms = Some(vec!["ES256".into(), String::new()]),
                STRING_LIST_CHECK,
            ),
            (
                |n| n.stale_revocation_acknowledged = Some(false),
                "trust_source_stale_revocation_acknowledged_check",
            ),
        ];
        for (change, expected) in cases {
            let mut new = k8s_new();
            change(&mut new);
            assert_eq!(constraint(check_create_request(&new)), Some(expected));
        }
        // Values the checks accept.
        let mut fine = k8s_new();
        fine.review_timeout_ms = Some(1);
        assert_eq!(constraint(check_create_request(&fine)), None);
        let mut fine = projected_new();
        fine.stale_revocation_acknowledged = Some(true);
        fine.algorithms = Some(vec!["ES256".into()]);
        assert_eq!(constraint(check_create_request(&fine)), None);
        // Several at once: the domain, then by name.
        let mut several = k8s_new();
        several.name.clear();
        several.audiences.clear();
        several.algorithms = Some(vec![String::new()]);
        assert_eq!(
            constraint(check_create_request(&several)),
            Some(STRING_LIST_CHECK)
        );
        several.algorithms = None;
        assert_eq!(
            constraint(check_create_request(&several)),
            Some("trust_source_audiences_check")
        );
        // A destination is the syntax rules', first.
        let mut empty_destination = k8s_new();
        empty_destination.token_review_endpoint = Some(String::new());
        empty_destination.name.clear();
        assert!(matches!(
            check_create_request(&empty_destination),
            Err(SourceWriteError::InvalidDestination {
                member: TOKEN_REVIEW_ENDPOINT
            })
        ));
        // An update checks its changes, never an ID.
        let source = stored(Status::Enabled);
        assert_eq!(constraint(check_update_request(&same(&source))), None);
        let mut changes = same(&source);
        changes.exact_issuer.clear();
        assert_eq!(
            constraint(check_update_request(&changes)),
            Some("trust_source_exact_issuer_check")
        );
        changes = same(&source);
        changes.stale_revocation_acknowledged = Some(false);
        assert_eq!(
            constraint(check_update_request(&changes)),
            Some("trust_source_stale_revocation_acknowledged_check")
        );
    }

    /// An `uploaded_jwks` source of projected service-account tokens, its
    /// stale revocation acknowledged: every check accepts it.
    fn projected_new() -> NewTrustSource {
        NewTrustSource {
            id: "src_3".into(),
            name: "projected".into(),
            kind: TrustSourceKind::UploadedJwks,
            exact_issuer: "https://issuer.example".into(),
            jwks_keyset_id: Some("ks_1".into()),
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            algorithms: Some(vec!["ES256".into()]),
            assertion_profile: AssertionProfile::ProjectedServiceAccount,
            stale_revocation_acknowledged: Some(true),
            ..k8s_new()
        }
    }

    /// The `0004` checks of the caller's own values beyond D27's first
    /// scope (lead ruling, 2026-12-24): the characters and the lengths of
    /// the free-text members, the lengths of the IDs, and the kind, profile
    /// and replay checks, which a request runs before it queues a write,
    /// D27's before any statement, each refused with the constraint the
    /// database names, by name when several refuse. The database's own
    /// answer to the same rows is `source_approval.rs`'s
    /// `the_value_checks_agree_with_the_database`.
    #[test]
    fn the_value_and_kind_checks_refuse_as_the_database_does() {
        assert_eq!(constraint(check_create_request(&projected_new())), None);
        let long = "a".repeat(2049);
        let long_id = "a".repeat(256);
        let mut cases: Vec<(NewTrustSource, String)> = Vec::new();
        for (member, prefix) in [
            ("name", "trust_source_name"),
            ("exact_issuer", "trust_source_exact_issuer"),
            ("ca_bundle_ref", "trust_source_ca_bundle_ref"),
            ("ca_fingerprint", "trust_source_ca_fingerprint"),
            (
                "reviewer_credential_ref",
                "trust_source_reviewer_credential_ref",
            ),
        ] {
            let set = |value: &str| {
                let mut new = k8s_new();
                let slot = match member {
                    "name" => &mut new.name,
                    "exact_issuer" => &mut new.exact_issuer,
                    "ca_bundle_ref" => new.ca_bundle_ref.as_mut().unwrap(),
                    "ca_fingerprint" => new.ca_fingerprint.as_mut().unwrap(),
                    _ => new.reviewer_credential_ref.as_mut().unwrap(),
                };
                value.clone_into(slot);
                new
            };
            let no_space = format!("{prefix}_no_space_check");
            let length = format!("{prefix}_octet_length_check");
            for value in ["a b", "a\tb", "a\u{0}b", "a\u{7f}b", "a\u{85}b", "a\u{9f}b"] {
                cases.push((set(value), no_space.clone()));
            }
            cases.push((set(&long), length));
            // Both: the space's, by name.
            cases.push((set(&format!("{long} ")), no_space));
            // At the bound, and characters the checks accept.
            for value in ["a".repeat(2048), "a\u{a0}b".into(), "a\u{200b}b".into()] {
                cases.push((set(&value), String::new()));
            }
        }
        let mut new = k8s_new();
        new.id.clone_from(&long_id);
        cases.push((new, "trust_source_id_octet_length_check".into()));
        let mut new = k8s_new();
        new.cluster_id = Some(long_id.clone());
        cases.push((new, "trust_source_cluster_id_octet_length_check".into()));
        let mut new = projected_new();
        new.jwks_keyset_id = Some(long_id);
        cases.push((new, "trust_source_jwks_keyset_id_octet_length_check".into()));
        let mut new = projected_new();
        new.jwks_keyset_id = Some("a".repeat(255));
        new.id = "a".repeat(255);
        cases.push((new, String::new()));
        // The kind, profile and replay checks.
        type Change = fn(&mut NewTrustSource);
        type Base = fn() -> NewTrustSource;
        let shapes: [(Base, Change, &str); 19] = [
            (
                k8s_new,
                |n| n.proof_bounds = object(serde_json::json!({"max_lifetime_seconds": 600})),
                "trust_source_proof_bounds_check",
            ),
            (
                projected_new,
                |n| n.proof_bounds = object(serde_json::json!({"max_lifetime_seconds": 86401})),
                "trust_source_proof_bounds_check",
            ),
            (
                projected_new,
                |n| n.proof_bounds = object(serde_json::json!({"max_lifetime_seconds": 86400})),
                "",
            ),
            (
                k8s_new,
                |n| n.algorithms = Some(vec!["ES256".into()]),
                "trust_source_algorithms_kind_check",
            ),
            (
                projected_new,
                |n| n.algorithms = None,
                "trust_source_algorithms_kind_check",
            ),
            (
                k8s_new,
                |n| n.discovery_url = Some("https://issuer.example/".into()),
                "trust_source_discovery_url_kind_check",
            ),
            (
                k8s_new,
                |n| n.jwks_keyset_id = Some("ks_1".into()),
                "trust_source_jwks_keyset_id_kind_check",
            ),
            (
                projected_new,
                |n| n.jwks_keyset_id = None,
                "trust_source_jwks_keyset_id_kind_check",
            ),
            (
                k8s_new,
                |n| n.replay_mode = ReplayMode::SingleUse,
                "trust_source_single_use_replay_check",
            ),
            (
                projected_new,
                |n| n.replay_mode = ReplayMode::SingleUse,
                "trust_source_single_use_replay_check",
            ),
            (
                projected_new,
                |n| n.stale_revocation_acknowledged = None,
                "trust_source_stale_revocation_kind_check",
            ),
            (
                projected_new,
                |n| {
                    n.assertion_profile = AssertionProfile::ReusableJwt;
                },
                "trust_source_stale_revocation_kind_check",
            ),
            (
                k8s_new,
                |n| n.stale_revocation_acknowledged = Some(true),
                "trust_source_stale_revocation_kind_check",
            ),
            (
                k8s_new,
                |n| n.review_timeout_ms = None,
                "trust_source_token_review_fields_kind_check",
            ),
            (
                k8s_new,
                |n| n.cluster_id = None,
                "trust_source_token_review_fields_kind_check",
            ),
            (
                projected_new,
                |n| n.ca_bundle_ref = Some("ca".into()),
                "trust_source_token_review_fields_kind_check",
            ),
            (
                k8s_new,
                |n| n.assertion_profile = AssertionProfile::OnDemandJwt,
                "trust_source_token_review_profile_check",
            ),
            (
                projected_new,
                |n| {
                    n.assertion_profile = AssertionProfile::OnDemandJwt;
                    n.stale_revocation_acknowledged = None;
                    n.replay_mode = ReplayMode::SingleUse;
                },
                "",
            ),
            (
                // Several: the kind's checks by name with the others.
                k8s_new,
                |n| {
                    n.name = "a b".into();
                    n.algorithms = Some(vec!["ES256".into()]);
                },
                "trust_source_algorithms_kind_check",
            ),
        ];
        for (base, change, expected) in shapes {
            let mut new = base();
            change(&mut new);
            cases.push((new, expected.into()));
        }
        for (new, expected) in &cases {
            let expected = Some(expected.as_str()).filter(|name| !name.is_empty());
            assert_eq!(constraint(check_create_values(new)), expected, "{new:?}");
            // None is D27's: the request's checks before any statement
            // leave them to the step before the queue.
            assert_eq!(constraint(check_create_request(new)), None, "{new:?}");
        }
        // The plainly typed ones are among them, by name.
        let mut new = k8s_new();
        new.name.clear();
        new.algorithms = Some(vec!["ES256".into()]);
        assert_eq!(
            constraint(check_create_values(&new)),
            Some("trust_source_algorithms_kind_check")
        );
        assert_eq!(
            constraint(check_create_request(&new)),
            Some("trust_source_name_check")
        );

        // An update's values, with the stored kind, keyset and cluster.
        let mut source = stored(Status::Enabled);
        source.proof_bounds = object(serde_json::json!({}));
        for (change, expected) in [
            (
                (|c| c.proof_bounds = object(serde_json::json!({"a": 1})))
                    as fn(&mut TrustSourceChanges),
                Some("trust_source_proof_bounds_check"),
            ),
            (
                |c| c.name = "a b".into(),
                Some("trust_source_name_no_space_check"),
            ),
            (
                |c| c.exact_issuer = "a".repeat(2049),
                Some("trust_source_exact_issuer_octet_length_check"),
            ),
            (
                |c| c.ca_bundle_ref = Some("a\u{85}".into()),
                Some("trust_source_ca_bundle_ref_no_space_check"),
            ),
        ] {
            let mut changes = same(&source);
            change(&mut changes);
            assert_eq!(constraint(check_update_values(&source, &changes)), expected);
            assert_eq!(constraint(check_update_request(&changes)), None);
        }
        // The kind's checks on the stored kind.
        assert_eq!(
            constraint(check_update_values(&source, &same(&source))),
            None
        );
        for (change, expected) in [
            (
                (|c| c.discovery_url = None) as fn(&mut TrustSourceChanges),
                "trust_source_discovery_url_kind_check",
            ),
            (
                |c| c.algorithms = None,
                "trust_source_algorithms_kind_check",
            ),
            (
                |c| c.ca_bundle_ref = Some("ca".into()),
                "trust_source_token_review_fields_kind_check",
            ),
            (
                |c| c.assertion_profile = AssertionProfile::ProjectedServiceAccount,
                "trust_source_stale_revocation_kind_check",
            ),
            (
                |c| {
                    c.replay_mode = ReplayMode::SingleUse;
                    c.assertion_profile = AssertionProfile::ReusableJwt;
                },
                "trust_source_single_use_replay_check",
            ),
        ] {
            let mut changes = same(&source);
            change(&mut changes);
            assert_eq!(
                constraint(check_update_values(&source, &changes)),
                Some(expected)
            );
            assert_eq!(constraint(check_update_request(&changes)), None);
        }
        // The stored immutable members count: a TokenReview source's
        // cluster with the other five members gone.
        let mut review = stored(Status::Enabled);
        review.proof_bounds = object(serde_json::json!({}));
        review.kind = TrustSourceKind::KubernetesTokenReview;
        review.discovery_url = None;
        review.algorithms = None;
        review.cluster_id = Some("clst_1".into());
        review.assertion_profile = AssertionProfile::ProjectedServiceAccount;
        assert_eq!(
            constraint(check_update_values(&review, &same(&review))),
            Some("trust_source_token_review_fields_kind_check")
        );
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|&name| name.into()).collect()
    }

    #[track_caller]
    fn unknown(result: Result<(), SourceWriteError>) {
        assert!(
            matches!(
                result,
                Err(SourceWriteError::AlgorithmName {
                    member: ALGORITHMS,
                    reason: AlgorithmNameReason::Unknown,
                })
            ),
            "{result:?}"
        );
    }

    /// Algorithm names: every known JWS name passes; any other name a
    /// create names or an update adds is refused, naming the member only;
    /// a name the stored list holds is never refused; an empty one is the
    /// domain's.
    #[test]
    fn algorithm_names_are_checked_where_added() {
        let known = crate::jwk::KNOWN_ALGORITHMS.map(Algorithm::name);
        assert_eq!(
            known,
            ["RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"]
        );
        assert!(check_algorithm_names(Some(&names(&known)), None).is_ok());
        assert!(check_algorithm_names(None, None).is_ok());
        assert!(check_algorithm_names(Some(&[]), None).is_ok());
        for refused in [
            &["none"][..],
            &["None"],
            &["HS256"],
            &["HS384"],
            &["HS512"],
            &["RS256", "HS256"],
            &["es256"],
            &["ES256 "],
            &[" EdDSA"],
            &["Ed25519"],
            &["RS512"],
            &["RS256\0"],
        ] {
            let list = names(refused);
            unknown(check_algorithm_names(Some(&list), None));
            // Added beside a known stored list.
            unknown(check_algorithm_names(Some(&list), Some(&names(&known))));
            // Already stored: echoed, also reordered or repeated.
            assert!(check_algorithm_names(Some(&list), Some(&list)).is_ok());
            let mut echoed = list.clone();
            echoed.reverse();
            echoed.extend(list.clone());
            assert!(check_algorithm_names(Some(&echoed), Some(&list)).is_ok());
            // Beside another stored unknown name: still added.
            unknown(check_algorithm_names(
                Some(
                    &names(&["unknown"])
                        .into_iter()
                        .chain(list)
                        .collect::<Vec<_>>(),
                ),
                Some(&names(&["unknown"])),
            ));
            for text in [
                SourceWriteError::AlgorithmName {
                    member: ALGORITHMS,
                    reason: AlgorithmNameReason::Unknown,
                }
                .to_string(),
                format!(
                    "{:?}",
                    check_algorithm_names(Some(&names(refused)), None).unwrap_err()
                ),
            ] {
                for name in refused.iter().filter(|name| !known.contains(name)) {
                    assert!(!text.contains(name), "{text}");
                }
            }
        }
        // A name the stored list lacks, one dropped earlier included, is
        // added.
        unknown(check_algorithm_names(
            Some(&names(&["RS256", "none"])),
            Some(&names(&["RS256"])),
        ));
        // An empty name is the `skyoauth_string_list` domain's.
        assert!(check_algorithm_names(Some(&names(&[""])), None).is_ok());
        assert!(check_algorithm_names(Some(&names(&["ES256", ""])), None).is_ok());
        unknown(check_algorithm_names(Some(&names(&["", "none"])), None));
    }

    /// A create checks its algorithm names with its destinations, before
    /// D27; an update request leaves them to the stored row.
    #[test]
    fn a_create_request_checks_its_algorithm_names() {
        let mut new = k8s_new();
        new.algorithms = Some(names(&["none"]));
        unknown(check_create_syntax(&new));
        unknown(check_create_request(&new));
        // After the destinations' syntax, before D27.
        new.token_review_endpoint = Some(String::new());
        assert!(matches!(
            check_create_request(&new),
            Err(SourceWriteError::InvalidDestination {
                member: TOKEN_REVIEW_ENDPOINT
            })
        ));
        let mut new = k8s_new();
        new.algorithms = Some(names(&["HS256"]));
        new.name.clear();
        unknown(check_create_request(&new));
        // An update request checks no name: the stored row decides which
        // are added.
        let source = stored(Status::Enabled);
        let mut changes = same(&source);
        changes.algorithms = Some(names(&["none"]));
        assert_eq!(constraint(check_update_request(&changes)), None);
    }

    #[test]
    fn errors_print_fixed_text() {
        for (err, text) in [
            (
                SourceWriteError::Unauthorized,
                "the operator may not write this tenant's trust sources",
            ),
            (
                SourceWriteError::EgressNotAllowed {
                    member: TOKEN_REVIEW_ENDPOINT,
                },
                "trust source token_review_endpoint matches no enabled egress allowlist entry \
                 of its purpose",
            ),
            (
                SourceWriteError::AlgorithmName {
                    member: ALGORITHMS,
                    reason: AlgorithmNameReason::Unknown,
                },
                "trust source algorithms names an algorithm outside the known set",
            ),
            (
                SourceWriteError::UnsupportedIsolation,
                "trust source writes run only at READ COMMITTED",
            ),
            (
                SourceWriteError::WideningNotAcknowledged,
                "the trust source write is widening and was not acknowledged",
            ),
            (
                SourceWriteError::PolicyUnavailable,
                "the instance security policy is unavailable",
            ),
            (
                SourceWriteError::TenantDisabled,
                "the trust source's tenant is disabled and takes no widening write",
            ),
            (
                SourceWriteError::Registry(RegistryError::StaleRevision),
                "trust source write failed: registry row is not at the expected revision; \
                 read it again",
            ),
        ] {
            assert_eq!(err.to_string(), text);
        }
    }
}
