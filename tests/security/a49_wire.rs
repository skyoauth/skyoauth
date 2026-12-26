//! A49, the wire half of the cross-tenant probe: the admin router of
//! slice S4 (`skyoauth_service::admin_http::admin_router`) answers a
//! probe of another tenant's operations exactly as it answers a probe of
//! something that does not exist (tasks §8; T10.2; identity-registry
//! IR-020 to IR-024; D4 of tasks §13).
//!
//! **A49 partial: these tests are no claim, and A49's M1a stage stays
//! `planned`, with no stamp.** They are registered on that planned stage,
//! beside the generated-ID tests of [`super::a49`], so they are no evidence
//! for it: the reporter lists their results as not counted. The stage's
//! export and reapply half (T10.5, T14.8) is not built and stays open. The
//! four operation reads are probed here in full; the S4-1 write routes
//! (`admin_http`) only for what an answer tells of
//! another tenant: all seven (approve, cancel and reject on the instance
//! path and a tenant's, and the toggle's `PATCH`) for the one 401 of a
//! request without a usable peer, and the six approve, cancel and reject
//! routes for a cross-tenant operation answered as a missing one, writing
//! nothing. The toggle names no tenant or operation, so it has no
//! cross-tenant probe. The two S4-3 keyset version routes (the create, and
//! the enable and disable) likewise: the one 401, another tenant's path as
//! the 403 of a tenant that does not exist, and a version of another keyset
//! as the 404 of a missing one, writing nothing. The keyset versions read
//! (the `GET` of the create's path, #317) is probed in full for isolation:
//! a tenant's `trust_admin` reads its own keysets' versions, another
//! tenant's path is the 403 of a tenant that does not exist, another
//! tenant's keyset on its own path the 404 of a missing one, another
//! tenant's version ID as the cursor the cursor of a missing ID, and a
//! request without a usable peer the one 401. The two S4-2 trust source
//! routes (the create, and the update in its two bodies, the full replace
//! and the short disable of public-api API-157's exception) likewise: the
//! one 401, another tenant's path as the 403 of a tenant that does not
//! exist, another tenant's source on the caller's path as the 404 of a
//! missing one, the short disable answered as the full body, and a
//! short-shaped body that is no short disable refused in the request
//! layer's order, writing nothing. The two trust source reads (the `GET`s
//! of the source paths, #331) are probed in full for isolation: a tenant's
//! `trust_admin` lists, pages and reads its own sources, each the object
//! its write answered, another tenant's path is the 403 of a tenant that
//! does not exist, another tenant's source on its own path the 404 of a
//! missing one, another tenant's source ID as the cursor the cursor of a
//! missing ID, a request without a usable peer the one 401, and the
//! unserved and malformed shapes the router's own answers. The instance
//! security policy's read (the `GET` of the toggle's path, #335) names no
//! tenant and holds nothing of one: it is probed for what the wire shows of
//! it, an instance `security_admin`'s 200 of the bare policy, exactly its
//! six members, whatever the query, the object byte for byte that the
//! toggle's 200 and the approve of a toggle answered (the audit sink's
//! digest as lowercase hex, its validation time as microseconds), a
//! request without a usable peer the one 401, and the unserved paths and
//! methods under it the router's own answers. The six S5d
//! operator write
//! routes (the enrollment, the identity disable, the credential add, the
//! revocation, the role binding create and its enable and disable) name no
//! tenant: they are probed for the one 401, and the operations of their
//! four operator kinds, instance operations, on a tenant's path, where a
//! read, an approve, a cancel or a reject of one is the answer to a missing
//! one, writing nothing. With `widening_second_approver` turned on over
//! the wire, a gated write's success path is probed for what the wire then
//! shows of it: the instance `security_admin`'s four gated operator writes
//! and `ten_a`'s `trust_admin`'s keyset version create and enable and trust
//! source create and update are each 202 with a pending operation that
//! reads only on its own path, as a missing one elsewhere, and that applies
//! nothing. The rest of the write semantics
//! (an approve that applies, the toggle's 200 and its
//! acknowledgement but for the policy object both answer, which the
//! policy read tests compare with the read, stale
//! revisions and echoes, expiry, a second revocation, the request layer's
//! 400s) are the service tests' (`service/tests/admin_http_writes.rs`,
//! `service/tests/admin_http_keysets.rs`,
//! `service/tests/admin_http_operators.rs`, the unit tests of
//! `admin_http`), which claim no scenario.
//!
//! **What they prove, and what they do not.** They drive the router with
//! `tower::ServiceExt::oneshot` through
//! `admin_http::test_support::with_admin_peer`, the tests' fake acceptor,
//! which hands the router an *already-verified* peer identity, taken as
//! given. So they prove tenant isolation of the read endpoints by the
//! registry's authorization and the reads' scoping
//! (`operation::read_operation`, `operation::list_operations`), and of the
//! approve, cancel and reject routes by the approval library's scope checks
//! (`operation::prepare_approval`, `operation::cancel_operation`,
//! `operation::reject_operation`), and of the keyset version routes by the
//! trust library's authorization (`trust::submit_create_version`,
//! `trust::submit_enable_version`, `trust::disable_version`) and the
//! router's check that a version is on the path's keyset, and of the
//! versions read by its `trust_admin` binding check and its keyset lookup
//! and page in the path's tenant (`admin_http::keysets::list`), and of the
//! trust source routes by the trust library's authorization and its read of
//! a source by the path's tenant and its ID
//! (`trust::submit_create_source_with_flagged_event`,
//! `trust::submit_update_source_with_flagged_event`,
//! `trust::submit_disable_source`), and of the trust source reads by
//! their `trust_admin` binding check and their read of a source and of a
//! page by the path's tenant (`admin_http::sources::read`,
//! `admin_http::sources::list`), not the
//! mTLS leg: no TLS handshake runs here and no certificate chain is
//! verified; `a49_tls.rs` runs the two reads that bear on tenancy over a
//! real handshake against the in-process admin listener (S7b). The keys are
//! canonical identities (`spki-sha256:<hex>`) that [`key`] computes from
//! real Ed25519 `SubjectPublicKeyInfo`s with the service's own
//! `identity::canonical_public_identity`.
//!
//! **The read rules these tests follow** (module docs of
//! `operation::read` and `admin_http`): an instance `security_admin` reads
//! every operation of a path, a tenant's `auditor` every operation of its
//! tenant's path, and a tenant's `trust_admin` only the operations it
//! requested there. A usable credential without a reading binding for the
//! path is 403 `forbidden`, decided before any operation is read. On a
//! path the caller may read, an operation of another tenant, of the other
//! scope, of a kind outside the flow (an `approve` row), another
//! `trust_admin`'s for a `trust_admin`, and a missing one are the one 404
//! `not_found`. A list shows the open operations of the path only; its
//! cursor `after` is the last ID of the previous page, a plain ID bound to
//! no tenant.
//!
//! **The write rules these tests follow** (module docs of `admin_http`,
//! "Approve, cancel and reject", and of `operation`): no peer is 401 before
//! the path or body is read. A peer whose key names no usable credential
//! is 401 too, but only for a well-formed body: with a peer present the
//! body is validated first (a malformed one is the 400 `invalid_request`),
//! then the credential looked up, and these tests send well-formed bodies.
//! Only the requester cancels, on its operation's path (a
//! tenant's `trust_admin`, the instance `security_admin` for an instance
//! operation); an instance `security_admin` other than the requester
//! approves or rejects. A role the route needs is checked before any
//! operation is read (403 `forbidden`); then an operation outside the
//! path, a missing one, and on a tenant path another operator's for a
//! cancel, are the one 404 `not_found`. A path segment with a NUL is 400,
//! from the request's bytes.
//!
//! **The keyset version rules** (module docs of `admin_http`, "Keyset
//! versions"): the same peer, body and credential order (a create's body
//! is the upload's, with its own bound). Only the tenant's `trust_admin`
//! creates, enables or disables a version, authorized by the library
//! before any target is read, so another tenant's path and a tenant that
//! does not exist are the one 403 `forbidden`. On the caller's own path a
//! keyset or version missing from the tenant is 404 `not_found`, and so is
//! a version of another keyset: the router checks the version's keyset
//! after the library call and rolls the write back. A create and an enable
//! are widening; the bootstrapped policy has `widening_second_approver`
//! off, so here they apply at once (201, 200), and a disable is never
//! gated (200).
//!
//! **The versions read** (module docs of `admin_http`, "Keyset versions"):
//! only the path's tenant's `trust_admin` reads, in one `REPEATABLE READ`,
//! `READ ONLY` transaction: its binding first (401 for a credential that
//! authenticates no one, 403 for a usable one without it, also on a tenant
//! that does not exist), then the keyset in the path's tenant (404), then
//! one page of its versions by ID byte-wise, enabled and disabled alike,
//! each the object a write answers. The query is the operation lists'
//! (`limit`, and the cursor `after`, a plain ID compared byte-wise).
//!
//! **The trust source reads** (module docs of `admin_http`, "Trust
//! sources", "The reads"): only the path's tenant's `trust_admin` reads, in
//! one `REPEATABLE READ`, `READ ONLY` transaction: its binding first (401
//! for a credential that authenticates no one, 403 for a usable one
//! without it, also on a tenant that does not exist), then the source or
//! the page, by the path's tenant. The single read is the bare source, the
//! object a write answers, and ignores a query; a source the path's tenant
//! does not hold is the 404 of a missing one. The list is one page by ID
//! byte-wise, enabled and disabled alike, `{"sources": [...], "next": ...}`,
//! with the operation lists' query (the same 400s, decided from the request
//! before the credential); its `next` is the page's last ID exactly when a
//! source follows it, and a page is also cut by its 1 MiB body budget.
//!
//! **The policy read** (module docs of `admin_http`, "The instance
//! security policy" and "Objects"): only an instance `security_admin` (an
//! enabled binding with no tenant) reads, in one `REPEATABLE READ`, `READ
//! ONLY` transaction: the binding first (401 for a credential that
//! authenticates no one, 403 for a usable one without it), then the one
//! row. The answer is the bare policy, the object of the toggle's 200 and
//! of the approve of a toggle (one type):
//! `{"instance_id","widening_second_approver","single_actor_mode",
//! "audit_sink_config_digest","audit_sink_validated_at","revision"}`, the
//! digest the stored bytes in lowercase hex and the time whole
//! microseconds since the Unix epoch, each `null` while unset and never
//! left out. It takes no query (one is ignored) and has no 404. A path
//! under it, and a method the path does not serve (`HEAD`, `PUT`,
//! `DELETE`, `POST`), are the router's fallback: 401 without a peer, 404
//! with one.
//!
//! **The wire values come from the catalogue.** The status,
//! `Content-Type`, `Cache-Control`, the absence of `Retry-After` and the
//! body bytes of every 401, 403, 404 and 500 are read from
//! `tests/conformance/fixtures/_wire/errors.v1.json` by the shared
//! [`super::wire_fixture`] ([`WireError`](super::wire_fixture::WireError)),
//! never typed here; the body is also parsed and must hold the shape's
//! members and no other. "The same answer" below means the same status, the same
//! header map and the same body bytes ([`Answer`]'s equality).
//!
//! **The fixture** ([`fixture`]; also the base of
//! [`super::a49_workload_wire`]'s stage), one fresh database per test: an instance
//! bootstrapped through `registry::bootstrap_instance`, whose first
//! operator `adm_first` is the instance `security_admin`; tenants `ten_a`
//! and `ten_b`; operators written with `registry::test_support`: two
//! `trust_admin`s and an `auditor` of `ten_a`, a `trust_admin` and an
//! `auditor` of `ten_b`; and the operations of [`OPS`], each written with
//! the bare operation-row writer after its `administrative_operation.create`
//! event. Each tenant's plans carry a marker of their tenant, so a body that
//! leaked another tenant's plan would show it. The plans are no real plan
//! of their kind, so no approve applies here. The cross-tenant write test
//! adds the two rows of [`CROSS`], and the keyset tests the keysets and
//! versions of [`KEYSETS`] (two keysets per tenant, one enabled version
//! each, written with `registry::test_support`; [`seed_keysets`]), and the
//! operator-kind tests a second instance `security_admin`, `adm_sec_two`,
//! and the operations of [`OPERATOR_OPS`] it requested
//! ([`seed_operator_ops`]: one of each operator kind on the instance, a
//! tenant binding's create included, and two rows of an operator kind
//! tagged with a tenant, whose plans carry a marker of their own). A write
//! that must leave the database as it was is checked against the whole of
//! it ([`super::ledger`]). The two gate tests add `adm_sec_two`, turn
//! `widening_second_approver` on over the wire (the instance
//! `security_admin`'s toggle, approved by `adm_sec_two`:
//! [`Fixture::gate_on`]), and add the operator writes' target `adm_target`
//! ([`seed_operator_target`]) or the keysets of [`KEYSETS`] and an egress
//! allowlist entry for the trust source's discovery URL; a gated write
//! must change the operation and audit tables only. The three trust source
//! tests after the trust source 401 test add one source of each tenant
//! ([`SOURCES`], enabled, at revision 1, and that URL's egress entry;
//! [`seed_sources`]). The trust source read tests add those and the sources
//! of [`READ_SOURCES`] (a disabled one in each tenant, and a third of
//! `ten_a` whose ID sorts after `ten_b`'s; [`seed_read_sources`]), each
//! with an issuer, discovery URL and audience on a host that names its
//! tenant, and that host's egress entry; the page budget test instead adds
//! four large sources of `ten_a` and two of `ten_b` ([`seed_read_source`]).
//! A source read test that writes does so over the wire, as `ten_a`'s
//! `trust_admin`. The two positive policy read tests add `adm_sec_two`;
//! the second sets the audit sink's mirrored columns and
//! `single_actor_mode` in raw SQL as the owner, as the deployment's
//! startup mirror would (no route writes them; a mirrored column keeps the
//! policy's revision), and toggles the gate over the wire.
//!
//! - **Positive** (`a49_pos_each_reader_reads_its_own_tenants_operations`):
//!   every reader reads, single and listed, exactly the operations the
//!   rules give it, with the operation's own ID, tenant, requester, kind and
//!   plan; the instance `security_admin` reads both tenants'.
//! - **Another tenant's path is the 403 of a tenant that does not exist**
//!   (`a49_neg_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist`):
//!   each of `ten_a`'s readers on `ten_b`'s path (the list, with and
//!   without a query, the single read of `ten_b`'s real operations, of its
//!   own and of a missing one), and on tenant IDs that do not exist (an
//!   unknown one, case variants, padded and near-miss forms of both tenants'
//!   IDs) gets the same 403; `ten_b`'s readers likewise on `ten_a`'s path.
//!   The controls: each reads its own path, and the instance
//!   `security_admin` reads the other tenant's.
//! - **Another tenant's operation on the caller's own path is the 404 of a
//!   missing one**
//!   (`a49_neg_other_tenants_operation_on_own_path_is_the_404_of_a_missing_one`):
//!   on its own tenant's path, each reader (the instance `security_admin`
//!   included) asking for the other tenant's operations, the instance's, an
//!   instance row of a tenant kind, an `approve` row, and case and padded
//!   variants of the other tenant's and its own IDs gets the 404 of a
//!   missing ID; the instance path likewise for tenant operations. The
//!   controls: the same reader reads its own operation on that path, and
//!   the other tenant's readers read theirs on theirs.
//! - **Another `trust_admin`'s operation is the 404 of a missing one**
//!   (`a49_neg_another_trust_admins_operation_is_the_404_of_a_missing_one`):
//!   of `ten_a`'s two `trust_admin`s, neither reads nor lists the other's
//!   operation; `ten_a`'s `auditor` and the instance `security_admin` read
//!   both, the control.
//! - **A list shows nothing of the other tenant**
//!   (`a49_neg_own_list_shows_nothing_of_the_other_tenant`): the lists of
//!   each tenant's readers, whole and paged one by one, hold only their own
//!   tenant's operations, and their bytes hold no ID, tenant ID, requester,
//!   credential or plan marker of the other tenant. The other tenant's
//!   cursor is accepted, as any string is (it is an ID, not a token): the
//!   page after it is the page after a missing ID at the same place, so it
//!   tells nothing of the other tenant.
//! - **A write without a usable peer is one 401, whatever it names**
//!   (`a49_neg_a_write_without_a_usable_peer_is_one_401_whatever_it_names`):
//!   every operation route of `ADMIN_WRITE_ROUTES` (see
//!   [`operation_write_routes`]), on `ten_a`'s, `ten_b`'s and an
//!   unknown tenant's path, naming either tenant's operation, the
//!   instance's or a missing one, with no peer (a well-formed body, and
//!   `[]`) or a key that names no credential, gets the 401 of a read
//!   without a peer, byte for byte, and writes nothing. The control: a
//!   usable credential gets its 403 or 404 there, not the 401.
//! - **A write to another tenant's operation is the answer to a missing
//!   one**
//!   (`a49_neg_a_write_to_another_tenants_operation_is_the_answer_to_a_missing_one`):
//!   each tenant's `trust_admin`'s approve, cancel and reject on its own
//!   path, and the instance `security_admin`'s on both tenants' paths and
//!   the instance path, of the operations outside the path (the [`CROSS`]
//!   row the caller requested in the other tenant included), get the very
//!   answer to a missing ID (404, or the 403 decided before any read), with
//!   no trace of the other tenant, and the database is unchanged. The
//!   controls: each caller cancels or rejects its own operations on its own
//!   path (200, read back), the rows no control revoked stay `pending`, and
//!   an approve on a row's own path reaches the row (not the 404).
//! - **A write on another tenant's path is the 403 of a tenant that does
//!   not exist**
//!   (`a49_neg_a_write_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist`):
//!   each tenant's `trust_admin`'s cancel, approve and reject on the other
//!   tenant's path and on unknown-tenant forms get the 403 of the same
//!   write on `ten_zzz`, with no trace of the other tenant, writing nothing.
//! - **A keyset write without a usable peer is one 401**
//!   (`a49_neg_a_keyset_write_without_a_usable_peer_is_one_401`): the
//!   create, the disable and the enable on `ten_a`'s, `ten_b`'s and an
//!   unknown tenant's path, naming either tenant's keyset and version or
//!   missing ones, with no peer (a well-formed body, and `[]`) or a key that
//!   names no credential, get the 401 of a read without a peer, byte for
//!   byte, and write nothing. The controls: usable credentials (the other
//!   tenant's `trust_admin`, the tenant's `auditor`, its `trust_admin` on a
//!   missing keyset) get their 403 or 404, not the 401.
//! - **A keyset write on another tenant's path is the 403 of a tenant that
//!   does not exist**
//!   (`a49_neg_a_keyset_write_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist`):
//!   each tenant's `trust_admin`'s create, disable and enable on the other
//!   tenant's path and on unknown-tenant forms, naming the other tenant's
//!   keysets and versions, its own or missing ones, get the 403 of the same
//!   write on `ten_zzz`, with no trace of the other tenant, and the
//!   database is unchanged. The controls: each disables its own version
//!   (200) and creates one in its own keyset (201), read back.
//! - **A version on another keyset's path is the 404 of a missing one**
//!   (`a49_neg_a_version_on_another_keysets_path_is_the_404_of_a_missing_one`):
//!   on its own tenant's path, each `trust_admin`'s disable and enable (at
//!   the version's revision and a stale one) of the tenant's other keyset's
//!   version and of the other tenant's versions get the 404 of a missing
//!   version on that path, and the database is unchanged. So is the other
//!   tenant's keyset itself, read and updated on the caller's own tenant
//!   path: the 404 of a missing keyset. The controls: each reads its own
//!   keysets (200), and on its own keyset's path each version is disabled
//!   and enabled again (200, read back).
//! - **An operator-kind operation on a tenant's path is the answer to a
//!   missing one**
//!   (`a49_neg_an_operator_kind_operation_on_a_tenants_path_is_the_answer_to_a_missing_one`):
//!   each tenant's `trust_admin`s and `auditor` on their own tenant's path
//!   and on the other's, the instance `security_admin` and the operations'
//!   requester on both, approving, cancelling and rejecting each operation
//!   of [`OPERATOR_OPS`] outside the path, get the very answer to a missing
//!   ID (404, or the 403 decided before any read), with no trace of the
//!   operations or their plans, and the database is unchanged. The
//!   controls, on the instance path: the requester's cancel and the other
//!   `security_admin`'s reject (200, read back), an approve that reaches
//!   its row (the 500 of a plan that is not its kind's), and the others
//!   still `pending`.
//! - **A tenant's reads never show an operator-kind operation**
//!   (`a49_neg_a_tenants_reads_never_show_an_operator_kind_operation`):
//!   every tenant reader and the instance `security_admin`, on a tenant's
//!   path, get for the single reads of [`OPERATOR_OPS`], the lists and the
//!   pages after their IDs the very bytes they got before those operations
//!   existed; the tenant readers on the instance path the same 403. The
//!   controls: both instance `security_admin`s read and list the instance
//!   ones on the instance path, and only those.
//! - **An operator write without a usable peer is one 401**
//!   (`a49_neg_the_operator_write_routes_without_a_usable_peer_are_one_401`):
//!   the six operator write routes ([`operator_writes`]) naming any
//!   operator, credential and binding or missing ones, and the operation
//!   routes naming the operator-kind operations, with no peer (a well-formed
//!   body, and `[]`) or a key that names no credential, get the 401 of a
//!   read without a peer, byte for byte, and write nothing; every write
//!   route of `ADMIN_WRITE_ROUTES` is probed by it, by the keyset 401 test,
//!   by the trust source 401 test or by
//!   [`super::a49_workload_instance`]'s 401 test (the workload and instance
//!   routes). The controls: `ten_a`'s `trust_admin`
//!   gets its 403 and the instance `security_admin` the 404 of a missing
//!   target, not the 401.
//! - **A trust source write without a usable peer is one 401**
//!   (`a49_neg_a_trust_source_write_without_a_usable_peer_is_one_401`): the
//!   create and the update (S4-2) on `ten_a`'s, `ten_b`'s and an unknown
//!   tenant's path, naming a missing source, with no peer (a well-formed
//!   body, and `[]`) or a key that names no credential, get the 401 of a
//!   read without a peer, byte for byte, and write nothing. The controls:
//!   usable credentials (the other tenant's `trust_admin`, the tenant's
//!   `auditor`, its `trust_admin` on a missing source) get their 403 or
//!   404, not the 401.
//! - **A trust source write across tenants is the answer to a missing
//!   tenant or source**
//!   (`a49_neg_a_trust_source_write_across_tenants_is_the_answer_to_a_missing_tenant_or_source`):
//!   each tenant's `trust_admin`'s create, full-replace update and short
//!   disable on the other tenant's path and on unknown-tenant forms, naming
//!   either tenant's source or a missing one, get the 403 of the same write
//!   on `ten_zzz`; on its own path, its full update and short disable of
//!   the other tenant's source and of near-miss IDs get the 404 of
//!   `tsrc_missing`; the short disable gets exactly the full body's
//!   answer; no trace of the other tenant, and the database is unchanged.
//! - **A short disable without a usable peer is the 401 of the full body**
//!   (`a49_neg_a_short_disable_without_a_usable_peer_is_the_401_of_the_full_body`):
//!   on `ten_a`'s, `ten_b`'s and an unknown tenant's path, naming either
//!   tenant's source or a missing one, with no peer or a key that names no
//!   credential, the short disable gets the 401 of a read without a peer
//!   and of the full body, byte for byte, writing nothing. The controls:
//!   usable credentials get their 403 or 404.
//! - **A short-shaped body that is no short disable is refused in the
//!   request layer's order**
//!   (`a49_neg_a_short_shaped_body_that_is_no_short_disable_is_refused_in_the_request_layers_order`):
//!   a revision missing or not an `i64`, a member more, another `status`,
//!   a member twice: the one 400 for a usable peer on its own path, on the
//!   other tenant's and on `ten_zzz`'s (the body before the
//!   authorization), and for a key that names no credential (the body
//!   before the credential); a short disable at an `i64` that is not the
//!   stored revision (`2^53 + 1`, `i64::MAX`, `-1`) is 409 on the own path
//!   and 403 on the others; without a peer every body is the 401. Nothing
//!   is written; the control, the exact short disable, then applies (200).
//! - **A pending operator write shows on no tenant's path**
//!   (`a49_neg_an_operator_write_pending_over_the_wire_shows_on_no_tenants_path`):
//!   under the gate, the instance `security_admin`'s enrollment,
//!   credential add, binding create (of a `ten_a` binding) and binding
//!   enable (of a `ten_b` one) are each 202 with a pending instance
//!   operation, which both instance `security_admin`s read and list on the
//!   instance path as the 202 gave it (the control); every tenant reader's
//!   single read of one is the answer to `op_missing` on that path (404 on
//!   its own tenant's, 403 on the other's, on `ten_zzz`'s and on the
//!   instance's), and so is the instance `security_admin`'s on each tenant
//!   path; every list the tenant readers get, and the instance
//!   `security_admin`'s tenant lists and operator lists, are the bytes of
//!   before the writes, with no trace of the operations; only the operation
//!   and audit tables changed.
//! - **A pending tenant write shows on its tenant's path only**
//!   (`a49_neg_a_tenant_write_pending_over_the_wire_shows_on_its_tenants_path_only`):
//!   under the gate, `ten_a`'s `trust_admin`'s keyset version create and
//!   enable and trust source create and update are each 202 with a pending
//!   operation of `ten_a`, which the requester, `ten_a`'s `auditor` and the
//!   instance `security_admin` read and list on `ten_a`'s path as the 202
//!   gave it (the control); `ten_a`'s other `trust_admin`, `ten_b`'s
//!   readers on `ten_b`'s, `ten_a`'s and `ten_zzz`'s paths, and the
//!   instance `security_admin` on `ten_b`'s, `ten_zzz`'s and the instance
//!   path get the answer to `op_missing` and their lists as before, with
//!   no trace of the operations or of `ten_a`; nothing is applied (the
//!   versions lists as before, only the operation and audit tables
//!   changed).
//! - **Each `trust_admin` reads its own keysets' versions**
//!   (`a49_pos_each_trust_admin_reads_its_own_keysets_versions`): after a
//!   create and a disable in its first keyset, each tenant's `trust_admin`s
//!   (`ten_a` has two, with the same bytes) read exactly those two versions,
//!   enabled and disabled, by ID, each the object its write answered, whole
//!   and one page at a time, and the other keyset's seeded version, with no
//!   trace of the other tenant, writing nothing.
//! - **A versions read of another tenant's keyset is the answer to a
//!   missing one**
//!   (`a49_neg_the_keyset_versions_read_of_another_tenants_keyset_is_the_answer_to_a_missing_one`):
//!   each tenant's `trust_admin` on the other tenant's path and on
//!   unknown-tenant forms, for every keyset and a missing one, with and
//!   without a query, gets the 403 of the same read on `ten_zzz`; on its own
//!   path, the other tenant's keysets and near-miss forms of its own get the
//!   404 of a missing keyset; the other tenant's version IDs as the cursor
//!   give the page after a missing ID at the same place. No answer holds an
//!   ID, fingerprint or other trace of the other tenant; nothing is written.
//! - **A versions read without a usable peer is one 401**
//!   (`a49_neg_the_keyset_versions_read_without_a_usable_peer_is_one_401`):
//!   no peer and a key that names no credential, on `ten_a`'s, `ten_b`'s
//!   and an unknown tenant's path, naming either tenant's keyset or a
//!   missing one, with and without a query, get the 401 of an operation
//!   list without a peer, byte for byte, and write nothing. The controls:
//!   usable credentials get their 403, 404 or 200.
//! - **Each `trust_admin` lists, pages and reads its own trust sources**
//!   (`a49_pos_each_trust_admin_lists_pages_and_reads_its_own_trust_sources`):
//!   each tenant's `trust_admin`s (`ten_a` has two, with the same bytes)
//!   list exactly their tenant's sources by ID, enabled and disabled, with
//!   `next` `null`, each listed source its single read (which ignores a
//!   query); paged one at a time, `next` is each page's ID while a source
//!   follows and `null` on the last, a full page with nothing behind it
//!   included; no body shows a trace of the other tenant's sources; nothing
//!   is written; once `ten_a` is disabled, the same bytes.
//! - **A trust source read across tenants is the answer to a missing
//!   tenant or source**
//!   (`a49_neg_a_trust_source_read_across_tenants_is_the_answer_to_a_missing_tenant_or_source`):
//!   each tenant's `trust_admin` on the other tenant's path and on
//!   unknown-tenant forms, for the list and the single read of the other's
//!   sources, its own and a missing one, gets the 403 of the same read on
//!   `ten_zzz`; on its own path, the other tenant's sources and near-miss
//!   IDs get the 404 of `tsrc_missing`; the other tenant's source IDs as
//!   the cursor give the page after a missing ID at the same place. No
//!   trace of the other tenant; nothing is written.
//! - **The trust source reads without a usable peer are one 401**
//!   (`a49_neg_the_trust_source_reads_without_a_usable_peer_are_one_401`):
//!   no peer and a key that names no credential, on `ten_a`'s, `ten_b`'s
//!   and an unknown tenant's path, on the list and the single read of
//!   either tenant's source or a missing one, get the 401 of an operation
//!   list without a peer, byte for byte, and write nothing. The controls:
//!   usable credentials get their 403, 404 or 200.
//! - **A trust source reads as the object its write answered**
//!   (`a49_pos_a_trust_source_reads_as_the_object_its_write_answered`):
//!   after each applied create (enabled, disabled), full replace (widening,
//!   disable-only) and short disable, the single read of the source is byte
//!   for byte the write's `object`; the list's elements are those objects
//!   and the single reads.
//! - **An unserved or malformed trust source read shows no source**
//!   (`a49_neg_an_unserved_or_malformed_trust_source_read_shows_no_source`):
//!   a trailing slash is the router's 404 of an unknown path (401 without a
//!   peer); a malformed list query the one 400 before the credential and
//!   the binding; an empty tenant segment the 403 of a tenant that does not
//!   exist; a store that cannot be reached 503 `auth_unavailable` without
//!   `Retry-After`.
//! - **A trimmed page has `next` and its walk misses no source**
//!   (`a49_pos_a_trimmed_trust_sources_page_has_next_and_its_walk_misses_no_source`):
//!   with sources of about 400 KB, a page cut by the 1 MiB budget holds
//!   fewer than its `limit` and has `next`, and the pages followed by
//!   `next` list each of the tenant's sources once, none of the other's.
//! - **Each instance `security_admin` reads the one policy, whatever the
//!   query**
//!   (`a49_pos_each_instance_security_admin_reads_the_one_policy_whatever_the_query`):
//!   the bootstrapped policy, exactly its six members, the fixture's
//!   instance ID, the gate and `single_actor_mode` off, both audit sink
//!   members a present `null`, revision 1, no trace of either tenant; a
//!   second instance `security_admin` and every query (unknown, refused by
//!   the lists, with a NUL, repeated, malformed, empty) get the same bytes;
//!   nothing is written.
//! - **The policy reads as the object its toggle and approve answered**
//!   (`a49_pos_the_policy_reads_as_the_object_its_toggle_and_approve_answered`):
//!   with the audit sink's columns set, the digest reads as the lowercase
//!   hex of the stored bytes and the time as PostgreSQL's whole
//!   microseconds since the Unix epoch (also for a time given with
//!   nanosecond digits, stored rounded); under the gate the toggle's 202
//!   leaves the read as it was and the read after the approve is the
//!   approve's `object` byte for byte; under `single_actor_mode` the read
//!   after each toggle's 200 is its `object` byte for byte.
//! - **The policy read without a usable peer is one 401**
//!   (`a49_neg_the_policy_read_without_a_usable_peer_is_one_401`): no peer
//!   and a key that names no credential, with and without a query, get the
//!   401 of an operation list without a peer, byte for byte, writing
//!   nothing. The controls: the instance `security_admin` reads (200),
//!   tenant readers get the 403.
//! - **An unserved policy path or method is the router's answer**
//!   (`a49_neg_an_unserved_policy_path_or_method_is_the_routers_answer`):
//!   a trailing slash and a segment under the path, and `PUT`, `DELETE`,
//!   `POST` (the toggle's body) and `HEAD` on it, are the router's 404 of
//!   an unknown path for any peer (a `HEAD` with no body) and the one 401
//!   without one, writing nothing. The answer carries no `Allow` header, with
//!   a peer or without (the admin router drops the one `axum` would add;
//!   module docs of `admin_http`, API-157): it is asserted absent.
//!
//! # Not covered here
//!
//! - The mTLS leg (handshake, chain against `trust_anchor_ref`, key
//!   canonicalization by the server): `a22_tls.rs` for the handshake, the
//!   chain and the canonicalization; `a49_tls.rs` for two of this file's
//!   reads over a real handshake.
//! - The other writes: the workload writes on a tenant's path (the
//!   principals, the service identities and their audiences, the principal
//!   bindings and the service grants with their sets, S10a-7 to S10a-9) and
//!   the instance routes that hold or name a tenant's objects (the egress
//!   allowlist, the resource servers with their assignments, actions and
//!   checkers, and the tenants) are probed over the wire, on this module's
//!   fixture, in [`super::a49_workload_wire`], [`super::a49_workload_refs`]
//!   and [`super::a49_workload_instance`]; the typed write probes are
//!   [`super::a49`]'s and [`super::a49_services_probe`]'s. The operator
//!   writes are an instance `security_admin`'s and name no tenant, so they
//!   have no cross-tenant probe here but the operations of their kinds.
//! - Of the S4-1, S4-2 and S4-3 routes, everything but what an answer
//!   tells of another tenant (see above): an approve that applies (the
//!   fixture's plans are no real plans), the toggle's own behaviour, the
//!   approval of a gated keyset or trust source write (its 202 and what the
//!   paths show of it are probed above), and the routes' other refusals
//!   are the service tests' (for the trust sources,
//!   `service/tests/admin_http_sources.rs`: the classes, the gate, the
//!   stale revisions, the destinations, the algorithm policy, the short
//!   disable's own semantics and its 422 of a stored row).
//! - Of the trust source reads, what is not about another tenant or the
//!   wire shapes above is the service tests'
//!   (`service/tests/admin_http_sources_read.rs`): every kind of source (a
//!   TokenReview source's `cluster_id`, an `uploaded_jwks` source), the
//!   `limit` clamp, where the 1 MiB budget cuts a page and the body sizes,
//!   PostgreSQL's estimate and numbers beyond 64 bits, a read without any
//!   write privilege, a `HEAD`, and a malformed path segment (400).
//! - Of the policy read, who reads is A22's wire tests' (the role matrix,
//!   the levers, and the missing row's 503 before bootstrap), and the rest
//!   is the service tests' (`service/tests/admin_http_policy_read.rs`): the
//!   column's bounds as microseconds, a digest without a validation time,
//!   a read without any write privilege, a stale revision after a read,
//!   and a store that cannot be reached (503 without `Retry-After`).
//! - Export and reapply (T10.5, T14.8): not built.
//! - The exchange rejecting names instead of generated IDs: A49's M2
//!   stage (T21.1).
//! - Timing: the same bytes do not show the same latency; no test measures
//!   it.

use std::{collections::BTreeMap, sync::Arc, time::UNIX_EPOCH};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{
        ADMIN_WRITE_ROUTES, AdminState, INSTANCE_SECURITY_POLICY, KEYSET as KEYSET_ROUTE,
        KEYSET_VERSION, KEYSET_VERSIONS, KEYSETS as KEYSETS_ROUTE, OPERATOR, OPERATOR_CREDENTIAL,
        OPERATOR_CREDENTIALS, OPERATOR_ROLE, OPERATOR_ROLES, OPERATORS, TENANT_CANCEL,
        TRUST_SOURCE, TRUST_SOURCES, admin_router, test_support::with_admin_peer,
    },
    jwk::{KNOWN_ALGORITHMS, validate_keyset},
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, AssertionProfile, BootstrapRequest, EgressPurpose, JsonObject,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewEgressAllowlistEntry,
            NewTenant, NewTrustKeyset, NewTrustKeysetVersion, NewTrustSource, ReplayMode, Status,
            TenantPatch, TrustSourceKind, bootstrap_instance,
        },
    },
};

use tower::ServiceExt;

use super::ledger::{Ledger, assert_unchanged, ledger};
use super::wire_fixture::{
    Answer, FixedClock, SeededOperation, assert_wire_error, at, get_with, key, seed_operation,
    wire_error,
};

// ---------------------------------------------------------------------------
// Requests

/// The URI of a tenant's list, with `query` (empty for none).
pub(super) fn list_uri(tenant: &str, query: &str) -> String {
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    format!("/admin/v1/tenants/{tenant}/operations{query}")
}

/// The URI of one operation on a tenant's path.
fn op_uri(tenant: &str, operation: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/operations/{operation}")
}

/// The URI of one operation on the instance path.
fn instance_op_uri(operation: &str) -> String {
    format!("/admin/v1/operations/{operation}")
}

// ---------------------------------------------------------------------------
// The fixture

/// `adm_first`, the bootstrapped instance `security_admin`.
pub(super) const SEC: u8 = 0x41;
/// `adm_trust_a`: `ten_a`'s `trust_admin`, requester of `op_a1`, `op_c1`.
pub(super) const TRUST_A: u8 = 0x42;
/// `adm_second_a`: `ten_a`'s other `trust_admin`, requester of `op_a2`.
pub(super) const SECOND_A: u8 = 0x43;
/// `adm_aud_a`: `ten_a`'s `auditor`.
pub(super) const AUD_A: u8 = 0x44;
/// `adm_trust_b`: `ten_b`'s `trust_admin`, requester of `op_b1`, `op_b2`.
pub(super) const TRUST_B: u8 = 0x45;
/// `adm_aud_b`: `ten_b`'s `auditor`.
pub(super) const AUD_B: u8 = 0x46;

/// One seeded operation.
pub(crate) struct Op {
    id: &'static str,
    tenant: Option<&'static str>,
    actor: &'static str,
    kind: &'static str,
}

/// The seeded operations, every one pending and expiring a day after
/// bootstrap, but `op_a9`:
///
/// - `op_i1`: an instance toggle by `adm_first`;
/// - `op_ix`: an instance row of a tenant kind, `trust_source_create` (a
///   kind of the other scope, which no path shows);
/// - `op_a1`, `op_c1`: `ten_a`'s, by `adm_trust_a`; `op_c1` is named to
///   sort after `ten_b`'s IDs, so a cursor of `ten_b`'s falls inside
///   `ten_a`'s list;
/// - `op_a2`: `ten_a`'s, by `adm_second_a`;
/// - `op_a9`: an `approve` of `op_a1` in `ten_a`, by `adm_first`, consumed
///   with no expiry (a kind outside the flow, which no path shows);
/// - `op_b1`, `op_b2`: `ten_b`'s, by `adm_trust_b`.
pub(crate) const OPS: [Op; 8] = [
    Op {
        id: "op_i1",
        tenant: None,
        actor: "adm_first",
        kind: "instance_security_policy_update",
    },
    Op {
        id: "op_ix",
        tenant: None,
        actor: "adm_first",
        kind: "trust_source_create",
    },
    Op {
        id: "op_a1",
        tenant: Some("ten_a"),
        actor: "adm_trust_a",
        kind: "trust_source_create",
    },
    Op {
        id: "op_a2",
        tenant: Some("ten_a"),
        actor: "adm_second_a",
        kind: "trust_keyset_version_create",
    },
    Op {
        id: "op_c1",
        tenant: Some("ten_a"),
        actor: "adm_trust_a",
        kind: "trust_source_update",
    },
    Op {
        id: "op_a9",
        tenant: Some("ten_a"),
        actor: "adm_first",
        kind: "approve",
    },
    Op {
        id: "op_b1",
        tenant: Some("ten_b"),
        actor: "adm_trust_b",
        kind: "trust_source_create",
    },
    Op {
        id: "op_b2",
        tenant: Some("ten_b"),
        actor: "adm_trust_b",
        kind: "trust_keyset_version_create",
    },
];

fn op(id: &str) -> &'static Op {
    OPS.iter()
        .chain(&OPERATOR_OPS)
        .find(|op| op.id == id)
        .unwrap_or_else(|| panic!("no operation {id}"))
}

/// The marker in the plan of every operation of `tenant` (`None`: the
/// instance).
fn plan_marker(tenant: Option<&str>) -> String {
    match tenant {
        Some(tenant) => format!("plan-of-{tenant}-only"),
        None => "plan-of-the-instance-only".to_owned(),
    }
}

/// The plan of `op`: its requester's credential and its tenant's marker;
/// for an operator kind ([`OPERATOR_OPS`]), the operator kinds' marker,
/// a public key and the tenant of the binding it names, if any
/// ([`operator_plan_tenant`]).
fn plan(op: &Op) -> JsonObject {
    let plan = if op.kind.starts_with("operator_") {
        json!({
            "requester_credential_id": op.actor.replace("adm_", "crd_"),
            "note": OPERATOR_PLAN_MARKER,
            "public_key_der": base64url(&spki(OPERATOR_PLAN_KEY)),
            "tenant_id": operator_plan_tenant(op.id),
        })
    } else {
        json!({
            "requester_credential_id": op.actor.replace("adm_", "crd_"),
            "note": plan_marker(op.tenant),
        })
    };
    let Value::Object(plan) = plan else {
        unreachable!()
    };
    plan
}

/// What of `tenant` may not show to anyone outside it: its ID, its name
/// and namespace, its flow operations' IDs, its readers' operator and
/// credential IDs, and its plans' marker. None is a substring of the other tenant's.
fn traces_of(tenant: &str) -> Vec<String> {
    let mut traces = vec![
        tenant.to_owned(),
        format!("Tenant {tenant}"),
        tenant.replace("ten_", "ns_"),
        plan_marker(Some(tenant)),
    ];
    for op in OPS
        .iter()
        .filter(|op| op.tenant == Some(tenant) && op.kind != "approve")
    {
        traces.push(op.id.to_owned());
        traces.push(op.actor.to_owned());
        traces.push(op.actor.replace("adm_", "crd_"));
    }
    match tenant {
        "ten_a" => traces.extend(["adm_aud_a".into(), "crd_aud_a".into()]),
        "ten_b" => traces.extend(["adm_aud_b".into(), "crd_aud_b".into()]),
        other => panic!("no tenant {other}"),
    }
    traces
}

/// `answer`'s bytes hold no trace of `tenant` ([`traces_of`]).
#[track_caller]
fn assert_no_trace_of(answer: &Answer, tenant: &str, what: &str) {
    let body = String::from_utf8(answer.body.to_vec()).unwrap();
    for trace in traces_of(tenant) {
        assert!(
            !body.contains(&trace),
            "{what}: the body shows {trace:?} of {tenant}: {body}"
        );
    }
    for value in answer.headers.values() {
        let value = value.to_str().unwrap();
        for trace in traces_of(tenant) {
            assert!(!value.contains(&trace), "{what}: a header shows {trace:?}");
        }
    }
}

/// One test's database and router.
pub(super) struct Fixture {
    db: TestDb,
    pub(super) pool: PgPool,
    pub(super) router: Router,
    /// The catalogue's `Cache-Control`, for the 200s.
    cache_control: String,
}

impl Fixture {
    /// `GET uri` with the verified peer of `seed`.
    pub(super) async fn get(&self, seed: u8, uri: &str) -> Answer {
        get_with(&self.router, Some(&key(seed)), uri, &[]).await
    }

    /// `method uri` with `body` and `Content-Type: application/json`, with
    /// the verified peer `peer` when given (the fake acceptor's).
    pub(super) async fn send(
        &self,
        peer: Option<&str>,
        method: &Method,
        uri: &str,
        body: &str,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        if let Some(peer) = peer {
            request = with_admin_peer(request, peer);
        }
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        Answer {
            status,
            headers,
            body,
        }
    }

    /// The `request_digest` the reads return for each of `rows`, read by
    /// the instance `security_admin` on the row's own path.
    async fn digests(&self, rows: &[&Op]) -> BTreeMap<&'static str, String> {
        let mut digests = BTreeMap::new();
        for row in rows {
            let uri = match row.tenant {
                Some(tenant) => op_uri(tenant, row.id),
                None => instance_op_uri(row.id),
            };
            let json = self.assert_ok(&self.get(SEC, &uri).await, &uri);
            let digest = json["request_digest"].as_str().unwrap().to_owned();
            digests.insert(row.id, digest);
        }
        digests
    }

    /// The outcome of the operation at `uri` (a single read's) as the
    /// instance `security_admin` reads it; the single read returns an
    /// operation in any state.
    async fn outcome(&self, uri: &str) -> String {
        let json = self.assert_ok(&self.get(SEC, uri).await, uri);
        json["outcome"].as_str().unwrap().to_owned()
    }

    /// `answer` is a 200 JSON body with the catalogue's `Cache-Control`.
    #[track_caller]
    pub(super) fn assert_ok(&self, answer: &Answer, what: &str) -> Value {
        assert_eq!(answer.status, StatusCode::OK, "{what}: {:?}", answer.body);
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        answer.json()
    }

    /// The reader `seed` reads the operation `id` at `uri`: 200, the
    /// operation's own ID, tenant, requester, kind and plan.
    async fn assert_reads(&self, seed: u8, uri: &str, id: &str, what: &str) -> Answer {
        let answer = self.get(seed, uri).await;
        let json = self.assert_ok(&answer, &format!("{what}: GET {uri}"));
        assert_operation(&json, id, &format!("{what}: GET {uri}"));
        answer
    }

    /// The reader `seed` lists `uri`: 200, exactly the operations `ids`,
    /// in that order, and the cursor `next`.
    async fn assert_lists(
        &self,
        seed: u8,
        uri: &str,
        ids: &[&str],
        next: Option<&str>,
        what: &str,
    ) -> Answer {
        let answer = self.get(seed, uri).await;
        let what = format!("{what}: GET {uri}");
        let json = self.assert_ok(&answer, &what);
        let operations = json["operations"].as_array().expect("operations");
        let listed: Vec<&str> = operations
            .iter()
            .map(|operation| operation["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, ids, "{what}");
        for operation in operations {
            assert_operation(operation, operation["id"].as_str().unwrap(), &what);
        }
        assert_eq!(json["next"], json!(next), "{what}: next");
        answer
    }

    pub(super) async fn drop(self) {
        self.db.drop([self.pool]).await;
    }
}

/// `json` is the seeded operation `id`, with its own tenant, requester,
/// kind and plan.
#[track_caller]
pub(crate) fn assert_operation(json: &Value, id: &str, what: &str) {
    let op = op(id);
    assert_eq!(json["id"], op.id, "{what}");
    assert_eq!(
        json.get("tenant_id"),
        Some(&json!(op.tenant)),
        "{what}: tenant_id is present"
    );
    assert_eq!(json["actor_id"], op.actor, "{what}");
    assert_eq!(json["kind"], op.kind, "{what}");
    assert_eq!(json["outcome"], "pending", "{what}");
    let shown: Value = serde_json::from_str(json["plan"].as_str().unwrap()).unwrap();
    assert_eq!(shown, Value::Object(plan(op)), "{what}: plan");
}

/// One operator `adm_<name>`: an enabled identity, the enabled credential
/// `crd_<name>` of `key(seed)`, and an enabled binding `rb_<name>` of
/// `role` in `tenant` (`None`: the instance).
async fn operator(pool: &PgPool, name: &str, seed: u8, role: AdminRole, tenant: Option<&str>) {
    let admin_id = format!("adm_{name}");
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin_id.clone(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{name}"),
            admin_id: admin_id.clone(),
            public_identity: key(seed),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{name}"),
            admin_id,
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// Writes `op`, after its `administrative_operation.create` event, in one
/// transaction ([`seed_operation`]): pending until a day after bootstrap,
/// or, for an `approve`, an approval of `op_a1` with no expiry and a
/// placeholder digest.
pub(crate) async fn seed_op(pool: &PgPool, op: &Op) {
    seed_operation(
        pool,
        &SeededOperation {
            id: op.id,
            tenant: op.tenant,
            actor: op.actor,
            kind: op.kind,
            plan: plan(op),
            approves: (op.kind == "approve").then_some("op_a1"),
        },
    )
    .await;
}

/// The instance ID [`fixture`] bootstraps.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a49e1";

/// The instance bootstrapped with `adm_first` ([`SEC`]); tenants `ten_a`
/// and `ten_b`; the tenant operators of the seed constants; and [`OPS`].
pub(super) async fn fixture() -> Fixture {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: &key(SEC),
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x49; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: tenant.replace("ten_", "ns_"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let trust = AdminRole::TrustAdmin;
    let auditor = AdminRole::Auditor;
    for (name, seed, role, tenant) in [
        ("trust_a", TRUST_A, trust, "ten_a"),
        ("second_a", SECOND_A, trust, "ten_a"),
        ("aud_a", AUD_A, auditor, "ten_a"),
        ("trust_b", TRUST_B, trust, "ten_b"),
        ("aud_b", AUD_B, auditor, "ten_b"),
    ] {
        operator(&pool, name, seed, role, Some(tenant)).await;
    }
    for op in &OPS {
        seed_op(&pool, op).await;
    }
    let router = admin_router(AdminState::new(pool.clone(), Arc::new(FixedClock)));
    let cache_control = wire_error("not_found").cache_control;
    Fixture {
        db,
        pool,
        router,
        cache_control,
    }
}

/// A tenant reader: who, its key's seed, its tenant, the other tenant, and
/// the open operations of its tenant it reads, by ID byte-wise.
struct Reader {
    who: &'static str,
    seed: u8,
    tenant: &'static str,
    other: &'static str,
    reads: &'static [&'static str],
}

/// Every tenant reader of the fixture.
const READERS: [Reader; 5] = [
    Reader {
        who: "ten_a's trust_admin",
        seed: TRUST_A,
        tenant: "ten_a",
        other: "ten_b",
        reads: &["op_a1", "op_c1"],
    },
    Reader {
        who: "ten_a's second trust_admin",
        seed: SECOND_A,
        tenant: "ten_a",
        other: "ten_b",
        reads: &["op_a2"],
    },
    Reader {
        who: "ten_a's auditor",
        seed: AUD_A,
        tenant: "ten_a",
        other: "ten_b",
        reads: &["op_a1", "op_a2", "op_c1"],
    },
    Reader {
        who: "ten_b's trust_admin",
        seed: TRUST_B,
        tenant: "ten_b",
        other: "ten_a",
        reads: &["op_b1", "op_b2"],
    },
    Reader {
        who: "ten_b's auditor",
        seed: AUD_B,
        tenant: "ten_b",
        other: "ten_a",
        reads: &["op_b1", "op_b2"],
    },
];

/// The open operations of `tenant`'s path that a reader of every
/// operation there reads, by ID byte-wise.
fn all_of(tenant: &str) -> &'static [&'static str] {
    match tenant {
        "ten_a" => &["op_a1", "op_a2", "op_c1"],
        "ten_b" => &["op_b1", "op_b2"],
        other => panic!("no tenant {other}"),
    }
}

// ---------------------------------------------------------------------------
// The tests

/// Every reader reads, single and listed, exactly the operations the read
/// rules give it on its tenant's path, each with its own ID, tenant,
/// requester, kind and plan; the instance `security_admin` reads every
/// open operation of both tenants' paths and the instance's toggle.
#[tokio::test]
async fn a49_pos_each_reader_reads_its_own_tenants_operations() {
    let fixture = fixture().await;
    for reader in &READERS {
        fixture
            .assert_lists(
                reader.seed,
                &list_uri(reader.tenant, ""),
                reader.reads,
                None,
                reader.who,
            )
            .await;
        for id in reader.reads {
            fixture
                .assert_reads(reader.seed, &op_uri(reader.tenant, id), id, reader.who)
                .await;
        }
    }
    for tenant in ["ten_a", "ten_b"] {
        let who = "the instance security_admin";
        fixture
            .assert_lists(SEC, &list_uri(tenant, ""), all_of(tenant), None, who)
            .await;
        for id in all_of(tenant) {
            fixture
                .assert_reads(SEC, &op_uri(tenant, id), id, who)
                .await;
        }
    }
    fixture
        .assert_reads(SEC, &instance_op_uri("op_i1"), "op_i1", "the admin")
        .await;
    fixture
        .assert_lists(SEC, "/admin/v1/operations", &["op_i1"], None, "the admin")
        .await;
    fixture.drop().await;
}

/// A tenant's reader on the other tenant's path gets one 403 `forbidden`,
/// the very answer it gets on a tenant that does not exist: for the list
/// (with and without a query) and the single read of the other tenant's
/// real operations, of its own and of a missing one; and on unknown,
/// case-variant, padded and near-miss tenant IDs of both tenants. The
/// controls: each reads its own path, and the instance `security_admin`
/// reads the other tenant's path.
#[tokio::test]
async fn a49_neg_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist() {
    let fixture = fixture().await;
    let forbidden = wire_error("forbidden");
    // Tenant IDs no row has: unknown ones, and case variants, padded and
    // near-miss forms of both tenants' IDs (percent-encoded in the path;
    // `%D0%B0` is the Cyrillic `а`, `%00` a NUL no stored ID can hold).
    let not_tenants = [
        "ten_zzz",
        "ten_c",
        "ten_",
        "TEN_B",
        "Ten_b",
        "ten_B",
        "ten_b%20",
        "%20ten_b",
        "ten_b%09",
        "ten_bb",
        "ten_b%00",
        "TEN_A",
        "ten_A",
        "ten_a%20",
        "%20ten_a",
        "ten_%D0%B0",
    ];
    let mut first: Option<Answer> = None;
    for reader in &READERS {
        let what = |uri: &str| format!("{} GET {uri}", reader.who);
        // The reference: an unknown tenant's list.
        let reference_uri = list_uri("ten_zzz", "");
        let reference = fixture.get(reader.seed, &reference_uri).await;
        assert_wire_error(&reference, &forbidden, &what(&reference_uri));
        // One 403 for every reader, too: it names no reader.
        let first = first.get_or_insert_with(|| reference.clone());
        assert_eq!(&reference, first, "{}: not the same 403", reader.who);

        let mut tenants = vec![reader.other];
        tenants.extend(not_tenants);
        // The other tenant's operations, the reader's own, the instance's
        // and a missing one.
        let mut ids = all_of(reader.other).to_vec();
        ids.extend(all_of(reader.tenant));
        ids.extend(["op_i1", "op_missing"]);
        let mut probed = 0;
        for tenant in tenants {
            let mut uris = vec![
                list_uri(tenant, ""),
                list_uri(tenant, "limit=1"),
                list_uri(tenant, "limit=500&after=op_a"),
            ];
            uris.extend(ids.iter().map(|id| op_uri(tenant, id)));
            for uri in uris {
                let answer = fixture.get(reader.seed, &uri).await;
                assert_wire_error(&answer, &forbidden, &what(&uri));
                assert_eq!(
                    answer,
                    reference,
                    "{}: not the 403 of no tenant",
                    what(&uri)
                );
                probed += 1;
            }
        }
        assert!(probed > 100, "{probed}");

        // The controls: the reader reads its own path; the instance
        // `security_admin` reads the other tenant's.
        fixture
            .assert_lists(
                reader.seed,
                &list_uri(reader.tenant, ""),
                reader.reads,
                None,
                reader.who,
            )
            .await;
        fixture
            .assert_reads(
                reader.seed,
                &op_uri(reader.tenant, reader.reads[0]),
                reader.reads[0],
                reader.who,
            )
            .await;
        fixture
            .assert_lists(
                SEC,
                &list_uri(reader.other, ""),
                all_of(reader.other),
                None,
                "the instance security_admin",
            )
            .await;
        for id in all_of(reader.other) {
            fixture
                .assert_reads(SEC, &op_uri(reader.other, id), id, "the admin")
                .await;
        }
    }
    fixture.drop().await;
}

/// On a path the caller reads, an operation outside it is the 404
/// `not_found` of a missing ID, byte for byte: the other tenant's
/// operations, the instance's toggle, an instance row of a tenant kind, an
/// `approve` row (of `ten_a`), and case, padded and near-miss variants of
/// the other tenant's and of the caller's own IDs; for every tenant
/// reader on its own path and the instance `security_admin` on each
/// tenant's path and the instance path. The controls: the same reader
/// reads its own operation on that path, and the other tenant's readers
/// read theirs on their own path.
#[tokio::test]
async fn a49_neg_other_tenants_operation_on_own_path_is_the_404_of_a_missing_one() {
    let fixture = fixture().await;
    let not_found = wire_error("not_found");
    // (who, seed, tenant (None: the instance path), an ID it reads there)
    let mut probes: Vec<(&str, u8, Option<&str>, &str)> = READERS
        .iter()
        .map(|reader| {
            (
                reader.who,
                reader.seed,
                Some(reader.tenant),
                reader.reads[0],
            )
        })
        .collect();
    let admin = "the instance security_admin";
    for tenant in ["ten_a", "ten_b"] {
        probes.push((admin, SEC, Some(tenant), all_of(tenant)[0]));
    }
    probes.push((admin, SEC, None, "op_i1"));

    for (who, seed, tenant, own) in probes {
        let uri_of = |id: &str| match tenant {
            Some(tenant) => op_uri(tenant, id),
            None => instance_op_uri(id),
        };
        let reference_uri = uri_of("op_missing");
        let reference = fixture.get(seed, &reference_uri).await;
        assert_wire_error(
            &reference,
            &not_found,
            &format!("{who} GET {reference_uri}"),
        );
        for id in foreign_ids(tenant, own) {
            let uri = uri_of(&id);
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(seed, &uri).await;
            assert_wire_error(&answer, &not_found, &what);
            assert_eq!(answer, reference, "{what}: not the 404 of a missing ID");
        }
        // The control: the same reader reads its own operation here.
        fixture.assert_reads(seed, &uri_of(own), own, who).await;
    }
    // The controls of the other side: each foreign tenant operation is
    // read on its own path by its tenant's readers.
    for reader in &READERS {
        for id in reader.reads {
            fixture
                .assert_reads(reader.seed, &op_uri(reader.tenant, id), id, reader.who)
                .await;
        }
    }
    fixture.drop().await;
}

/// The IDs that are not operations of `path` (`None`: the instance path),
/// though rows or near-misses of rows exist: the operations of every other
/// path, an instance row of a tenant kind, the `approve` row of `ten_a`,
/// case, padded, NUL-suffixed, extended and truncated variants of a foreign
/// operation's ID and of `own` (an ID the caller reads on `path`), and the
/// IDs of rows of other tables (tenants, operators, an audit event).
fn foreign_ids(path: Option<&str>, own: &str) -> Vec<String> {
    let mut ids: Vec<String> = OPS
        .iter()
        .filter(|op| op.tenant != path || op.id == "op_ix" || op.id == "op_a9")
        .map(|op| op.id.to_owned())
        .collect();
    let foreign = match path {
        Some("ten_a") => "op_b1",
        _ => "op_a1",
    };
    for id in [foreign, own] {
        ids.extend([
            id.to_uppercase(),
            format!("{}{}", id[..1].to_uppercase(), &id[1..]),
            format!("{id}%20"),
            format!("%20{id}"),
            format!("{id}%00"),
            format!("{id}x"),
            id[..id.len() - 1].to_owned(),
        ]);
    }
    ids.extend(["ten_a", "ten_b", "adm_trust_a", "adm_trust_b", "evt_op_b1"].map(String::from));
    ids.sort();
    ids.dedup();
    ids
}

/// Of `ten_a`'s two `trust_admin`s, neither reads nor lists the other's
/// operation: the single read is the 404 of a missing ID, and the list
/// leaves it out. `ten_a`'s `auditor` and the instance `security_admin`
/// read and list both, and each `trust_admin` reads its own: the controls.
#[tokio::test]
async fn a49_neg_another_trust_admins_operation_is_the_404_of_a_missing_one() {
    let fixture = fixture().await;
    let not_found = wire_error("not_found");
    for (who, seed, own, others) in [
        (
            "ten_a's trust_admin",
            TRUST_A,
            &["op_a1", "op_c1"][..],
            &["op_a2"][..],
        ),
        (
            "ten_a's second trust_admin",
            SECOND_A,
            &["op_a2"][..],
            &["op_a1", "op_c1"][..],
        ),
    ] {
        let reference = fixture.get(seed, &op_uri("ten_a", "op_missing")).await;
        assert_wire_error(&reference, &not_found, who);
        for id in others {
            let uri = op_uri("ten_a", id);
            let answer = fixture.get(seed, &uri).await;
            assert_wire_error(&answer, &not_found, &format!("{who} GET {uri}"));
            assert_eq!(
                answer, reference,
                "{who} GET {uri}: not the 404 of a missing ID"
            );
        }
        let list = fixture
            .assert_lists(seed, &list_uri("ten_a", ""), own, None, who)
            .await;
        let body = String::from_utf8(list.body.to_vec()).unwrap();
        for id in others {
            assert!(!body.contains(id), "{who}: the list shows {id}: {body}");
        }
        for id in own {
            fixture
                .assert_reads(seed, &op_uri("ten_a", id), id, who)
                .await;
        }
    }
    for (who, seed) in [
        ("ten_a's auditor", AUD_A),
        ("the instance security_admin", SEC),
    ] {
        fixture
            .assert_lists(seed, &list_uri("ten_a", ""), all_of("ten_a"), None, who)
            .await;
        for id in all_of("ten_a") {
            fixture
                .assert_reads(seed, &op_uri("ten_a", id), id, who)
                .await;
        }
    }
    fixture.drop().await;
}

/// The lists of each tenant's readers, whole and paged one at a time, hold
/// only their own tenant's operations, and no byte of them shows the other
/// tenant ([`traces_of`]). The other tenant's cursor, taken from its own
/// list, is accepted as any ID is: the page after it is the page after a
/// missing ID at the same place, so it tells nothing of the other tenant.
#[tokio::test]
async fn a49_neg_own_list_shows_nothing_of_the_other_tenant() {
    let fixture = fixture().await;
    for reader in &READERS {
        let whole = fixture
            .assert_lists(
                reader.seed,
                &list_uri(reader.tenant, ""),
                reader.reads,
                None,
                reader.who,
            )
            .await;
        assert_no_trace_of(&whole, reader.other, reader.who);
        // Paged one at a time: every page is the reader's own next
        // operation, and every cursor its own ID.
        let mut after: Option<&str> = None;
        for (index, id) in reader.reads.iter().enumerate() {
            let query = match after {
                Some(after) => format!("limit=1&after={after}"),
                None => "limit=1".to_owned(),
            };
            let page = fixture
                .assert_lists(
                    reader.seed,
                    &list_uri(reader.tenant, &query),
                    &[*id],
                    (index + 1 < reader.reads.len()).then_some(*id),
                    &format!("{} page {index}", reader.who),
                )
                .await;
            assert_no_trace_of(&page, reader.other, reader.who);
            after = Some(id);
        }
        let last = fixture
            .assert_lists(
                reader.seed,
                &list_uri(reader.tenant, &format!("limit=1&after={}", after.unwrap())),
                &[],
                None,
                &format!("{} past the last page", reader.who),
            )
            .await;
        assert_no_trace_of(&last, reader.other, reader.who);
    }

    // `ten_b`'s cursor: its trust_admin's first page of one ends at
    // `op_b1`.
    fixture
        .assert_lists(
            TRUST_B,
            &list_uri("ten_b", "limit=1"),
            &["op_b1"],
            Some("op_b1"),
            "ten_b's trust_admin",
        )
        .await;
    // On `ten_a`'s path, the page after `ten_b`'s cursor (and after its
    // other ID) is the page after a missing ID between `op_b1` and
    // `op_c1`, byte for byte, for every reader of `ten_a`'s path.
    for (who, seed, after_b) in [
        ("ten_a's trust_admin", TRUST_A, &["op_c1"][..]),
        ("ten_a's second trust_admin", SECOND_A, &[][..]),
        ("ten_a's auditor", AUD_A, &["op_c1"][..]),
        ("the instance security_admin", SEC, &["op_c1"][..]),
    ] {
        let reference = fixture
            .assert_lists(seed, &list_uri("ten_a", "after=op_b9"), after_b, None, who)
            .await;
        for cursor in ["op_b1", "op_b2"] {
            let uri = list_uri("ten_a", &format!("after={cursor}"));
            let answer = fixture.get(seed, &uri).await;
            assert_eq!(answer, reference, "{who} GET {uri}");
            assert_no_trace_of(&answer, "ten_b", who);
        }
    }
    // The control: on `ten_b`'s own path the cursor pages on to `op_b2`.
    fixture
        .assert_lists(
            TRUST_B,
            &list_uri("ten_b", "after=op_b1"),
            &["op_b2"],
            None,
            "ten_b's trust_admin",
        )
        .await;
    // And `ten_a`'s cursors on `ten_b`'s path are the page after a missing
    // ID before every `op_b`: the whole list.
    let whole = fixture
        .assert_lists(
            TRUST_B,
            &list_uri("ten_b", ""),
            &["op_b1", "op_b2"],
            None,
            "ten_b's trust_admin",
        )
        .await;
    for cursor in ["op_a1", "op_a2", "op_a0"] {
        let uri = list_uri("ten_b", &format!("after={cursor}"));
        let answer = fixture.get(TRUST_B, &uri).await;
        assert_eq!(answer, whole, "ten_b's trust_admin GET {uri}");
        assert_no_trace_of(&answer, "ten_a", "ten_b's trust_admin");
    }
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The write routes

/// A key no credential has: a verified peer that authenticates no one.
pub(super) const UNENROLLED: u8 = 0x4f;

/// 32 zero bytes in unpadded base64url: the approve echo of an ID that no
/// readable row has.
const ZERO_DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The two rows the cross-tenant write test seeds besides [`OPS`] (the read
/// tests' views stay [`OPS`]'s): an operation of each tenant whose
/// requester is the *other* tenant's `trust_admin`, a row the schema
/// allows (as `op_a9`, a `ten_a` row by the instance's operator, shows), as
/// a requester who once held a binding in that tenant would leave. On its
/// own tenant's path the caller of a cancel is that requester, so only the
/// path's tenant check refuses it first (the 403 `forbidden`); without that
/// check the kind's own scope check (`revoke_steps` compares the kind's
/// tenant with the path's) would still refuse it, as the 409
/// `not_approvable`.
const CROSS: [Op; 2] = [
    Op {
        id: "op_xa",
        tenant: Some("ten_a"),
        actor: "adm_trust_b",
        kind: "trust_source_create",
    },
    Op {
        id: "op_xb",
        tenant: Some("ten_b"),
        actor: "adm_trust_a",
        kind: "trust_source_create",
    },
];

/// The rows of [`OPS`] a path's reads show: every one but the `approve`
/// row and the instance row of a tenant kind.
fn readable_ops() -> Vec<&'static Op> {
    OPS.iter()
        .filter(|op| op.kind != "approve" && op.id != "op_ix")
        .collect()
}

/// The write route `route` with `tenant` and `operation` filled in (the
/// toggle's has neither).
pub(crate) fn write_uri(route: &str, tenant: &str, operation: &str) -> String {
    route
        .replace("{tenant}", tenant)
        .replace("{operation}", operation)
}

/// The write routes these tests probe: the operation routes (every entry of
/// `ADMIN_WRITE_ROUTES` that names `{operation}`) and the toggle's `PATCH`
/// ([`INSTANCE_SECURITY_POLICY`]). The router's other write routes (the
/// keyset version routes `POST .../keysets/{keyset}/versions` and
/// `PATCH .../versions/{version}`) name no operation, and [`write_uri`] and
/// [`write_body`] do not know them: the keyset tests below probe them with
/// helpers of their own ([`keyset_writes`]).
fn operation_write_routes() -> Vec<(Method, &'static str)> {
    ADMIN_WRITE_ROUTES
        .iter()
        .filter(|(_, route)| route.contains("{operation}") || *route == INSTANCE_SECURITY_POLICY)
        .cloned()
        .collect()
}

/// A well-formed body for `route`: an approve's echo of `digest` at
/// revision 1 (every seeded row's), exactly `{}` for a cancel or a reject,
/// and the toggle's widening request, which needs no acknowledgement.
pub(crate) fn write_body(route: &str, digest: &str) -> String {
    if route.ends_with("/approve") {
        json!({"request_digest": digest, "expected_revision": 1}).to_string()
    } else if route.ends_with("/cancel") || route.ends_with("/reject") {
        "{}".to_owned()
    } else {
        assert_eq!(
            route, INSTANCE_SECURITY_POLICY,
            "a write route with no body here"
        );
        json!({"widening_second_approver": true, "expected_revision": 1}).to_string()
    }
}

/// The IDs that are no operation of `path` (`None`: the instance path) for
/// an approve, cancel or reject: [`foreign_ids`], less its NUL-suffixed
/// variants, which a write refuses from the request's bytes alone (400,
/// `no_nul` in `admin_http`), and less the rows of `path` itself (the
/// `approve` row on `ten_a`'s, the instance row of a tenant kind on the
/// instance path), whose refusals by kind or self-approval are no part of
/// this property; plus the [`CROSS`] rows of the other paths.
fn foreign_write_ids(path: Option<&str>, own: &str) -> Vec<String> {
    let mut ids: Vec<String> = foreign_ids(path, own)
        .into_iter()
        .filter(|id| !id.ends_with("%00"))
        .filter(|id| !OPS.iter().any(|op| op.id == id && op.tenant == path))
        .collect();
    ids.extend(
        CROSS
            .iter()
            .filter(|op| op.tenant != path)
            .map(|op| op.id.to_owned()),
    );
    ids
}

/// The keyset and keyset version writes this module probes.
const KEYSET_WRITE_ROUTES: [(Method, &str); 4] = [
    (Method::POST, KEYSETS_ROUTE),
    (Method::PATCH, KEYSET_ROUTE),
    (Method::POST, KEYSET_VERSIONS),
    (Method::PATCH, KEYSET_VERSION),
];

/// The trust source writes this module probes.
const SOURCE_WRITE_ROUTES: [(Method, &str); 2] =
    [(Method::POST, TRUST_SOURCES), (Method::PATCH, TRUST_SOURCE)];

/// The write routes this module probes, as (method, path pattern) pairs: a
/// route served with another method on one of these paths is not among
/// them.
pub(super) fn probed_write_routes() -> Vec<(Method, &'static str)> {
    let mut routes = operation_write_routes();
    routes.extend(operator_write_routes());
    routes.extend(KEYSET_WRITE_ROUTES);
    routes.extend(SOURCE_WRITE_ROUTES);
    routes
}

/// Whether `uri` is a URI of the path pattern `route`.
fn is_of(route: &str, uri: &str) -> bool {
    route.split('/').count() == uri.split('/').count()
        && route
            .split('/')
            .zip(uri.split('/'))
            .all(|(pattern, segment)| pattern.starts_with('{') || pattern == segment)
}

/// The requests `writes` are of exactly the routes `declared`: each of one,
/// and each route has one.
fn assert_sends(declared: &[(Method, &str)], writes: &[(Method, String, String)]) {
    let of = |method: &Method, route: &str, write: &(Method, String, String)| {
        write.0 == *method && is_of(route, &write.1)
    };
    for write in writes {
        assert!(
            declared
                .iter()
                .any(|(method, route)| of(method, route, write)),
            "{} {}: of no declared route",
            write.0,
            write.1
        );
    }
    for (method, route) in declared {
        assert!(
            writes.iter().any(|write| of(method, route, write)),
            "{method} {route}: declared probed, never sent"
        );
    }
}

/// The write version of
/// `a49_neg_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist`:
/// a `trust_admin` that writes on the other tenant's path (cancel, approve
/// and reject, naming the other tenant's operation, its own, the
/// instance's or a missing one) gets the 403 `forbidden` of a tenant that
/// does not exist, byte for byte: the answer of the same write on
/// `ten_zzz` and on the unknown-tenant forms. The whole database is as it
/// was, and no answer holds a trace of the other tenant.
#[tokio::test]
async fn a49_neg_a_write_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist() {
    let fixture = fixture().await;
    let forbidden = wire_error("forbidden");
    let before = ledger(&fixture.pool).await;
    let digests = fixture.digests(&readable_ops()).await;
    let mut probed = 0;
    for (who, seed, other, ids) in [
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_b",
            ["op_b1", "op_a1", "op_i1", "op_missing"],
        ),
        (
            "ten_b's trust_admin",
            TRUST_B,
            "ten_a",
            ["op_a1", "op_b1", "op_i1", "op_missing"],
        ),
    ] {
        for action in ["cancel", "approve", "reject"] {
            let uri_of = |tenant: &str, id: &str| format!("{}/{action}", op_uri(tenant, id));
            let body_of = |id: &str| {
                let digest = digests.get(id).map_or(ZERO_DIGEST, String::as_str);
                write_body(&format!("/{action}"), digest)
            };
            let reference_uri = uri_of("ten_zzz", "op_missing");
            let reference = fixture
                .send(
                    Some(&key(seed)),
                    &Method::POST,
                    &reference_uri,
                    &body_of("op_missing"),
                )
                .await;
            assert_wire_error(
                &reference,
                &forbidden,
                &format!("{who} POST {reference_uri}"),
            );
            for tenant in [other, "ten_zzz", "TEN_B", "Ten_a", "ten_b%20", "ten_%D0%B0"] {
                for id in ids {
                    let uri = uri_of(tenant, id);
                    let what = format!("{who} POST {uri}");
                    let answer = fixture
                        .send(Some(&key(seed)), &Method::POST, &uri, &body_of(id))
                        .await;
                    assert_wire_error(&answer, &forbidden, &what);
                    assert_eq!(
                        answer, reference,
                        "{what}: not the 403 of an unknown tenant"
                    );
                    assert_no_trace_of(&answer, other, &what);
                    probed += 1;
                }
            }
        }
    }
    assert!(probed > 100, "{probed}");
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a write on the other tenant's path", &before, &after);
    fixture.drop().await;
}

/// Without a usable peer, every write route of the router
/// (`ADMIN_WRITE_ROUTES`: approve, cancel and reject on the instance path
/// and on a tenant's, and the toggle's `PATCH`) is one 401
/// `unauthenticated`, byte for byte the 401 of a read without a peer,
/// whatever the path names: `ten_a`, `ten_b` or a tenant that does not
/// exist, either tenant's operation, the instance's or a missing one. So
/// for no peer with a well-formed body and with `[]` (the peer is checked
/// before the body is read), and for a verified peer whose key names no
/// credential, with a well-formed body (`admin_http`, "401 versus 403":
/// the two 401s are the same bytes). None of them writes anything. The
/// control: `ten_a`'s `trust_admin`, a usable credential, sending the same
/// requests gets the 403 or 404 of its authority, not the 401, and writes
/// nothing either.
#[tokio::test]
async fn a49_neg_a_write_without_a_usable_peer_is_one_401_whatever_it_names() {
    let fixture = fixture().await;
    let unauthenticated = wire_error("unauthenticated");
    let digests = fixture.digests(&readable_ops()).await;
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    let mut probed = 0;
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        for id in ["op_a1", "op_b1", "op_i1", "op_missing"] {
            let digest = digests.get(id).map_or(ZERO_DIGEST, String::as_str);
            for (method, route) in &operation_write_routes() {
                let uri = write_uri(route, tenant, id);
                let body = write_body(route, digest);
                for (who, peer, body) in [
                    ("no peer", None, body.as_str()),
                    ("no peer", None, "[]"),
                    (
                        "an unenrolled key",
                        Some(unenrolled.as_str()),
                        body.as_str(),
                    ),
                ] {
                    let what = format!("{method} {uri} {body} with {who}");
                    let answer = fixture.send(peer, method, &uri, body).await;
                    assert_wire_error(&answer, &unauthenticated, &what);
                    assert_eq!(answer, reference, "{what}: not the 401 of a read");
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, 3 * 4 * operation_write_routes().len() * 3);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a write without a usable peer", &before, &after);

    // The control: a usable credential is not 401 on any of the routes.
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    for (method, route) in &operation_write_routes() {
        for id in ["op_b1", "op_missing"] {
            let uri = write_uri(route, "ten_a", id);
            let body = write_body(route, ZERO_DIGEST);
            let answer = fixture.send(Some(&key(TRUST_A)), method, &uri, &body).await;
            // Its own path's cancel reads the operation (404 outside it);
            // every other route refuses its role before any read (403).
            let expected = if *route == TENANT_CANCEL {
                &not_found
            } else {
                &forbidden
            };
            let what = format!("ten_a's trust_admin {method} {uri}");
            assert_wire_error(&answer, expected, &what);
        }
    }
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the refused controls", &after, &controls);
    fixture.drop().await;
}

/// On a path the caller may act on, an approve, a cancel or a reject of an
/// operation outside that path is the answer to a missing operation, byte
/// for byte, and writes nothing: another tenant's operations (the
/// [`CROSS`] row whose requester is the caller included), the instance's,
/// an instance row of a tenant kind, case, padded and near-miss variants of
/// the other tenant's and the caller's own IDs, and IDs of other tables
/// ([`foreign_write_ids`]); an approve echoes the real digest of a row
/// the fixture reads, and the all-zero digest for any other (`op_ix`,
/// `op_a9`, a missing one). The answer is the 404 `not_found` where the caller's role is
/// checked and the operation then read: `ten_a`'s and `ten_b`'s
/// `trust_admin`'s cancel on its own tenant's path, and the instance
/// `security_admin`'s approve and reject on each tenant's path and its
/// approve, reject and cancel on the instance path. Where the role is
/// refused before any read (a `trust_admin`'s approve and reject, the
/// instance `security_admin`'s cancel on a tenant path) it is the same 403
/// `forbidden` for both. No answer holds a trace of the other tenant
/// ([`traces_of`]), and the whole database is as it was ([`ledger`]).
///
/// The former requester: the requester of a [`CROSS`] row, the other
/// tenant's `trust_admin`, cancels its own request on the row's own path
/// and gets the 403 of a caller with no binding there, the bytes of a
/// cancel of a missing operation, the row still `pending`, the database
/// unchanged.
///
/// The controls: each caller acts on its own operation on its own path
/// (the requester's cancel, another `security_admin`'s reject, the
/// instance requester's cancel: 200, read back as `cancelled` or
/// `rejected`), the [`CROSS`] rows are rejected on their own tenant's
/// path, and the rows no control revoked stay `pending`. An approve that
/// applies needs a real plan of its kind, which the fixture's plans are
/// not (the service tests, `service/tests/admin_http_writes.rs`, apply
/// one), so its control is only that the approve of a row on the row's own
/// path (`op_b1`, `op_a1`, `op_xb`) is not the 404: it reaches the row,
/// and refuses its plan with the 500 `server_error` of a plan that is not
/// its kind's, writing nothing (the database is compared again).
#[tokio::test]
async fn a49_neg_a_write_to_another_tenants_operation_is_the_answer_to_a_missing_one() {
    let fixture = fixture().await;
    for op in &CROSS {
        seed_op(&fixture.pool, op).await;
    }
    let mut rows = readable_ops();
    rows.extend(&CROSS);
    let digests = fixture.digests(&rows).await;
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let codes = [("forbidden", &forbidden), ("not_found", &not_found)];
    let expected = |code: &str| codes.iter().find(|(name, _)| *name == code).unwrap().1;
    // (who, seed, path (None: the instance path), an ID it reads there,
    // [(action, the code of a missing and of a foreign operation)])
    let trust_admin = [
        ("cancel", "not_found"),
        ("approve", "forbidden"),
        ("reject", "forbidden"),
    ];
    let security_admin = [
        ("approve", "not_found"),
        ("reject", "not_found"),
        ("cancel", "forbidden"),
    ];
    let probes = [
        (
            "ten_a's trust_admin",
            TRUST_A,
            Some("ten_a"),
            "op_a1",
            trust_admin,
        ),
        (
            "ten_b's trust_admin",
            TRUST_B,
            Some("ten_b"),
            "op_b1",
            trust_admin,
        ),
        (
            "the security_admin",
            SEC,
            Some("ten_a"),
            "op_a1",
            security_admin,
        ),
        (
            "the security_admin",
            SEC,
            Some("ten_b"),
            "op_b1",
            security_admin,
        ),
        (
            "the security_admin",
            SEC,
            None,
            "op_i1",
            [
                ("approve", "not_found"),
                ("reject", "not_found"),
                ("cancel", "not_found"),
            ],
        ),
    ];
    let before = ledger(&fixture.pool).await;
    let mut probed = 0;
    for (who, seed, path, own, actions) in probes {
        let others: &[&str] = match path {
            Some("ten_a") => &["ten_b"],
            Some(_) => &["ten_a"],
            None => &["ten_a", "ten_b"],
        };
        for (action, code) in actions {
            let uri_of = |id: &str| match path {
                Some(tenant) => format!("{}/{action}", op_uri(tenant, id)),
                None => format!("{}/{action}", instance_op_uri(id)),
            };
            let body_of = |id: &str| {
                let digest = digests.get(id).map_or(ZERO_DIGEST, String::as_str);
                write_body(&uri_of(id), digest)
            };
            let reference_uri = uri_of("op_missing");
            let reference = fixture
                .send(
                    Some(&key(seed)),
                    &Method::POST,
                    &reference_uri,
                    &body_of("op_missing"),
                )
                .await;
            let what = format!("{who} POST {reference_uri}");
            assert_wire_error(&reference, expected(code), &what);
            for id in foreign_write_ids(path, own) {
                let uri = uri_of(&id);
                let what = format!("{who} POST {uri}");
                let answer = fixture
                    .send(Some(&key(seed)), &Method::POST, &uri, &body_of(&id))
                    .await;
                assert_wire_error(&answer, expected(code), &what);
                assert_eq!(answer, reference, "{what}: not the answer to a missing ID");
                for other in others {
                    assert_no_trace_of(&answer, other, &what);
                }
                probed += 1;
            }
        }
    }
    assert!(probed > 300, "{probed}");
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a write to another tenant's operation", &before, &after);

    // The requester of a [`CROSS`] row is the other tenant's `trust_admin`,
    // as a requester who once held a binding here would be. On the row's
    // actual path it holds no current binding, so its cancel of its own
    // request is the answer to a cancel of a missing operation, and writes
    // nothing: the requester is not an authority, the binding is.
    for (seed, tenant, id) in [(TRUST_B, "ten_a", "op_xa"), (TRUST_A, "ten_b", "op_xb")] {
        let uri = format!("{}/cancel", op_uri(tenant, id));
        let missing_uri = format!("{}/cancel", op_uri(tenant, "op_missing"));
        let what = format!("the former requester POST {uri}");
        let reference = fixture
            .send(Some(&key(seed)), &Method::POST, &missing_uri, "{}")
            .await;
        assert_wire_error(&reference, &forbidden, &format!("{what}: reference"));
        let answer = fixture
            .send(Some(&key(seed)), &Method::POST, &uri, "{}")
            .await;
        assert_eq!(answer, reference, "{what}: not the answer to a missing ID");
        assert_eq!(
            fixture.outcome(&op_uri(tenant, id)).await,
            "pending",
            "{what}"
        );
    }
    let former = ledger(&fixture.pool).await;
    assert_unchanged("a former requester's cancel", &after, &former);

    // The approve on a row's own path reaches the row: not the 404, but the
    // 500 of a plan that is not its kind's, which writes nothing either.
    let server_error = wire_error("server_error");
    for (path, id) in [("ten_b", "op_b1"), ("ten_a", "op_a1"), ("ten_b", "op_xb")] {
        let uri = format!("{}/approve", op_uri(path, id));
        let answer = fixture
            .send(
                Some(&key(SEC)),
                &Method::POST,
                &uri,
                &write_body(&uri, &digests[id]),
            )
            .await;
        assert_wire_error(
            &answer,
            &server_error,
            &format!("the security_admin POST {uri}"),
        );
    }
    let approved = ledger(&fixture.pool).await;
    assert_unchanged("an approve that reaches its row", &former, &approved);

    // The controls: each caller revokes its own operations on its own path.
    let revoked = |id: &str, outcome: &str| json!({"id": id, "outcome": outcome});
    for (seed, tenant, id, action, outcome, other) in [
        (TRUST_A, "ten_a", "op_a1", "cancel", "cancelled", "ten_b"),
        (SEC, "ten_a", "op_a2", "reject", "rejected", "ten_b"),
        (SEC, "ten_a", "op_xa", "reject", "rejected", "ten_b"),
        (TRUST_B, "ten_b", "op_b1", "cancel", "cancelled", "ten_a"),
        (SEC, "ten_b", "op_xb", "reject", "rejected", "ten_a"),
    ] {
        let uri = format!("{}/{action}", op_uri(tenant, id));
        let answer = fixture
            .send(Some(&key(seed)), &Method::POST, &uri, "{}")
            .await;
        assert_eq!(
            fixture.assert_ok(&answer, &uri),
            revoked(id, outcome),
            "{uri}"
        );
        assert_no_trace_of(&answer, other, &uri);
        assert_eq!(fixture.outcome(&op_uri(tenant, id)).await, outcome, "{uri}");
    }
    // The instance operation's requester cancels it on the instance path.
    let uri = format!("{}/cancel", instance_op_uri("op_i1"));
    let answer = fixture
        .send(Some(&key(SEC)), &Method::POST, &uri, "{}")
        .await;
    assert_eq!(
        fixture.assert_ok(&answer, &uri),
        revoked("op_i1", "cancelled")
    );
    assert_eq!(
        fixture.outcome(&instance_op_uri("op_i1")).await,
        "cancelled",
        "{uri}"
    );
    // What no control revoked is still pending: `ten_a`'s `op_c1`, read by
    // its requester, and `ten_b`'s `op_b2`, read by its auditor.
    fixture
        .assert_reads(
            TRUST_A,
            &op_uri("ten_a", "op_c1"),
            "op_c1",
            "ten_a's trust_admin",
        )
        .await;
    fixture
        .assert_reads(AUD_B, &op_uri("ten_b", "op_b2"), "op_b2", "ten_b's auditor")
        .await;
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The keyset version routes

/// One keyset the keyset tests seed, with its one version.
struct Keyset {
    tenant: &'static str,
    id: &'static str,
    version: &'static str,
}

/// The keysets the keyset version tests seed besides the fixture
/// ([`seed_keysets`]; the other tests' views stay as they were): two in
/// each tenant, each with one enabled version at revision 1.
const KEYSETS: [Keyset; 4] = [
    Keyset {
        tenant: "ten_a",
        id: "ks_a1",
        version: "kv_a1",
    },
    Keyset {
        tenant: "ten_a",
        id: "ks_a2",
        version: "kv_a2",
    },
    Keyset {
        tenant: "ten_b",
        id: "ks_b1",
        version: "kv_b1",
    },
    Keyset {
        tenant: "ten_b",
        id: "ks_b2",
        version: "kv_b2",
    },
];

/// The keysets of [`KEYSETS`] in `tenant`.
fn keysets_of(tenant: &str) -> Vec<&'static Keyset> {
    KEYSETS
        .iter()
        .filter(|keyset| keyset.tenant == tenant)
        .collect()
}

// The RFC 7517 appendix A.1 P-256 key (A) and a second P-256 key (B), as
// `service/tests/admin_http_keysets.rs` has them.
const A_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const A_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";
const B_X: &str = "60KU-t7I0SkALarT8sfRB5iNa5QkWCUlbefzbW7OlQw";
const B_Y: &str = "AB530pP2cpYhadpS5FNwg9m8w4UgWFlJJkxIxFl_MPk";

/// A JWK set of the one P-256 key `x`, `y` as `kid`.
fn jwks(kid: &str, x: &str, y: &str) -> Value {
    json!({"keys": [{"kty": "EC", "kid": kid, "crv": "P-256", "x": x, "y": y}]})
}

/// Writes [`KEYSETS`] with `registry::test_support`'s unaudited writers:
/// each keyset enabled, and its version enabled, of the key A as the
/// version's ID, stored as the create stores it (the projection and
/// fingerprint of `jwk::validate_keyset`), from the bootstrap time with no
/// expiry. The A22 wire tests seed them too, in their own fixture's
/// `ten_a` and `ten_b`.
pub(super) async fn seed_keysets(pool: &PgPool) {
    for keyset in &KEYSETS {
        registry::test_support::create_trust_keyset(
            pool,
            &NewTrustKeyset {
                id: keyset.id.into(),
                tenant_id: keyset.tenant.into(),
                name: format!("keyset-{}", keyset.id),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        let keys = validate_keyset(&jwks(keyset.version, A_X, A_Y), &KNOWN_ALGORITHMS).unwrap();
        let Value::Object(provenance) = json!({"supplied_by": "a49"}) else {
            unreachable!()
        };
        registry::test_support::create_trust_keyset_version(
            pool,
            &NewTrustKeysetVersion {
                id: keyset.version.into(),
                tenant_id: keyset.tenant.into(),
                keyset_id: keyset.id.into(),
                public_jwks: serde_json::from_str(keys.public_json()).unwrap(),
                fingerprint: keys.fingerprint().as_str().into(),
                effective_at: at(0),
                expires_at: None,
                status: Status::Enabled,
                provenance,
            },
        )
        .await
        .unwrap();
    }
}

/// The create route and the versions read on `tenant`'s `keyset` (also
/// the A22 wire tests').
pub(super) fn versions_uri(tenant: &str, keyset: &str) -> String {
    KEYSET_VERSIONS
        .replace("{tenant}", tenant)
        .replace("{keyset}", keyset)
}

/// The enable and disable route of `tenant`'s `keyset`'s `version`.
fn version_uri(tenant: &str, keyset: &str, version: &str) -> String {
    KEYSET_VERSION
        .replace("{tenant}", tenant)
        .replace("{keyset}", keyset)
        .replace("{version}", version)
}

/// A well-formed create, under the upload's bound: the key B as `kid`,
/// enabled, from the bootstrap time with no expiry, acknowledged (every
/// create is widening).
fn create_body(kid: &str) -> String {
    let effective_at = at(0).duration_since(UNIX_EPOCH).unwrap().as_micros();
    json!({
        "public_jwks": jwks(kid, B_X, B_Y),
        "effective_at": i64::try_from(effective_at).unwrap(),
        "expires_at": null,
        "status": "enabled",
        "provenance": {"supplied_by": "a49"},
        "acknowledge_widening": true,
    })
    .to_string()
}

/// A well-formed enable or disable at `revision`; an enable acknowledged.
fn status_body(status: &str, revision: i64) -> String {
    let mut body = json!({"status": status, "expected_revision": revision});
    if status == "enabled" {
        body["acknowledge_widening"] = json!(true);
    }
    body.to_string()
}

/// The three keyset writes on `tenant`'s path naming `keyset` and
/// `version`, each with a well-formed body: the create, and the disable and
/// the enable at revision 1 (every seeded version's).
pub(crate) fn keyset_writes(
    tenant: &str,
    keyset: &str,
    version: &str,
) -> [(Method, String, String); 3] {
    [
        (
            Method::POST,
            versions_uri(tenant, keyset),
            create_body("kv_new"),
        ),
        (
            Method::PATCH,
            version_uri(tenant, keyset, version),
            status_body("disabled", 1),
        ),
        (
            Method::PATCH,
            version_uri(tenant, keyset, version),
            status_body("enabled", 1),
        ),
    ]
}

/// The two keyset parent writes on `tenant`'s path, the update naming
/// `keyset`, each with a well-formed body: the create of a keyset
/// (acknowledged: every create is widening) and the disable of `keyset` at
/// revision 1 under its seeded name (a disable-only update, never gated).
pub(crate) fn keyset_parent_writes(tenant: &str, keyset: &str) -> [(Method, String, String); 2] {
    [
        (
            Method::POST,
            KEYSETS_ROUTE.replace("{tenant}", tenant),
            json!({"name": "keyset-new", "status": "enabled", "acknowledge_widening": true})
                .to_string(),
        ),
        (
            Method::PATCH,
            KEYSET_ROUTE
                .replace("{tenant}", tenant)
                .replace("{keyset}", keyset),
            json!({"name": format!("keyset-{keyset}"), "status": "disabled", "expected_revision": 1})
                .to_string(),
        ),
    ]
}

/// [`keyset_writes`] and then [`keyset_parent_writes`]: every keyset write
/// route on `tenant`'s path naming `keyset` and `version`.
fn every_keyset_write(tenant: &str, keyset: &str, version: &str) -> Vec<(Method, String, String)> {
    keyset_writes(tenant, keyset, version)
        .into_iter()
        .chain(keyset_parent_writes(tenant, keyset))
        .collect()
}

/// [`assert_no_trace_of`] `tenant`, and no ID of its keysets or versions.
#[track_caller]
fn assert_no_keyset_trace_of(answer: &Answer, tenant: &str, what: &str) {
    assert_no_trace_of(answer, tenant, what);
    let body = String::from_utf8(answer.body.to_vec()).unwrap();
    for keyset in keysets_of(tenant) {
        for id in [keyset.id, keyset.version] {
            assert!(!body.contains(id), "{what}: the body shows {id}: {body}");
        }
    }
}

impl Fixture {
    /// `answer` is an applied write with `status` (for a keyset version,
    /// 201 for a create, 200 for an enable or a disable): its object, which
    /// is returned. Also `a49_workload_wire`'s.
    #[track_caller]
    pub(super) fn assert_applied(&self, answer: &Answer, status: StatusCode, what: &str) -> Value {
        assert_eq!(answer.status, status, "{what}: {:?}", answer.body);
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        let json = answer.json();
        assert_eq!(json["result"], "applied", "{what}");
        json["object"].clone()
    }

    /// The stored status and revision of `tenant`'s version `id`.
    async fn version_state(&self, tenant: &str, id: &str) -> (String, Status, i64) {
        let version = registry::get_trust_keyset_version(&self.pool, tenant, id)
            .await
            .unwrap();
        (version.keyset_id, version.status, version.revision)
    }
}

/// The keyset version create and the enable and disable, and the keyset
/// create and update ([`keyset_parent_writes`]), on the other
/// tenant's path, are the 403 `forbidden` of a tenant that does not exist,
/// byte for byte: `ten_a`'s and `ten_b`'s `trust_admin`, naming every
/// keyset and version of both tenants or missing ones, on the other
/// tenant's path and on unknown-tenant forms, get the answer of the same
/// write on `ten_zzz`, with no trace of the other tenant, and the whole
/// database is as it was. The controls: each disables its own version and
/// creates one in its own keyset (200 and 201: the bootstrapped policy has
/// `widening_second_approver` off, so a create applies at once), read
/// back.
#[tokio::test]
async fn a49_neg_a_keyset_write_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist()
 {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    let forbidden = wire_error("forbidden");
    let before = ledger(&fixture.pool).await;
    let mut targets: Vec<(&str, &str)> = KEYSETS
        .iter()
        .map(|keyset| (keyset.id, keyset.version))
        .collect();
    targets.push(("ks_missing", "kv_missing"));
    let callers = [
        ("ten_a's trust_admin", TRUST_A, "ten_a", "ten_b"),
        ("ten_b's trust_admin", TRUST_B, "ten_b", "ten_a"),
    ];
    let tenants = |other| [other, "TEN_B", "Ten_a", "ten_b%20", "ten_%D0%B0"];
    let mut probed = 0;
    for (who, seed, _, other) in callers {
        for (keyset, version) in &targets {
            let mut references = Vec::new();
            for (method, uri, body) in every_keyset_write("ten_zzz", keyset, version) {
                let answer = fixture.send(Some(&key(seed)), &method, &uri, &body).await;
                assert_wire_error(&answer, &forbidden, &format!("{who} {method} {uri}"));
                references.push(answer);
            }
            for tenant in tenants(other) {
                let writes = every_keyset_write(tenant, keyset, version);
                for ((method, uri, body), reference) in writes.iter().zip(&references) {
                    let what = format!("{who} {method} {uri} {body}");
                    let answer = fixture.send(Some(&key(seed)), method, uri, body).await;
                    assert_wire_error(&answer, &forbidden, &what);
                    assert_eq!(
                        &answer, reference,
                        "{what}: not the 403 of an unknown tenant"
                    );
                    assert_no_keyset_trace_of(&answer, other, &what);
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, callers.len() * targets.len() * 5 * 5);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a keyset write on the other tenant's path", &before, &after);

    // The controls: each caller's own writes on its own path take effect.
    for (who, seed, tenant, other) in callers {
        let [first, second] = keysets_of(tenant)[..] else {
            unreachable!()
        };
        let uri = version_uri(tenant, first.id, first.version);
        let what = format!("{who} PATCH {uri}");
        let answer = fixture
            .send(
                Some(&key(seed)),
                &Method::PATCH,
                &uri,
                &status_body("disabled", 1),
            )
            .await;
        let object = fixture.assert_applied(&answer, StatusCode::OK, &what);
        assert_eq!(
            [&object["id"], &object["tenant_id"], &object["keyset_id"]],
            [first.version, tenant, first.id],
            "{what}"
        );
        assert_eq!(object["status"], "disabled", "{what}");
        assert_no_keyset_trace_of(&answer, other, &what);
        assert_eq!(
            fixture.version_state(tenant, first.version).await,
            (first.id.to_owned(), Status::Disabled, 2),
            "{what}"
        );

        let uri = versions_uri(tenant, second.id);
        let what = format!("{who} POST {uri}");
        let answer = fixture
            .send(
                Some(&key(seed)),
                &Method::POST,
                &uri,
                &create_body("kv_new"),
            )
            .await;
        let object = fixture.assert_applied(&answer, StatusCode::CREATED, &what);
        assert_eq!(
            [
                &object["tenant_id"],
                &object["keyset_id"],
                &object["status"]
            ],
            [tenant, second.id, "enabled"],
            "{what}"
        );
        assert_no_keyset_trace_of(&answer, other, &what);
        let id = object["id"].as_str().unwrap();
        assert_eq!(
            fixture.version_state(tenant, id).await,
            (second.id.to_owned(), Status::Enabled, 1),
            "{what}"
        );
    }
    fixture.drop().await;
}

/// On its own tenant's path, a `trust_admin`'s enable or disable of a
/// version that is not on the path's keyset (the tenant's other keyset's,
/// and the other tenant's versions) is the 404 `not_found` of a missing
/// version on that path, byte for byte, at the version's revision and at a
/// stale one, and the whole database is as it was. The keyset itself
/// likewise: the other tenant's keyset under the caller's own tenant path,
/// read and updated (at its revision and a stale one), is the 404 of a
/// missing keyset, byte for byte. The controls: each caller reads its own
/// keysets (200), and the same disable, then an enable, on the version's own
/// keyset path applies (200), read back.
#[tokio::test]
async fn a49_neg_a_version_on_another_keysets_path_is_the_404_of_a_missing_one() {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    let not_found = wire_error("not_found");
    let before = ledger(&fixture.pool).await;
    let callers = [
        ("ten_a's trust_admin", TRUST_A, "ten_a", "ten_b"),
        ("ten_b's trust_admin", TRUST_B, "ten_b", "ten_a"),
    ];
    let bodies = [
        status_body("disabled", 1),
        status_body("enabled", 1),
        status_body("disabled", 9),
    ];
    let mut probed = 0;
    for (who, seed, tenant, other) in callers {
        for keyset in keysets_of(tenant) {
            for body in &bodies {
                let reference_uri = version_uri(tenant, keyset.id, "kv_missing");
                let reference = fixture
                    .send(Some(&key(seed)), &Method::PATCH, &reference_uri, body)
                    .await;
                let what = format!("{who} PATCH {reference_uri} {body}");
                assert_wire_error(&reference, &not_found, &what);
                for foreign in KEYSETS.iter().filter(|other| other.id != keyset.id) {
                    let uri = version_uri(tenant, keyset.id, foreign.version);
                    let what = format!("{who} PATCH {uri} {body}");
                    let answer = fixture
                        .send(Some(&key(seed)), &Method::PATCH, &uri, body)
                        .await;
                    assert_wire_error(&answer, &not_found, &what);
                    assert_eq!(answer, reference, "{what}: not the 404 of a missing one");
                    assert_no_keyset_trace_of(&answer, other, &what);
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, callers.len() * 2 * bodies.len() * 3);

    // The keyset itself: the other tenant's keyset under the caller's own
    // tenant path, read and updated.
    let mut parents = 0;
    for (who, seed, tenant, other) in callers {
        let path = |keyset: &str| {
            KEYSET_ROUTE
                .replace("{tenant}", tenant)
                .replace("{keyset}", keyset)
        };
        for foreign in keysets_of(other) {
            let update = |status: &str, revision: i64| {
                json!({"name": format!("keyset-{}", foreign.id), "status": status,
                       "expected_revision": revision, "acknowledge_widening": true})
                .to_string()
            };
            for (method, body) in [
                (Method::GET, String::new()),
                (Method::PATCH, update("disabled", 1)),
                (Method::PATCH, update("enabled", 1)),
                (Method::PATCH, update("disabled", 9)),
            ] {
                let reference_uri = path("ks_missing");
                let reference = fixture
                    .send(Some(&key(seed)), &method, &reference_uri, &body)
                    .await;
                let what = format!("{who} {method} {reference_uri} {body}");
                assert_wire_error(&reference, &not_found, &what);
                let uri = path(foreign.id);
                let what = format!("{who} {method} {uri} {body}");
                let answer = fixture.send(Some(&key(seed)), &method, &uri, &body).await;
                assert_wire_error(&answer, &not_found, &what);
                assert_eq!(answer, reference, "{what}: not the 404 of a missing one");
                assert_no_keyset_trace_of(&answer, other, &what);
                parents += 1;
            }
        }
        // The control: the caller reads its own keyset.
        for keyset in keysets_of(tenant) {
            let uri = path(keyset.id);
            let answer = fixture.get(seed, &uri).await;
            assert_eq!(fixture.assert_ok(&answer, &uri)["id"], keyset.id, "{who}");
        }
    }
    assert_eq!(parents, callers.len() * 2 * 4);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a version on another keyset's path", &before, &after);

    // The controls: on its own keyset's path, the version is disabled and
    // enabled again.
    for (who, seed, tenant, _) in callers {
        for keyset in keysets_of(tenant) {
            let uri = version_uri(tenant, keyset.id, keyset.version);
            for (status, revision, stored) in [
                ("disabled", 1, Status::Disabled),
                ("enabled", 2, Status::Enabled),
            ] {
                let what = format!("{who} PATCH {uri} {status}");
                let answer = fixture
                    .send(
                        Some(&key(seed)),
                        &Method::PATCH,
                        &uri,
                        &status_body(status, revision),
                    )
                    .await;
                let object = fixture.assert_applied(&answer, StatusCode::OK, &what);
                assert_eq!(object["status"], status, "{what}");
                assert_eq!(
                    fixture.version_state(tenant, keyset.version).await,
                    (keyset.id.to_owned(), stored, revision + 1),
                    "{what}"
                );
            }
        }
    }
    fixture.drop().await;
}

/// Without a usable peer, the keyset version create and the enable and
/// disable, and the keyset create and update, are one 401
/// `unauthenticated`, byte for byte the 401 of a read
/// without a peer, on `ten_a`'s, `ten_b`'s and an unknown tenant's path,
/// naming either tenant's keyset and version or missing ones: with no peer
/// (a well-formed body, and `[]`), and with a verified key that names no
/// credential (a well-formed body: with a peer, the body is read first).
/// None of them writes anything. The controls: usable credentials get the
/// 403 or 404 of their authority there, not the 401, and write nothing
/// either.
#[tokio::test]
async fn a49_neg_a_keyset_write_without_a_usable_peer_is_one_401() {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    assert_sends(
        &KEYSET_WRITE_ROUTES,
        &every_keyset_write("ten_a", "ks_a1", "kv_a1"),
    );
    let mut probed = 0;
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        for (keyset, version) in [
            ("ks_a1", "kv_a1"),
            ("ks_b1", "kv_b1"),
            ("ks_missing", "kv_missing"),
        ] {
            for (method, uri, body) in every_keyset_write(tenant, keyset, version) {
                for (who, peer, body) in [
                    ("no peer", None, body.as_str()),
                    ("no peer", None, "[]"),
                    (
                        "an unenrolled key",
                        Some(unenrolled.as_str()),
                        body.as_str(),
                    ),
                ] {
                    let what = format!("{method} {uri} {body} with {who}");
                    let answer = fixture.send(peer, &method, &uri, body).await;
                    assert_wire_error(&answer, &unauthenticated, &what);
                    assert_eq!(answer, reference, "{what}: not the 401 of a read");
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, 3 * 3 * 5 * 3);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a keyset write without a usable peer", &before, &after);

    // The controls: usable credentials are not 401 on these routes.
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    for (who, seed, tenant, keyset, version, expected) in [
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_b",
            "ks_b1",
            "kv_b1",
            &forbidden,
        ),
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_zzz",
            "ks_a1",
            "kv_a1",
            &forbidden,
        ),
        (
            "ten_a's auditor",
            AUD_A,
            "ten_a",
            "ks_a1",
            "kv_a1",
            &forbidden,
        ),
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_a",
            "ks_missing",
            "kv_missing",
            &not_found,
        ),
    ] {
        for (method, uri, body) in keyset_writes(tenant, keyset, version) {
            let what = format!("{who} {method} {uri}");
            let answer = fixture.send(Some(&key(seed)), &method, &uri, &body).await;
            assert_wire_error(&answer, expected, &what);
        }
    }
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the refused controls", &after, &controls);
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The keyset versions read

/// The versions read (the `GET` of `KEYSET_VERSIONS`) of `tenant`'s
/// `keyset`, with `query` (empty for none).
fn versions_read_uri(tenant: &str, keyset: &str, query: &str) -> String {
    let uri = versions_uri(tenant, keyset);
    if query.is_empty() {
        uri
    } else {
        format!("{uri}?{query}")
    }
}

/// The members of a JSON object, sorted.
fn members_of(object: &Value) -> Vec<String> {
    let mut members: Vec<String> = object
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    members.sort();
    members
}

/// `answer`'s bytes hold no ID and no fingerprint of `versions` (another
/// tenant's, as its own `trust_admin` reads them).
#[track_caller]
fn assert_no_version_of(answer: &Answer, versions: &[Value], what: &str) {
    let body = String::from_utf8(answer.body.to_vec()).unwrap();
    for version in versions {
        for member in ["id", "fingerprint"] {
            let trace = version[member].as_str().expect("a string member");
            assert!(
                !body.contains(trace),
                "{what}: the body shows the {member} {trace}: {body}"
            );
        }
    }
}

impl Fixture {
    /// `answer` is a versions read's 200: JSON with the catalogue's
    /// `Cache-Control`, of the members `next` and `versions` only, which are
    /// returned.
    #[track_caller]
    fn assert_versions(&self, answer: &Answer, what: &str) -> (Vec<Value>, Value) {
        let json = self.assert_ok(answer, what);
        assert_eq!(members_of(&json), ["next", "versions"], "{what}");
        let versions = json["versions"].as_array().expect("versions").clone();
        (versions, json["next"].clone())
    }

    /// `seed`'s keyset write `method uri` with `body`, applied with
    /// `status`: the version's object as the write answers it.
    async fn write_version(
        &self,
        seed: u8,
        method: Method,
        uri: &str,
        body: &str,
        status: StatusCode,
    ) -> Value {
        let answer = self.send(Some(&key(seed)), &method, uri, body).await;
        self.assert_applied(&answer, status, &format!("{method} {uri}"))
    }
}

/// Each tenant's `trust_admin`s read their own keyset's versions. After its
/// `trust_admin` creates a version in the tenant's first keyset (201) and
/// disables the seeded one (200), the versions read of that keyset is 200
/// with exactly those two versions, the enabled and the disabled one, by ID
/// byte-wise, each equal to the object the write that last changed it
/// answered, and `next` `null`; paged one at a time, each page is the next
/// version and its cursor that version's ID, and the page after the last is
/// empty. The tenant's other keyset reads its one seeded version, enabled at
/// revision 1, with the members a write answers. Every `trust_admin` of the
/// tenant (`ten_a` has two) gets the same bytes, which hold no trace of the
/// other tenant, and no read writes anything.
#[tokio::test]
async fn a49_pos_each_trust_admin_reads_its_own_keysets_versions() {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    let tenants = [
        (
            "ten_a",
            "ten_b",
            vec![
                ("ten_a's trust_admin", TRUST_A),
                ("ten_a's second trust_admin", SECOND_A),
            ],
        ),
        ("ten_b", "ten_a", vec![("ten_b's trust_admin", TRUST_B)]),
    ];
    for (tenant, other, readers) in tenants {
        let [first, second] = keysets_of(tenant)[..] else {
            unreachable!()
        };
        let (_, writer) = readers[0];
        let created = fixture
            .write_version(
                writer,
                Method::POST,
                &versions_uri(tenant, first.id),
                &create_body("kv_new"),
                StatusCode::CREATED,
            )
            .await;
        assert_eq!(created["status"], "enabled", "{tenant}: the create");
        let disabled = fixture
            .write_version(
                writer,
                Method::PATCH,
                &version_uri(tenant, first.id, first.version),
                &status_body("disabled", 1),
                StatusCode::OK,
            )
            .await;
        assert_eq!(disabled["status"], "disabled", "{tenant}: the disable");
        let mut expected = vec![created, disabled];
        expected.sort_by(|a, b| id_of(a).as_bytes().cmp(id_of(b).as_bytes()));

        let before = ledger(&fixture.pool).await;
        let mut first_read: Option<Answer> = None;
        for (who, seed) in &readers {
            let uri = versions_read_uri(tenant, first.id, "");
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(*seed, &uri).await;
            let (versions, next) = fixture.assert_versions(&answer, &what);
            assert_eq!(versions, expected, "{what}");
            assert_eq!(next, Value::Null, "{what}: next");
            assert_no_keyset_trace_of(&answer, other, &what);
            let first_read = first_read.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first_read, "{what}: not the tenant's one page");

            // Paged one at a time.
            let mut after: Option<&str> = None;
            for (position, version) in expected.iter().enumerate() {
                let query = match after {
                    Some(after) => format!("limit=1&after={after}"),
                    None => "limit=1".to_owned(),
                };
                let uri = versions_read_uri(tenant, first.id, &query);
                let what = format!("{who} GET {uri}");
                let answer = fixture.get(*seed, &uri).await;
                let (versions, next) = fixture.assert_versions(&answer, &what);
                assert_eq!(versions, std::slice::from_ref(version), "{what}");
                // `next` is the last ID returned iff a further row follows it
                // (S4 open item (c)), and null on the keyset's last version.
                let want_next = if position + 1 < expected.len() {
                    json!(id_of(version))
                } else {
                    Value::Null
                };
                assert_eq!(next, want_next, "{what}: next");
                assert_no_keyset_trace_of(&answer, other, &what);
                after = Some(id_of(version));
            }
            let uri = versions_read_uri(
                tenant,
                first.id,
                &format!("limit=1&after={}", after.unwrap()),
            );
            let what = format!("{who} GET {uri}");
            let (versions, next) = fixture.assert_versions(&fixture.get(*seed, &uri).await, &what);
            assert!(versions.is_empty(), "{what}: {versions:?}");
            assert_eq!(next, Value::Null, "{what}: next");

            // The other keyset: its one seeded version.
            let uri = versions_read_uri(tenant, second.id, "");
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(*seed, &uri).await;
            let (versions, next) = fixture.assert_versions(&answer, &what);
            assert_eq!(next, Value::Null, "{what}: next");
            let [version] = &versions[..] else {
                panic!("{what}: {versions:?}")
            };
            assert_eq!(
                [
                    &version["id"],
                    &version["tenant_id"],
                    &version["keyset_id"],
                    &version["status"]
                ],
                [second.version, tenant, second.id, "enabled"],
                "{what}"
            );
            assert_eq!(version["revision"], 1, "{what}");
            assert_eq!(members_of(version), members_of(&expected[0]), "{what}");
            assert_no_keyset_trace_of(&answer, other, &what);
        }
        let after = ledger(&fixture.pool).await;
        assert_unchanged(&format!("{tenant}'s versions reads"), &before, &after);
    }
    fixture.drop().await;
}

/// The keyset versions read tells a tenant's `trust_admin` nothing of
/// another tenant's keysets. On the other tenant's path and on
/// unknown-tenant forms, for every keyset of both tenants and a missing one,
/// with no query, a page of one, and the other tenant's version ID as the
/// cursor, `ten_a`'s and `ten_b`'s `trust_admin` get byte for byte the 403
/// `forbidden` of the same read on `ten_zzz`, a tenant that does not exist
/// (the binding is checked before any row is read). On its own path, the
/// other tenant's keysets, and case and padded forms of its own, are byte
/// for byte the 404 `not_found` of a missing keyset, whatever the query. On
/// its own keyset, the other tenant's version IDs as the cursor `after` are
/// plain IDs compared byte-wise, as any string is (`ListQuery::page`, the
/// read's `tenant_id`- and `keyset_id`-bound page): the page after one is
/// the page after a missing ID at the same place. No answer holds an ID,
/// fingerprint or other trace of the other tenant, and no read writes
/// anything. The controls: each reads its own keysets (200).
#[tokio::test]
async fn a49_neg_the_keyset_versions_read_of_another_tenants_keyset_is_the_answer_to_a_missing_one()
{
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    // `ten_a`'s first keyset gets a second version, whose generated ID
    // (`kver_...`) sorts after every seeded `kv_` ID: `ten_b`'s version IDs
    // as a cursor fall between `ten_a`'s two.
    let created = fixture
        .write_version(
            TRUST_A,
            Method::POST,
            &versions_uri("ten_a", "ks_a1"),
            &create_body("kv_new"),
            StatusCode::CREATED,
        )
        .await;
    let created = id_of(&created).to_owned();
    assert!(created.as_bytes() > b"kv_b2".as_slice(), "{created}");
    assert!(created.as_bytes() < b"kz".as_slice(), "{created}");
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");

    // The controls: each tenant's versions, as its own trust_admin reads
    // them; what the other tenant may never see.
    let mut versions_of: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for (tenant, seed, count) in [("ten_a", TRUST_A, 3), ("ten_b", TRUST_B, 2)] {
        let mut versions = Vec::new();
        for keyset in keysets_of(tenant) {
            let uri = versions_read_uri(tenant, keyset.id, "");
            let (page, next) = fixture.assert_versions(&fixture.get(seed, &uri).await, &uri);
            assert_eq!(next, Value::Null, "{uri}");
            versions.extend(page);
        }
        assert_eq!(versions.len(), count, "{tenant}: {versions:?}");
        versions_of.insert(tenant, versions);
    }

    let before = ledger(&fixture.pool).await;
    let callers = [
        ("ten_a's trust_admin", TRUST_A, "ten_a", "ten_b"),
        ("ten_b's trust_admin", TRUST_B, "ten_b", "ten_a"),
    ];
    let queries = |other: &str| {
        [
            String::new(),
            "limit=1".to_owned(),
            format!("after={}", keysets_of(other)[0].version),
        ]
    };

    // Another tenant's path: the 403 of a tenant that does not exist.
    let mut keysets: Vec<&str> = KEYSETS.iter().map(|keyset| keyset.id).collect();
    keysets.push("ks_missing");
    let tenants = |other| [other, "TEN_B", "Ten_a", "ten_b%20", "ten_%D0%B0"];
    let mut first_403: Option<Answer> = None;
    let mut probed = 0;
    for (who, seed, _, other) in callers {
        for keyset in &keysets {
            for query in queries(other) {
                let reference_uri = versions_read_uri("ten_zzz", keyset, &query);
                let reference = fixture.get(seed, &reference_uri).await;
                assert_wire_error(
                    &reference,
                    &forbidden,
                    &format!("{who} GET {reference_uri}"),
                );
                let first = first_403.get_or_insert_with(|| reference.clone());
                assert_eq!(&reference, first, "{who} GET {reference_uri}: not one 403");
                for tenant in tenants(other) {
                    let uri = versions_read_uri(tenant, keyset, &query);
                    let what = format!("{who} GET {uri}");
                    let answer = fixture.get(seed, &uri).await;
                    assert_eq!(
                        answer, reference,
                        "{what}: not the 403 of an unknown tenant"
                    );
                    assert_no_keyset_trace_of(&answer, other, &what);
                    assert_no_version_of(&answer, &versions_of[other], &what);
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, callers.len() * keysets.len() * 3 * 5);

    // The caller's own path: another tenant's keyset is the 404 of a
    // missing one.
    let mut probed = 0;
    for (who, seed, tenant, other) in callers {
        let reference_uri = versions_read_uri(tenant, "ks_missing", "");
        let reference = fixture.get(seed, &reference_uri).await;
        assert_wire_error(
            &reference,
            &not_found,
            &format!("{who} GET {reference_uri}"),
        );
        let own = keysets_of(tenant)[0].id;
        let mut foreign: Vec<String> = keysets_of(other)
            .iter()
            .map(|keyset| keyset.id.to_owned())
            .collect();
        foreign.extend([
            own.to_uppercase(),
            format!("{own}%20"),
            format!("%20{own}"),
            "ks_missing".to_owned(),
        ]);
        for keyset in &foreign {
            for query in queries(other) {
                let uri = versions_read_uri(tenant, keyset, &query);
                let what = format!("{who} GET {uri}");
                let answer = fixture.get(seed, &uri).await;
                assert_eq!(answer, reference, "{what}: not the 404 of a missing keyset");
                assert_no_keyset_trace_of(&answer, other, &what);
                assert_no_version_of(&answer, &versions_of[other], &what);
                probed += 1;
            }
        }
    }
    assert_eq!(probed, callers.len() * 6 * 3);

    // The other tenant's version IDs as the cursor on the caller's own
    // keyset. `ten_a`'s `ks_a1` holds `kv_a1` and the created version:
    // `ten_b`'s `kv_b1` and `kv_b2` fall between them, as the missing
    // `kv_b0` does.
    let ids = |answer: &Answer, what: &str| {
        let (versions, next) = fixture.assert_versions(answer, what);
        assert_eq!(next, Value::Null, "{what}: next");
        versions
            .iter()
            .map(|version| id_of(version).to_owned())
            .collect::<Vec<_>>()
    };
    let uri = versions_read_uri("ten_a", "ks_a1", "after=kv_b0");
    let between = fixture.get(TRUST_A, &uri).await;
    assert_eq!(ids(&between, &uri), [created.as_str()], "{uri}");
    for cursor in ["kv_b1", "kv_b2"] {
        let uri = versions_read_uri("ten_a", "ks_a1", &format!("after={cursor}"));
        let what = format!("ten_a's trust_admin GET {uri}");
        let answer = fixture.get(TRUST_A, &uri).await;
        assert_eq!(answer, between, "{what}: not the page after a missing ID");
        assert_no_version_of(&answer, &versions_of["ten_b"], &what);
    }
    // `ten_b`'s `ks_b1` holds `kv_b1`: `ten_a`'s `kv_a1` and `kv_a2` fall
    // before it, as `kv_a0` does (the whole page), and `ten_a`'s created ID
    // after it, as `kz` does (the empty page).
    for (missing, cursors) in [
        ("kv_a0", vec!["kv_a1".to_owned(), "kv_a2".to_owned()]),
        ("kz", vec![created.clone()]),
    ] {
        let uri = versions_read_uri("ten_b", "ks_b1", &format!("after={missing}"));
        let reference = fixture.get(TRUST_B, &uri).await;
        let expected: &[&str] = if missing == "kz" { &[] } else { &["kv_b1"] };
        assert_eq!(ids(&reference, &uri), expected, "{uri}");
        for cursor in cursors {
            let uri = versions_read_uri("ten_b", "ks_b1", &format!("after={cursor}"));
            let what = format!("ten_b's trust_admin GET {uri}");
            let answer = fixture.get(TRUST_B, &uri).await;
            assert_eq!(answer, reference, "{what}: not the page after a missing ID");
            assert_no_version_of(&answer, &versions_of["ten_a"], &what);
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the versions reads of another tenant", &before, &after);
    fixture.drop().await;
}

/// Without a usable peer the keyset versions read is one 401
/// `unauthenticated`, byte for byte the 401 of an operation list without a
/// peer: with no peer and with a verified key that names no credential, on
/// `ten_a`'s, `ten_b`'s and an unknown tenant's path, naming either
/// tenant's keyset or a missing one, with and without a query. The
/// credential is decided before the keyset is read, so a missing keyset is
/// no 404 here. Nothing is written. The controls: usable credentials get
/// the 403 (another tenant's path, a tenant that does not exist, the
/// tenant's `auditor`), the 404 (a missing keyset) or the 200 of their
/// authority there, not the 401.
#[tokio::test]
async fn a49_neg_the_keyset_versions_read_without_a_usable_peer_is_one_401() {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    let mut probed = 0;
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        for keyset in ["ks_a1", "ks_b1", "ks_missing"] {
            for query in ["", "limit=1&after=kv_a0"] {
                let uri = versions_read_uri(tenant, keyset, query);
                for (who, peer) in [
                    ("no peer", None),
                    ("an unenrolled key", Some(unenrolled.as_str())),
                ] {
                    let what = format!("GET {uri} with {who}");
                    let answer = get_with(&fixture.router, peer, &uri, &[]).await;
                    assert_wire_error(&answer, &unauthenticated, &what);
                    assert_eq!(answer, reference, "{what}: not the 401 of a read");
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, 3 * 3 * 2 * 2);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a versions read without a usable peer", &before, &after);

    // The controls: usable credentials are not 401 on this route.
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    for (who, seed, tenant, keyset, expected) in [
        ("ten_a's trust_admin", TRUST_A, "ten_b", "ks_b1", &forbidden),
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_zzz",
            "ks_a1",
            &forbidden,
        ),
        ("ten_a's auditor", AUD_A, "ten_a", "ks_a1", &forbidden),
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_a",
            "ks_missing",
            &not_found,
        ),
    ] {
        let uri = versions_read_uri(tenant, keyset, "");
        let answer = fixture.get(seed, &uri).await;
        assert_wire_error(&answer, expected, &format!("{who} GET {uri}"));
    }
    let uri = versions_read_uri("ten_a", "ks_a1", "");
    let what = format!("ten_a's trust_admin GET {uri}");
    let (versions, _) = fixture.assert_versions(&fixture.get(TRUST_A, &uri).await, &what);
    let ids: Vec<&str> = versions.iter().map(id_of).collect();
    assert_eq!(ids, ["kv_a1"], "{what}");
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the controls", &after, &controls);
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The trust source routes

/// The two trust source writes (S4-2) on `tenant`'s path naming `source`,
/// each with a well-formed body: the create (an enabled `oidc_discovery`
/// source, acknowledged) and the disable-only update at revision 1.
pub(crate) fn source_writes(tenant: &str, source: &str) -> [(Method, String, String); 2] {
    let mut members = json!({
        "name": "a49-source",
        "exact_issuer": "https://issuer.example",
        "discovery_url": "https://issuer.example/.well-known/openid-configuration",
        "token_review_endpoint": null,
        "ca_bundle_ref": null,
        "ca_fingerprint": null,
        "reviewer_credential_ref": null,
        "review_timeout_ms": null,
        "audiences": ["https://identity.example.com"],
        "algorithms": ["ES256"],
        "proof_bounds": {},
        "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null,
        "replay_mode": "single_use",
        "status": "disabled",
    });
    let mut create = members.clone();
    create["kind"] = json!("oidc_discovery");
    create["jwks_keyset_id"] = Value::Null;
    create["status"] = json!("enabled");
    create["acknowledge_widening"] = json!(true);
    members["expected_revision"] = json!(1);
    [
        (
            Method::POST,
            TRUST_SOURCES.replace("{tenant}", tenant),
            create.to_string(),
        ),
        (
            Method::PATCH,
            TRUST_SOURCE
                .replace("{tenant}", tenant)
                .replace("{source}", source),
            members.to_string(),
        ),
    ]
}

/// Without a usable peer, the trust source create and update (S4-2) are
/// one 401 `unauthenticated`, byte for byte the 401 of a read without a
/// peer, on `ten_a`'s, `ten_b`'s and an unknown tenant's path, naming a
/// source that does not exist: with no peer (a well-formed body, and `[]`),
/// and with a verified key that names no credential (a well-formed body:
/// with a peer, the body is read first). None of them writes anything. The
/// controls: usable credentials get the 403 or 404 of their authority
/// there, not the 401, and write nothing either.
#[tokio::test]
async fn a49_neg_a_trust_source_write_without_a_usable_peer_is_one_401() {
    let fixture = fixture().await;
    let unauthenticated = wire_error("unauthenticated");
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    assert_sends(
        &SOURCE_WRITE_ROUTES,
        &source_writes("ten_a", "tsrc_missing"),
    );
    let mut probed = 0;
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        for (method, uri, body) in source_writes(tenant, "tsrc_missing") {
            for (who, peer, body) in [
                ("no peer", None, body.as_str()),
                ("no peer", None, "[]"),
                (
                    "an unenrolled key",
                    Some(unenrolled.as_str()),
                    body.as_str(),
                ),
            ] {
                let what = format!("{method} {uri} {body} with {who}");
                let answer = fixture.send(peer, &method, &uri, body).await;
                assert_wire_error(&answer, &unauthenticated, &what);
                assert_eq!(answer, reference, "{what}: not the 401 of a read");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, 3 * 2 * 3);
    let after = ledger(&fixture.pool).await;
    assert_unchanged(
        "a trust source write without a usable peer",
        &before,
        &after,
    );

    // The controls: usable credentials are not 401 on these routes.
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    for (who, seed, tenant, methods, expected) in [
        ("ten_a's trust_admin", TRUST_A, "ten_b", 2, &forbidden),
        ("ten_a's trust_admin", TRUST_A, "ten_zzz", 2, &forbidden),
        ("ten_a's auditor", AUD_A, "ten_a", 2, &forbidden),
        // The update only: the create would write.
        ("ten_a's trust_admin", TRUST_A, "ten_a", 1, &not_found),
    ] {
        let writes = source_writes(tenant, "tsrc_missing");
        for (method, uri, body) in writes.iter().rev().take(methods) {
            let what = format!("{who} {method} {uri}");
            let answer = fixture.send(Some(&key(seed)), method, uri, body).await;
            assert_wire_error(&answer, expected, &what);
        }
    }
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the refused controls", &after, &controls);
    fixture.drop().await;
}

/// The trust sources the source tests below seed besides the fixture
/// ([`seed_sources`]; the other tests' views stay as they were): one of
/// each tenant.
const SOURCES: [(&str, &str); 2] = [("ten_a", "tsrc_a1"), ("ten_b", "tsrc_b1")];

/// The seeded source of `tenant` ([`SOURCES`]).
fn source_of(tenant: &str) -> &'static str {
    SOURCES
        .iter()
        .find(|(owner, _)| *owner == tenant)
        .map(|(_, id)| *id)
        .unwrap_or_else(|| panic!("no source of {tenant}"))
}

/// The name of `tenant`'s seeded source, which names the tenant.
fn source_name(tenant: &str) -> String {
    format!("a49-source-of-{tenant}")
}

/// Writes [`SOURCES`] with `registry::test_support`'s unaudited writers:
/// the enabled egress allowlist entry of their discovery URL (the
/// database's backstop refuses a source without one), then each an enabled
/// `oidc_discovery` source at revision 1 with the members of
/// [`source_writes`]' update but its name ([`source_name`]) and status.
pub(super) async fn seed_sources(pool: &PgPool) {
    registry::test_support::create_egress_allowlist_entry(
        pool,
        &NewEgressAllowlistEntry {
            id: "egr_a49_sources".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: "https://issuer.example/.well-known/openid-configuration".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (tenant, id) in SOURCES {
        insert_source(
            pool,
            NewTrustSource {
                id: id.into(),
                tenant_id: tenant.into(),
                name: source_name(tenant),
                kind: TrustSourceKind::OidcDiscovery,
                exact_issuer: "https://issuer.example".into(),
                discovery_url: Some(
                    "https://issuer.example/.well-known/openid-configuration".into(),
                ),
                jwks_keyset_id: None,
                cluster_id: None,
                token_review_endpoint: None,
                ca_bundle_ref: None,
                ca_fingerprint: None,
                reviewer_credential_ref: None,
                review_timeout_ms: None,
                audiences: vec!["https://identity.example.com".into()],
                algorithms: Some(vec!["ES256".into()]),
                proof_bounds: JsonObject::new(),
                assertion_profile: AssertionProfile::OnDemandJwt,
                stale_revocation_acknowledged: None,
                replay_mode: ReplayMode::SingleUse,
                status: Status::Enabled,
            },
        )
        .await;
    }
}

/// Writes `source` with `registry::test_support`'s unaudited writer, at
/// revision 1.
async fn insert_source(pool: &PgPool, source: NewTrustSource) {
    let id = source.id.clone();
    let source = registry::test_support::create_trust_source(pool, &source)
        .await
        .unwrap();
    assert_eq!(source.revision, 1, "{id}");
}

/// The short disable (public-api API-157's exception) at `revision`:
/// exactly `{"status":"disabled","expected_revision":n}`.
pub(super) fn short_disable(revision: i64) -> String {
    json!({"status": "disabled", "expected_revision": revision}).to_string()
}

/// The three trust source writes on `tenant`'s path naming `source`: the
/// two of [`source_writes`] (the create and the full-replace disable at
/// revision 1) and the short disable at revision 1 on the update's URI.
fn source_probes(tenant: &str, source: &str) -> [(Method, String, String); 3] {
    let [create, (method, uri, full)] = source_writes(tenant, source);
    [
        create,
        (method.clone(), uri.clone(), full),
        (method, uri, short_disable(1)),
    ]
}

/// [`assert_no_trace_of`] `tenant`, and neither the ID nor the name of its
/// seeded source.
#[track_caller]
fn assert_no_source_trace_of(answer: &Answer, tenant: &str, what: &str) {
    assert_no_trace_of(answer, tenant, what);
    let body = String::from_utf8(answer.body.to_vec()).unwrap();
    for trace in [source_of(tenant).to_owned(), source_name(tenant)] {
        assert!(
            !body.contains(&trace),
            "{what}: the body shows {trace}: {body}"
        );
    }
}

/// The source IDs that name no source of `own`'s path, though sources or
/// near-misses of them exist: `other`'s source, case, padded, look-alike
/// (a Cyrillic `с`), truncated and extended variants of it and of `own`'s
/// own source, and IDs of rows of other tables of `other` (its tenant and
/// an operation). No NUL-suffixed form: a write refuses it from the
/// request's bytes alone (400, `no_nul` in `admin_http`).
fn foreign_source_ids(own: &str, other: &str) -> Vec<String> {
    let mut ids = vec![
        source_of(other).to_owned(),
        other.to_owned(),
        format!("op_{}1", &other[4..]),
    ];
    for id in [source_of(other), source_of(own)] {
        ids.extend([
            id.to_uppercase(),
            format!("{}{}", id[..1].to_uppercase(), &id[1..]),
            format!("{id}%20"),
            format!("%20{id}"),
            id.replacen('c', "%D1%81", 1),
            id[..id.len() - 1].to_owned(),
            format!("{id}0"),
        ]);
    }
    ids
}

/// The trust source create, full-replace update and short disable (S4-2;
/// the short disable is public-api API-157's exception) never tell one
/// tenant's `trust_admin` anything of the other tenant.
///
/// - On the other tenant's path, and on unknown-tenant forms (`TEN_B`,
///   `Ten_a`, `ten_b%20`, `ten_` with a Cyrillic `а`), each of the three
///   writes, naming the other tenant's source, the caller's own or a
///   missing one, is byte for byte the 403 `forbidden` of the same write
///   on `ten_zzz`, a tenant that does not exist: the authorization is
///   decided before any source is read.
/// - On the caller's own path, the full update and the short disable of
///   the other tenant's source, of case, padded, look-alike, truncated and
///   extended variants of its ID and of the caller's own source's, and of
///   the IDs of the other tenant's tenant and operation rows
///   ([`foreign_source_ids`]) are byte for byte the 404 `not_found` of
///   `tsrc_missing` there (a create names no source, so it has no such
///   probe): the source is read by the path's tenant and its ID.
/// - The short disable gets, on every path and for every source, exactly
///   the answer of the full body, so an outsider cannot tell the two shapes
///   apart.
///
/// No answer holds a trace of the other tenant or of its source
/// ([`assert_no_source_trace_of`]), and the whole database is as it was
/// ([`ledger`]). No probe here writes, so no control does either: the
/// 404 of `tsrc_missing` on the caller's own path, the reference, shows its
/// credential passes the authorization; the applied writes are A22's
/// (`a22_neg_a_trust_source_write_is_one_403_for_every_credential_but_the_tenants_trust_admin`).
#[tokio::test]
async fn a49_neg_a_trust_source_write_across_tenants_is_the_answer_to_a_missing_tenant_or_source() {
    let fixture = fixture().await;
    seed_sources(&fixture.pool).await;
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let before = ledger(&fixture.pool).await;
    let callers = [
        ("ten_a's trust_admin", TRUST_A, "ten_a", "ten_b"),
        ("ten_b's trust_admin", TRUST_B, "ten_b", "ten_a"),
    ];
    let tenants = |other| [other, "TEN_B", "Ten_a", "ten_b%20", "ten_%D0%B0"];
    let mut forbidden_probes = 0;
    let mut missing_probes = 0;
    for (who, seed, own, other) in callers {
        let peer = key(seed);
        let peer = Some(peer.as_str());

        // Another tenant's path, and tenants that do not exist: the 403.
        for source in [source_of(other), source_of(own), "tsrc_missing"] {
            let mut references = Vec::new();
            for (method, uri, body) in source_probes("ten_zzz", source) {
                let answer = fixture.send(peer, &method, &uri, &body).await;
                let what = format!("{who} {method} {uri} {body}");
                assert_wire_error(&answer, &forbidden, &what);
                references.push(answer);
            }
            for tenant in tenants(other) {
                let mut answers = Vec::new();
                let probes = source_probes(tenant, source);
                for ((method, uri, body), reference) in probes.iter().zip(&references) {
                    let what = format!("{who} {method} {uri} {body}");
                    let answer = fixture.send(peer, method, uri, body).await;
                    assert_wire_error(&answer, &forbidden, &what);
                    assert_eq!(
                        &answer, reference,
                        "{what}: not the 403 of an unknown tenant"
                    );
                    assert_no_source_trace_of(&answer, other, &what);
                    answers.push(answer);
                    forbidden_probes += 1;
                }
                assert_eq!(
                    answers[2], answers[1],
                    "{who} PATCH on {tenant} naming {source}: not the full body's answer"
                );
            }
        }

        // The caller's own path, a source it does not hold: the 404.
        let [_, full, short] = source_probes(own, "tsrc_missing");
        let mut references = Vec::new();
        for (method, uri, body) in [full, short] {
            let answer = fixture.send(peer, &method, &uri, &body).await;
            let what = format!("{who} {method} {uri} {body}");
            assert_wire_error(&answer, &not_found, &what);
            references.push(answer);
        }
        assert_eq!(
            references[1], references[0],
            "{who}: the short disable's 404"
        );
        for id in foreign_source_ids(own, other) {
            let [_, full, short] = source_probes(own, &id);
            for ((method, uri, body), reference) in [full, short].iter().zip(&references) {
                let what = format!("{who} {method} {uri} {body}");
                let answer = fixture.send(peer, method, uri, body).await;
                assert_wire_error(&answer, &not_found, &what);
                assert_eq!(&answer, reference, "{what}: not the 404 of a missing one");
                assert_no_source_trace_of(&answer, other, &what);
                missing_probes += 1;
            }
        }
    }
    assert_eq!(forbidden_probes, callers.len() * 3 * 5 * 3);
    assert_eq!(
        missing_probes,
        callers.len() * foreign_source_ids("ten_a", "ten_b").len() * 2
    );
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a trust source write across tenants", &before, &after);
    fixture.drop().await;
}

/// The short disable without a usable peer is the 401 of the full body,
/// byte for byte the 401 `unauthenticated` of a read without a peer: on
/// `ten_a`'s, `ten_b`'s and an unknown tenant's path, naming either
/// tenant's source or a missing one, with no peer and with a verified key
/// that names no credential (the full body's half is
/// `a49_neg_a_trust_source_write_without_a_usable_peer_is_one_401`'s; it
/// is sent here again, as the reference of the short one). None of them
/// writes anything. The controls: usable credentials get the 403 or 404 of
/// their authority on the short disable, not the 401, writing nothing
/// either.
#[tokio::test]
async fn a49_neg_a_short_disable_without_a_usable_peer_is_the_401_of_the_full_body() {
    let fixture = fixture().await;
    seed_sources(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    let mut probed = 0;
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        for source in ["tsrc_a1", "tsrc_b1", "tsrc_missing"] {
            let [_, (method, uri, full), (_, _, short)] = source_probes(tenant, source);
            for (who, peer) in [
                ("no peer", None),
                ("an unenrolled key", Some(unenrolled.as_str())),
            ] {
                let what = format!("{method} {uri} {short} with {who}");
                let answer = fixture.send(peer, &method, &uri, &short).await;
                assert_wire_error(&answer, &unauthenticated, &what);
                assert_eq!(answer, reference, "{what}: not the 401 of a read");
                let full_answer = fixture.send(peer, &method, &uri, &full).await;
                assert_eq!(answer, full_answer, "{what}: not the full body's answer");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, 3 * 3 * 2);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a short disable without a usable peer", &before, &after);

    // The controls: usable credentials are not 401 on the short disable.
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    for (who, seed, tenant, source, expected) in [
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_b",
            "tsrc_b1",
            &forbidden,
        ),
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_zzz",
            "tsrc_a1",
            &forbidden,
        ),
        ("ten_a's auditor", AUD_A, "ten_a", "tsrc_a1", &forbidden),
        (
            "ten_a's trust_admin",
            TRUST_A,
            "ten_a",
            "tsrc_missing",
            &not_found,
        ),
    ] {
        let [_, _, (method, uri, body)] = source_probes(tenant, source);
        let what = format!("{who} {method} {uri} {body}");
        let answer = fixture.send(Some(&key(seed)), &method, &uri, &body).await;
        assert_wire_error(&answer, expected, &what);
    }
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the refused controls", &after, &controls);
    fixture.drop().await;
}

/// The bodies of the trust source `PATCH` that look like the short disable
/// but are not one, and the code each gets from a usable peer on its own
/// tenant's path naming its source (`tsrc_a1`, at revision 1). Every one
/// not exactly `{"status":"disabled","expected_revision":<i64>}` is a full
/// replace with members missing or a malformed one (400
/// `invalid_request`): the revision missing, a member more (the
/// acknowledgement, true or false, a `name`), a `status` other than
/// `"disabled"` (`"enabled"`, `"Disabled"`: the full-replace 400, not a
/// bespoke answer), a member named twice, and a revision that is no `i64`
/// (a string, `null`, an array, `1.0`, `1e0`, `1.0000000000000002`, which
/// an `f64` would read as 1, and `2^63`, one past `i64`). A revision that
/// is an `i64` makes it a short disable, read exactly: `2^53 + 1`, which an
/// `f64` would round, `i64::MAX` and `-1` are not the stored revision, so
/// 409 `stale_revision`. None is a 422: the short disable is status-only
/// and never widening.
fn short_shaped_bodies() -> Vec<(&'static str, &'static str)> {
    let invalid = "invalid_request";
    let stale = "stale_revision";
    vec![
        (r#"{"status":"disabled"}"#, invalid),
        (r#"{"expected_revision":1}"#, invalid),
        (
            r#"{"status":"disabled","expected_revision":1,"acknowledge_widening":true}"#,
            invalid,
        ),
        (
            r#"{"status":"disabled","expected_revision":1,"acknowledge_widening":false}"#,
            invalid,
        ),
        (
            r#"{"status":"disabled","expected_revision":1,"name":"a49-source-of-ten_a"}"#,
            invalid,
        ),
        (r#"{"status":"enabled","expected_revision":1}"#, invalid),
        (r#"{"status":"Disabled","expected_revision":1}"#, invalid),
        (
            r#"{"status":"disabled","expected_revision":1,"expected_revision":1}"#,
            invalid,
        ),
        (r#"{"status":"disabled","expected_revision":"1"}"#, invalid),
        (r#"{"status":"disabled","expected_revision":null}"#, invalid),
        (r#"{"status":"disabled","expected_revision":[1]}"#, invalid),
        (r#"{"status":"disabled","expected_revision":1.0}"#, invalid),
        (r#"{"status":"disabled","expected_revision":1e0}"#, invalid),
        (
            r#"{"status":"disabled","expected_revision":1.0000000000000002}"#,
            invalid,
        ),
        (
            r#"{"status":"disabled","expected_revision":9223372036854775808}"#,
            invalid,
        ),
        (
            r#"{"status":"disabled","expected_revision":9007199254740993}"#,
            stale,
        ),
        (
            r#"{"status":"disabled","expected_revision":9223372036854775807}"#,
            stale,
        ),
        (r#"{"status":"disabled","expected_revision":-1}"#, stale),
    ]
}

/// A `PATCH` body shaped like the short disable that is not one
/// ([`short_shaped_bodies`]) is refused, writing nothing, in the order of
/// the request layer: the peer, then the body, then the credential, then
/// the authorization.
///
/// - With `ten_a`'s `trust_admin` on its own path naming its source
///   `tsrc_a1` (revision 1), each gets its code ([`short_shaped_bodies`]):
///   400 `invalid_request`, the same bytes for every one, or, for a body
///   that is a short disable at another revision, 409 `stale_revision`.
/// - On `ten_b`'s path naming `tsrc_b1`, and on `ten_zzz`'s, the same
///   caller gets the same 400 for each malformed body, and the 403
///   `forbidden` of an unknown tenant for each short disable. The body is
///   read before the authorization: this is the code's order
///   (`AdminWrite`), and the 400 is the same bytes on every path.
/// - Without a peer, every body is the 401 `unauthenticated` of a read
///   without a peer: the peer is checked before the body is read.
/// - With a verified key that names no credential, a malformed body is the
///   400 and a short disable the 401: the code's order, the body read
///   before the credential is looked up (`run_write`).
///
/// The control, once the database is shown unchanged: the exact short
/// disable at revision 1 applies (200, `tsrc_a1` disabled at revision 2).
#[tokio::test]
async fn a49_neg_a_short_shaped_body_that_is_no_short_disable_is_refused_in_the_request_layers_order()
 {
    let fixture = fixture().await;
    seed_sources(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let before = ledger(&fixture.pool).await;
    let read_401 = get_with(&fixture.router, None, &list_uri("ten_a", ""), &[]).await;
    assert_wire_error(&read_401, &unauthenticated, "a read without a peer");
    let trust_a = key(TRUST_A);
    let unenrolled = key(UNENROLLED);
    let uri_of = |tenant: &str, source: &str| {
        TRUST_SOURCE
            .replace("{tenant}", tenant)
            .replace("{source}", source)
    };
    let own_uri = uri_of("ten_a", "tsrc_a1");
    let mut first_400: Option<Answer> = None;
    for (body, code) in short_shaped_bodies() {
        let malformed = code == "invalid_request";
        let what = format!("ten_a's trust_admin PATCH {own_uri} {body}");
        let answer = fixture
            .send(Some(&trust_a), &Method::PATCH, &own_uri, body)
            .await;
        assert_wire_error(&answer, &wire_error(code), &what);
        if malformed {
            let first = first_400.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the same 400");
        }
        for uri in [uri_of("ten_b", "tsrc_b1"), uri_of("ten_zzz", "tsrc_a1")] {
            let what = format!("ten_a's trust_admin PATCH {uri} {body}");
            let answer = fixture
                .send(Some(&trust_a), &Method::PATCH, &uri, body)
                .await;
            if malformed {
                assert_eq!(Some(&answer), first_400.as_ref(), "{what}: not the 400");
            } else {
                assert_wire_error(&answer, &forbidden, &what);
            }
            assert_no_source_trace_of(&answer, "ten_b", &what);
        }
        for uri in [own_uri.clone(), uri_of("ten_b", "tsrc_b1")] {
            let what = format!("PATCH {uri} {body} without a peer");
            let answer = fixture.send(None, &Method::PATCH, &uri, body).await;
            assert_eq!(answer, read_401, "{what}: not the 401 of a read");
            let what = format!("PATCH {uri} {body} with an unenrolled key");
            let answer = fixture
                .send(Some(&unenrolled), &Method::PATCH, &uri, body)
                .await;
            if malformed {
                assert_eq!(Some(&answer), first_400.as_ref(), "{what}: not the 400");
            } else {
                assert_eq!(answer, read_401, "{what}: not the 401 of a read");
            }
        }
    }
    assert!(first_400.is_some(), "no malformed body was probed");
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a short-shaped body", &before, &after);

    // The control: the exact short disable applies.
    let answer = fixture
        .send(Some(&trust_a), &Method::PATCH, &own_uri, &short_disable(1))
        .await;
    let object = fixture.assert_applied(&answer, StatusCode::OK, &own_uri);
    assert_eq!(
        [&object["id"], &object["tenant_id"], &object["status"]],
        ["tsrc_a1", "ten_a", "disabled"]
    );
    assert_eq!(object["revision"], 2);
    let stored = registry::get_trust_source(&fixture.pool, "ten_a", "tsrc_a1")
        .await
        .unwrap();
    assert_eq!((stored.status, stored.revision), (Status::Disabled, 2));
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The operator kinds and the operator routes

/// `adm_sec_two`: a second instance `security_admin`, the requester of
/// [`OPERATOR_OPS`] ([`seed_operator_ops`]; the other tests' views stay as
/// they were).
const SEC_TWO: u8 = 0x47;

/// The key whose DER `SubjectPublicKeyInfo` every operator-kind plan names.
const OPERATOR_PLAN_KEY: u8 = 0x50;

/// A key no row and no plan names: the key of every enrollment and
/// credential add these tests send.
const NEW_KEY: u8 = 0x51;

/// The marker in the plan of every operator-kind operation.
const OPERATOR_PLAN_MARKER: &str = "plan-of-an-operator-kind-only";

/// The operations of the operator kinds of S5c, every one pending,
/// expiring a day after bootstrap, requested by `adm_sec_two`, named to
/// sort between `ten_b`'s IDs and `op_c1`, so that a cursor of one falls
/// inside `ten_a`'s list:
///
/// - `op_bo1` to `op_bo5`: instance operations (the scope of every
///   operator kind), one of each kind, `operator_role_binding_create`
///   twice: an instance binding's (`op_bo3`) and a `ten_a` binding's
///   (`op_bo4`, a tenant binding's operation is an instance one too); the
///   enable (`op_bo5`) names a `ten_b` binding;
/// - `op_bo6`, `op_bo7`: rows of an operator kind tagged with a tenant
///   (`ten_a`'s and `ten_b`'s), which the schema allows (`kind` is an open
///   name) and no path shows, as `op_ix` is for a tenant kind.
const OPERATOR_OPS: [Op; 7] = [
    Op {
        id: "op_bo1",
        tenant: None,
        actor: "adm_sec_two",
        kind: "operator_enroll",
    },
    Op {
        id: "op_bo2",
        tenant: None,
        actor: "adm_sec_two",
        kind: "operator_credential_add",
    },
    Op {
        id: "op_bo3",
        tenant: None,
        actor: "adm_sec_two",
        kind: "operator_role_binding_create",
    },
    Op {
        id: "op_bo4",
        tenant: None,
        actor: "adm_sec_two",
        kind: "operator_role_binding_create",
    },
    Op {
        id: "op_bo5",
        tenant: None,
        actor: "adm_sec_two",
        kind: "operator_role_binding_enable",
    },
    Op {
        id: "op_bo6",
        tenant: Some("ten_a"),
        actor: "adm_sec_two",
        kind: "operator_role_binding_create",
    },
    Op {
        id: "op_bo7",
        tenant: Some("ten_b"),
        actor: "adm_sec_two",
        kind: "operator_enroll",
    },
];

/// The tenant of the binding an operator-kind plan names: `ten_a` for
/// `op_bo4` and `op_bo6`, `ten_b` for `op_bo5`, none for the others.
fn operator_plan_tenant(id: &str) -> Option<&'static str> {
    match id {
        "op_bo4" | "op_bo6" => Some("ten_a"),
        "op_bo5" => Some("ten_b"),
        _ => None,
    }
}

/// The rows of [`OPERATOR_OPS`] that the instance path shows: the instance
/// ones.
fn instance_operator_ops() -> Vec<&'static Op> {
    OPERATOR_OPS
        .iter()
        .filter(|op| op.tenant.is_none())
        .collect()
}

/// `adm_sec_two` ([`SEC_TWO`]), an instance `security_admin`, and
/// [`OPERATOR_OPS`], each written after its
/// `administrative_operation.create` event.
async fn seed_operator_ops(pool: &PgPool) {
    operator(pool, "sec_two", SEC_TWO, AdminRole::SecurityAdmin, None).await;
    for op in &OPERATOR_OPS {
        seed_op(pool, op).await;
    }
}

/// What of [`OPERATOR_OPS`] may not show on a tenant's path: their IDs,
/// their kinds' common prefix, their requester and its credential, their
/// plans' marker and key.
fn operator_traces() -> Vec<String> {
    let mut traces: Vec<String> = OPERATOR_OPS.iter().map(|op| op.id.to_owned()).collect();
    traces.extend([
        "operator_".to_owned(),
        "adm_sec_two".to_owned(),
        "crd_sec_two".to_owned(),
        OPERATOR_PLAN_MARKER.to_owned(),
        base64url(&spki(OPERATOR_PLAN_KEY)),
    ]);
    traces
}

/// `answer`'s bytes hold no trace of [`OPERATOR_OPS`] ([`operator_traces`]).
#[track_caller]
fn assert_no_operator_trace(answer: &Answer, what: &str) {
    let body = String::from_utf8(answer.body.to_vec()).unwrap();
    for trace in operator_traces() {
        assert!(
            !body.contains(&trace),
            "{what}: the body shows {trace:?}: {body}"
        );
        for value in answer.headers.values() {
            let value = value.to_str().unwrap();
            assert!(!value.contains(&trace), "{what}: a header shows {trace:?}");
        }
    }
}

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of `seed` repeated
/// (RFC 8410), the key [`key`] names.
fn spki(seed: u8) -> Vec<u8> {
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(
        &SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    );
    der
}

/// Unpadded base64url (RFC 4648 section 5), written out here so the test
/// does not share the service's decoder.
pub(crate) fn base64url(bytes: &[u8]) -> String {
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

/// The six operator write routes of `ADMIN_WRITE_ROUTES` (S5d), in the
/// order of [`operator_writes`]: the role binding's `PATCH` twice, a
/// disable and an enable.
fn operator_write_routes() -> [(Method, &'static str); 7] {
    [
        (Method::POST, OPERATORS),
        (Method::PATCH, OPERATOR),
        (Method::POST, OPERATOR_CREDENTIALS),
        (Method::PATCH, OPERATOR_CREDENTIAL),
        (Method::POST, OPERATOR_ROLES),
        (Method::PATCH, OPERATOR_ROLE),
        (Method::PATCH, OPERATOR_ROLE),
    ]
}

/// A well-formed enrollment or credential add of [`NEW_KEY`], acknowledged
/// (every one is widening).
fn key_body() -> String {
    json!({
        "public_key_der": base64url(&spki(NEW_KEY)),
        "trust_anchor_ref": "deployment/operator-ca",
        "acknowledge_widening": true,
    })
    .to_string()
}

/// The operator writes naming `admin`, its `credential` and the role
/// binding `binding`, each with a well-formed body: the enrollment of
/// [`NEW_KEY`], the identity's disable, the credential add of [`NEW_KEY`],
/// the revocation, the create of a `ten_a` `trust_admin` binding of
/// `admin`, and the binding's disable and enable at revision 1 (every
/// seeded binding's).
pub(crate) fn operator_writes(
    admin: &str,
    credential: &str,
    binding: &str,
) -> Vec<(Method, String, String)> {
    let disabled = json!({"status": "disabled"}).to_string();
    let create = json!({
        "admin_id": admin,
        "role": "trust_admin",
        "tenant_id": "ten_a",
        "acknowledge_widening": true,
    })
    .to_string();
    let bodies = [
        key_body(),
        disabled.clone(),
        key_body(),
        disabled,
        create,
        status_body("disabled", 1),
        status_body("enabled", 1),
    ];
    operator_write_routes()
        .into_iter()
        .zip(bodies)
        .map(|((method, route), body)| {
            let uri = route
                .replace("{admin}", admin)
                .replace("{credential}", credential)
                .replace("{binding}", binding);
            (method, uri, body)
        })
        .collect()
}

/// On a tenant's path, an approve, a cancel or a reject of an operation of
/// an operator kind ([`OPERATOR_OPS`]: the instance ones, and the rows of
/// the other tenant tagged with an operator kind) is the answer to a
/// missing operation, byte for byte, and writes nothing: for each tenant's
/// `trust_admin`s and `auditor` on their own tenant's path (a
/// `trust_admin`'s cancel reads the operation, 404 `not_found`; every
/// other action of theirs is refused before any read, 403 `forbidden`), the
/// other tenant's `trust_admin` and `auditor` there (403), and the
/// instance `security_admin` and the operations' requester, the other
/// instance `security_admin`, on both tenants' paths (approve and reject
/// 404, cancel 403). The requester also holds `ten_a`'s `trust_admin` here,
/// so on `ten_a`'s path its cancel of its own operations reads them: only
/// the path's scope check refuses it there, with the 404 of a missing one
/// (without that check, the requester check would let it through to the
/// kind's, a 409 `not_approvable`). An approve echoes the digest the
/// instance path's read returns. No answer holds a trace of the operations or their plans
/// ([`operator_traces`]), and the whole database is as it was
/// ([`ledger`]).
///
/// The controls, on the instance path: the requester cancels `op_bo1` and
/// the instance `security_admin` rejects `op_bo4` (a `ten_a` binding's;
/// 200, read back), its approve of `op_bo2` reaches the row (not the 404:
/// the 500 `server_error` of a plan that is not its kind's, writing
/// nothing), and `op_bo3` and `op_bo5` stay `pending`.
#[tokio::test]
async fn a49_neg_an_operator_kind_operation_on_a_tenants_path_is_the_answer_to_a_missing_one() {
    let fixture = fixture().await;
    seed_operator_ops(&fixture.pool).await;
    // The requester holds `ten_a`'s `trust_admin` too: a cancel on `ten_a`'s
    // path is its own.
    registry::test_support::create_admin_role_binding(
        &fixture.pool,
        &NewAdminRoleBinding {
            id: "rb_sec_two_a".into(),
            admin_id: "adm_sec_two".into(),
            role: AdminRole::TrustAdmin,
            tenant_id: Some("ten_a".into()),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let digests = fixture.digests(&instance_operator_ops()).await;
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let codes = [("forbidden", &forbidden), ("not_found", &not_found)];
    let expected = |code: &str| codes.iter().find(|(name, _)| *name == code).unwrap().1;
    // (action, the code of a missing and of an operator-kind operation)
    let trust_admin = [
        ("cancel", "not_found"),
        ("approve", "forbidden"),
        ("reject", "forbidden"),
    ];
    let no_role = [
        ("cancel", "forbidden"),
        ("approve", "forbidden"),
        ("reject", "forbidden"),
    ];
    let security_admin = [
        ("approve", "not_found"),
        ("reject", "not_found"),
        ("cancel", "forbidden"),
    ];
    // (who, seed, the tenant path, the actions)
    let probes = [
        ("ten_a's trust_admin", TRUST_A, "ten_a", trust_admin),
        ("ten_a's second trust_admin", SECOND_A, "ten_a", trust_admin),
        ("ten_a's auditor", AUD_A, "ten_a", no_role),
        ("ten_b's trust_admin", TRUST_B, "ten_b", trust_admin),
        ("ten_b's auditor", AUD_B, "ten_b", no_role),
        ("ten_b's trust_admin", TRUST_B, "ten_a", no_role),
        ("ten_b's auditor", AUD_B, "ten_a", no_role),
        ("ten_a's trust_admin", TRUST_A, "ten_b", no_role),
        ("ten_a's auditor", AUD_A, "ten_b", no_role),
        ("the security_admin", SEC, "ten_a", security_admin),
        ("the security_admin", SEC, "ten_b", security_admin),
        (
            "the requester, also ten_a's trust_admin",
            SEC_TWO,
            "ten_a",
            [
                ("approve", "not_found"),
                ("reject", "not_found"),
                ("cancel", "not_found"),
            ],
        ),
        ("the requester", SEC_TWO, "ten_b", security_admin),
    ];
    let before = ledger(&fixture.pool).await;
    let mut probed = 0;
    for (who, seed, tenant, actions) in probes {
        for (action, code) in actions {
            let uri_of = |id: &str| format!("{}/{action}", op_uri(tenant, id));
            let body_of = |id: &str| {
                let digest = digests.get(id).map_or(ZERO_DIGEST, String::as_str);
                write_body(&uri_of(id), digest)
            };
            let reference_uri = uri_of("op_missing");
            let reference = fixture
                .send(
                    Some(&key(seed)),
                    &Method::POST,
                    &reference_uri,
                    &body_of("op_missing"),
                )
                .await;
            assert_wire_error(
                &reference,
                expected(code),
                &format!("{who} POST {reference_uri}"),
            );
            for op in OPERATOR_OPS.iter().filter(|op| op.tenant != Some(tenant)) {
                let uri = uri_of(op.id);
                let what = format!("{who} POST {uri}");
                let answer = fixture
                    .send(Some(&key(seed)), &Method::POST, &uri, &body_of(op.id))
                    .await;
                assert_wire_error(&answer, expected(code), &what);
                assert_eq!(answer, reference, "{what}: not the answer to a missing ID");
                assert_no_operator_trace(&answer, &what);
                probed += 1;
            }
        }
    }
    // Six operator-kind rows outside each tenant path: the five instance
    // ones and the other tenant's.
    assert_eq!(probed, probes.len() * 3 * 6);
    let after = ledger(&fixture.pool).await;
    assert_unchanged(
        "an operator-kind operation on a tenant's path",
        &before,
        &after,
    );

    // The controls, on the instance path.
    let server_error = wire_error("server_error");
    let uri = format!("{}/approve", instance_op_uri("op_bo2"));
    let answer = fixture
        .send(
            Some(&key(SEC)),
            &Method::POST,
            &uri,
            &write_body(&uri, &digests["op_bo2"]),
        )
        .await;
    assert_wire_error(
        &answer,
        &server_error,
        &format!("the security_admin POST {uri}"),
    );
    assert_unchanged(
        "an approve that reaches its row",
        &after,
        &ledger(&fixture.pool).await,
    );
    for (seed, id, action, outcome) in [
        (SEC_TWO, "op_bo1", "cancel", "cancelled"),
        (SEC, "op_bo4", "reject", "rejected"),
    ] {
        let uri = format!("{}/{action}", instance_op_uri(id));
        let answer = fixture
            .send(Some(&key(seed)), &Method::POST, &uri, "{}")
            .await;
        assert_eq!(
            fixture.assert_ok(&answer, &uri),
            json!({"id": id, "outcome": outcome}),
            "{uri}"
        );
        assert_eq!(
            fixture.outcome(&instance_op_uri(id)).await,
            outcome,
            "{uri}"
        );
    }
    for id in ["op_bo3", "op_bo5"] {
        fixture
            .assert_reads(SEC, &instance_op_uri(id), id, "the security_admin")
            .await;
    }
    fixture.drop().await;
}

/// A tenant's reads never show an operation of an operator kind: on its
/// tenant's path, each tenant reader (both `trust_admin`s and the
/// `auditor` of `ten_a`, the `trust_admin` and the `auditor` of `ten_b`)
/// and the instance `security_admin` get, once [`OPERATOR_OPS`] are
/// written, byte for byte the answers they got before, when none of them
/// existed: the single read of each (the 404 of a missing ID, also the
/// answer to `op_missing`), the lists, whole and paged, and the pages after
/// each of their IDs as a cursor; and each tenant reader on the instance
/// path gets the 403 it got before. No answer holds a trace of them
/// ([`operator_traces`]). The controls: the instance path shows the
/// instance ones, and only those, to both instance `security_admin`s,
/// single and listed, with their own requester, kind and plan; the
/// tenant-tagged ones are the 404 of a missing ID there too.
#[tokio::test]
async fn a49_neg_a_tenants_reads_never_show_an_operator_kind_operation() {
    let fixture = fixture().await;
    let not_found = wire_error("not_found");
    let forbidden = wire_error("forbidden");
    let uris_of = |tenant: &str| {
        let mut uris = vec![
            list_uri(tenant, ""),
            list_uri(tenant, "limit=1"),
            list_uri(tenant, "limit=2"),
            list_uri(tenant, "limit=500"),
            list_uri(tenant, "after=op_b2"),
            list_uri(tenant, "after=op_a2"),
            op_uri(tenant, "op_missing"),
        ];
        for op in &OPERATOR_OPS {
            uris.extend([
                op_uri(tenant, op.id),
                list_uri(tenant, &format!("after={}", op.id)),
                list_uri(tenant, &format!("limit=1&after={}", op.id)),
            ]);
        }
        uris
    };
    let mut instance_uris = vec![
        "/admin/v1/operations".to_owned(),
        instance_op_uri("op_missing"),
    ];
    instance_uris.extend(OPERATOR_OPS.iter().map(|op| instance_op_uri(op.id)));
    // (who, seed, uri): every tenant reader and the instance
    // `security_admin` on each tenant's path, and the tenant readers on the
    // instance path.
    let mut requests: Vec<(&str, u8, String)> = Vec::new();
    for reader in &READERS {
        for uri in uris_of(reader.tenant) {
            requests.push((reader.who, reader.seed, uri));
        }
        for uri in &instance_uris {
            requests.push((reader.who, reader.seed, uri.clone()));
        }
    }
    for tenant in ["ten_a", "ten_b"] {
        for uri in uris_of(tenant) {
            requests.push(("the instance security_admin", SEC, uri));
        }
    }
    let mut before = Vec::new();
    for (_, seed, uri) in &requests {
        before.push(fixture.get(*seed, uri).await);
    }

    seed_operator_ops(&fixture.pool).await;
    let mut singles = 0;
    for ((who, seed, uri), earlier) in requests.iter().zip(&before) {
        let what = format!("{who} GET {uri}");
        let answer = fixture.get(*seed, uri).await;
        assert_eq!(&answer, earlier, "{what}: not the answer before it existed");
        assert_no_operator_trace(&answer, &what);
        if uri.starts_with("/admin/v1/operations") {
            assert_wire_error(&answer, &forbidden, &what);
        } else if uri.contains("/operations/") {
            assert_wire_error(&answer, &not_found, &what);
            let tenant = uri.split('/').nth(4).unwrap();
            let reference = fixture.get(*seed, &op_uri(tenant, "op_missing")).await;
            assert_eq!(answer, reference, "{what}: not the 404 of a missing ID");
            singles += 1;
        } else {
            fixture.assert_ok(&answer, &what);
        }
    }
    // Every reader asked for each of the seven, and for `op_missing`.
    assert_eq!(singles, (READERS.len() + 2) * 8);
    // The lists hold exactly what the reader reads, nothing more.
    for reader in &READERS {
        fixture
            .assert_lists(
                reader.seed,
                &list_uri(reader.tenant, ""),
                reader.reads,
                None,
                reader.who,
            )
            .await;
    }
    for tenant in ["ten_a", "ten_b"] {
        fixture
            .assert_lists(
                SEC,
                &list_uri(tenant, ""),
                all_of(tenant),
                None,
                "the security_admin",
            )
            .await;
    }

    // The controls: the instance path shows the instance ones, to both
    // instance `security_admin`s; the tenant-tagged ones nowhere.
    let mut shown: Vec<&str> = instance_operator_ops().iter().map(|op| op.id).collect();
    shown.push("op_i1");
    for (who, seed) in [
        ("the security_admin", SEC),
        ("the operations' requester", SEC_TWO),
    ] {
        fixture
            .assert_lists(seed, "/admin/v1/operations", &shown, None, who)
            .await;
        for op in instance_operator_ops() {
            fixture
                .assert_reads(seed, &instance_op_uri(op.id), op.id, who)
                .await;
        }
        let reference = fixture.get(seed, &instance_op_uri("op_missing")).await;
        assert_wire_error(&reference, &not_found, who);
        for id in ["op_bo6", "op_bo7"] {
            let answer = fixture.get(seed, &instance_op_uri(id)).await;
            assert_eq!(
                answer, reference,
                "{who} GET {id}: not the 404 of a missing ID"
            );
        }
    }
    fixture.drop().await;
}

/// Without a usable peer, the six operator write routes (the enrollment,
/// the identity disable, the credential add, the revocation, the role
/// binding create and its enable and disable: [`operator_writes`]) and the
/// operation routes ([`operation_write_routes`]) are one 401
/// `unauthenticated`, byte for byte the 401 of a read without a peer,
/// whatever the path names: the instance `security_admin`, either tenant's
/// `trust_admin` or a missing operator, their credentials and bindings or
/// missing ones, a credential of another operator; the operator-kind
/// operations (an instance one and a tenant-tagged one), the instance's,
/// either tenant's or a missing one on `ten_a`'s, `ten_b`'s and an unknown
/// tenant's path. So with no peer (a well-formed body, and `[]`: the peer
/// is checked before the path or the body is read) and with a verified key
/// that names no credential (a well-formed body). Every write route of
/// `ADMIN_WRITE_ROUTES` is probed here, by the keyset or the trust source
/// 401 test, or, for the workload routes on a tenant's path and the
/// instance routes (egress allowlist, resource server, tenant assignment,
/// resource action, checker and tenant), by
/// [`super::a49_workload_instance`]'s
/// (`a49_neg_the_workload_write_routes_without_a_usable_peer_are_one_401`),
/// whose route lists this test checks against. None of
/// them writes anything. The controls: a usable credential is not 401 on
/// the operator routes: `ten_a`'s `trust_admin` gets the 403 of its role,
/// and the instance `security_admin` the 404 of a missing target, writing
/// nothing either.
#[tokio::test]
async fn a49_neg_the_operator_write_routes_without_a_usable_peer_are_one_401() {
    let fixture = fixture().await;
    seed_operator_ops(&fixture.pool).await;
    // Every write route, by method and path, is probed by this module or by
    // the workload modules, and every declared route is served.
    let operation_routes = operation_write_routes();
    let operator_routes = operator_write_routes();
    let declared = probed_write_routes();
    let workload = [
        super::a49_workload_wire::tenant_routes(),
        super::a49_workload_instance::instance_routes(),
    ]
    .concat();
    for route in &ADMIN_WRITE_ROUTES {
        assert!(
            declared.contains(route) || workload.contains(route),
            "{} {}: no 401 test probes it",
            route.0,
            route.1
        );
    }
    for route in &declared {
        assert!(
            ADMIN_WRITE_ROUTES.contains(route),
            "{} {} is no route of the router",
            route.0,
            route.1
        );
    }
    assert_sends(
        &operator_routes,
        &operator_writes("adm_first", "crd_first", "rb_first"),
    );

    let unauthenticated = wire_error("unauthenticated");
    let mut digests = fixture.digests(&readable_ops()).await;
    digests.extend(fixture.digests(&instance_operator_ops()).await);
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    // (method, uri, a well-formed body)
    let mut writes: Vec<(Method, String, String)> = Vec::new();
    let targets = [
        ("adm_first", "crd_first", "rb_first"),
        ("adm_trust_a", "crd_trust_a", "rb_trust_a"),
        ("adm_trust_b", "crd_trust_b", "rb_trust_b"),
        ("adm_missing", "crd_missing", "rb_missing"),
        ("adm_first", "crd_trust_b", "rb_trust_a"),
    ];
    for (admin, credential, binding) in targets {
        writes.extend(operator_writes(admin, credential, binding));
    }
    let ids = ["op_bo1", "op_bo6", "op_i1", "op_a1", "op_b1", "op_missing"];
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        for id in ids {
            let digest = digests.get(id).map_or(ZERO_DIGEST, String::as_str);
            for (method, route) in &operation_routes {
                writes.push((
                    method.clone(),
                    write_uri(route, tenant, id),
                    write_body(route, digest),
                ));
            }
        }
    }
    assert_eq!(
        writes.len(),
        targets.len() * operator_routes.len() + 3 * ids.len() * operation_routes.len()
    );
    let mut probed = 0;
    for (method, uri, body) in &writes {
        for (who, peer, body) in [
            ("no peer", None, body.as_str()),
            ("no peer", None, "[]"),
            (
                "an unenrolled key",
                Some(unenrolled.as_str()),
                body.as_str(),
            ),
        ] {
            let what = format!("{method} {uri} {body} with {who}");
            let answer = fixture.send(peer, method, uri, body).await;
            assert_wire_error(&answer, &unauthenticated, &what);
            assert_eq!(answer, reference, "{what}: not the 401 of a read");
            probed += 1;
        }
    }
    assert_eq!(probed, writes.len() * 3);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("an operator write without a usable peer", &before, &after);

    // The controls: usable credentials are not 401 on the operator routes.
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    for (method, uri, body) in operator_writes("adm_trust_b", "crd_trust_b", "rb_trust_b") {
        let what = format!("ten_a's trust_admin {method} {uri}");
        let answer = fixture
            .send(Some(&key(TRUST_A)), &method, &uri, &body)
            .await;
        assert_wire_error(&answer, &forbidden, &what);
    }
    for (method, uri, body) in operator_writes("adm_missing", "crd_missing", "rb_missing") {
        // The enrollment names no target: it would apply.
        if uri == OPERATORS {
            continue;
        }
        let what = format!("the security_admin {method} {uri}");
        let answer = fixture.send(Some(&key(SEC)), &method, &uri, &body).await;
        assert_wire_error(&answer, &not_found, &what);
    }
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the refused controls", &after, &controls);
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// Writes under the gate (202)

/// `adm_target`, the target of the gated operator writes
/// ([`seed_operator_target`]): an instance `auditor` (`rb_target`, not a
/// reader of any operation path) with `crd_target`, and the disabled
/// `auditor` binding `rb_target_off` of `ten_b`, at revision 1.
const TARGET: u8 = 0x52;

/// [`TARGET`]'s rows (the other tests' views stay as they were).
async fn seed_operator_target(pool: &PgPool) {
    operator(pool, "target", TARGET, AdminRole::Auditor, None).await;
    let binding = registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: "rb_target_off".into(),
            admin_id: "adm_target".into(),
            role: AdminRole::Auditor,
            tenant_id: Some("ten_b".into()),
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!(binding.revision, 1);
}

/// The approve body that echoes `operation`, as its reads return it.
fn echo(operation: &Value) -> String {
    json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    })
    .to_string()
}

/// The ID of `operation`.
fn id_of(operation: &Value) -> &str {
    operation["id"].as_str().unwrap()
}

/// What an answer outside `operation`'s path must not carry: its ID, its
/// digest, and every string of its plan but a tenant ID and a role name
/// (which the path's own answers carry anyway): the IDs the plan holds
/// (generated ones included), the requester's credential, the key, the
/// fingerprint, the names.
fn pending_traces(operation: &Value) -> Vec<String> {
    let mut traces = vec![
        id_of(operation).to_owned(),
        operation["request_digest"].as_str().unwrap().to_owned(),
    ];
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    for value in plan.as_object().unwrap().values() {
        let Some(text) = value.as_str() else {
            continue;
        };
        let common = ["ten_a", "ten_b", "enabled", "disabled"].contains(&text)
            || text.parse::<AdminRole>().is_ok();
        if !common {
            traces.push(text.to_owned());
        }
    }
    traces
}

/// Neither the body nor a header of `answer` carries any of `traces`.
#[track_caller]
fn assert_no_pending_trace(answer: &Answer, traces: &[String], what: &str) {
    let body = String::from_utf8(answer.body.to_vec()).unwrap();
    for trace in traces {
        assert!(
            !body.contains(trace.as_str()),
            "{what}: the body shows {trace:?}: {body}"
        );
        for value in answer.headers.values() {
            let value = value.to_str().unwrap();
            assert!(
                !value.contains(trace.as_str()),
                "{what}: a header shows {trace:?}"
            );
        }
    }
}

/// `before` and `after` differ in the operation and audit tables only
/// (`administrative_operation`, `audit_event`, `audit_chain_head`), and the
/// audit chain moved by `events`: a pending write wrote its operation and
/// its `administrative_operation.create` event, and no target object.
#[track_caller]
fn assert_only_operations_written(before: &Ledger, after: &Ledger, events: i64, what: &str) {
    assert_eq!(after.head, before.head + events, "{what}: the audit chain");
    assert_eq!(
        after.tables.len(),
        before.tables.len(),
        "{what}: the tables"
    );
    let written = [
        "administrative_operation",
        "audit_chain_head",
        "audit_event",
    ];
    for (old, new) in before.tables.iter().zip(&after.tables) {
        assert_eq!(old.0, new.0, "{what}: the tables");
        if written.contains(&new.0.as_str()) {
            continue;
        }
        assert!(old == new, "{what}: a write in the table {}", new.0);
    }
}

impl Fixture {
    /// `answer` is a gated write's 202: JSON with the catalogue's
    /// `Cache-Control`, exactly `{"result":"pending","operation":{...}}`,
    /// the operation pending at revision 1, of `kind`, of `tenant` (`None`:
    /// the instance) and requested by `actor`. The operation is returned.
    #[track_caller]
    fn assert_pending(
        &self,
        answer: &Answer,
        (kind, tenant, actor): (&str, Option<&str>, &str),
        what: &str,
    ) -> Value {
        assert_eq!(
            answer.status,
            StatusCode::ACCEPTED,
            "{what}: {:?}",
            answer.body
        );
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        let json = answer.json();
        let members: Vec<&String> = json.as_object().unwrap().keys().collect();
        assert_eq!(members, ["operation", "result"], "{what}");
        assert_eq!(json["result"], "pending", "{what}");
        let operation = json["operation"].clone();
        assert_eq!(operation["kind"], kind, "{what}");
        assert_eq!(operation["tenant_id"], json!(tenant), "{what}");
        assert_eq!(operation["actor_id"], actor, "{what}");
        assert_eq!(operation["outcome"], "pending", "{what}");
        assert_eq!(operation["revision"], 1, "{what}");
        operation
    }

    /// Turns `widening_second_approver` on over the wire, as operators do:
    /// the instance `security_admin`'s toggle at the bootstrapped policy's
    /// revision 1 is a pending `instance_security_policy_update` (202), and
    /// `adm_sec_two` ([`SEC_TWO`], which the caller seeds) approves it (200:
    /// the policy, exactly its six members, the flag on, revision 2, the
    /// audit sink's two members present and `null`).
    async fn gate_on(&self) {
        let body = json!({"widening_second_approver": true, "expected_revision": 1}).to_string();
        let what = "the toggle on";
        let answer = self
            .send(
                Some(&key(SEC)),
                &Method::PATCH,
                INSTANCE_SECURITY_POLICY,
                &body,
            )
            .await;
        let toggle = self.assert_pending(
            &answer,
            ("instance_security_policy_update", None, "adm_first"),
            what,
        );
        let uri = format!("{}/approve", instance_op_uri(id_of(&toggle)));
        let answer = self
            .send(Some(&key(SEC_TWO)), &Method::POST, &uri, &echo(&toggle))
            .await;
        let json = self.assert_ok(&answer, what);
        assert_eq!(json["result"], "applied", "{what}");
        let policy = &json["object"];
        assert_policy_members(policy, what);
        assert_no_audit_sink(policy, what);
        assert_eq!(policy["widening_second_approver"], true, "{what}");
        assert_eq!(policy["single_actor_mode"], false, "{what}");
        assert_eq!(policy["revision"], 2, "{what}");
    }

    /// The reader `seed` lists `uri`: 200, exactly the operations `ids`,
    /// in that order, each of `pending` (by ID) as its 202 gave it.
    async fn assert_lists_pending(
        &self,
        seed: u8,
        uri: &str,
        ids: &[String],
        pending: &BTreeMap<String, Value>,
        what: &str,
    ) {
        let what = format!("{what}: GET {uri}");
        let json = self.assert_ok(&self.get(seed, uri).await, &what);
        let operations = json["operations"].as_array().expect("operations");
        let listed: Vec<&str> = operations.iter().map(id_of).collect();
        assert_eq!(listed, ids, "{what}");
        for operation in operations {
            if let Some(expected) = pending.get(id_of(operation)) {
                assert_eq!(operation, expected, "{what}");
            }
        }
        assert_eq!(json["next"], Value::Null, "{what}: next");
    }
}

/// The four gated operator writes, each well-formed and acknowledged, on
/// [`TARGET`]'s rows: the kind of the operation each is under the gate,
/// the method, the URI and the body. The enrollment and the credential add
/// of [`NEW_KEY`] (under the gate a request checks no unique key), a
/// `trust_admin` binding of `adm_target` in `ten_a` and the enable of
/// `rb_target_off` (`ten_b`'s) at revision 1: a tenant binding's operation
/// is an instance one too.
fn gated_operator_writes() -> [(&'static str, Method, &'static str, String); 4] {
    [
        ("operator_enroll", Method::POST, OPERATORS, key_body()),
        (
            "operator_credential_add",
            Method::POST,
            "/admin/v1/operators/adm_target/credentials",
            key_body(),
        ),
        (
            "operator_role_binding_create",
            Method::POST,
            OPERATOR_ROLES,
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
            status_body("enabled", 1),
        ),
    ]
}

/// The gated success path of the operator writes, for what the wire then
/// shows of it. With `widening_second_approver` on (turned on over the
/// wire, [`Fixture::gate_on`]), the instance `security_admin`'s four gated
/// operator writes ([`gated_operator_writes`]) are each 202 with a pending
/// instance operation (`tenant_id` null), and that operation shows on the
/// instance path only:
///
/// - the instance path reads each, single and listed, to both instance
///   `security_admin`s, as the 202 gave it (the control);
/// - on a tenant path, the operation is the operation that does not exist,
///   byte for byte: every tenant reader (both `trust_admin`s and the
///   `auditor` of `ten_a`, which reads every operation of its path, the
///   `trust_admin` and the `auditor` of `ten_b`) reading one on its own
///   tenant's path gets the 404 of `op_missing` there, and on the other
///   tenant's path, on `ten_zzz` and on the instance path the 403 of
///   `op_missing` there; the instance `security_admin` on `ten_a`'s,
///   `ten_b`'s and `ten_zzz`'s path the 404 of `op_missing`;
/// - every list the tenant readers get (their own tenant's, the other's,
///   `ten_zzz`'s, the instance's) and the instance `security_admin`'s
///   lists of the three tenant paths are, byte for byte, the answers from
///   before the writes;
/// - no tenant reader's answer and no tenant path's holds a trace of the
///   operations ([`pending_traces`]: the IDs, the digests, the plans' IDs,
///   keys and names);
/// - nothing is created: the three operator lists are byte for byte as
///   before, and the writes changed the operation and audit tables only.
///
/// `a48`'s wire tests (`a48_neg_an_operator_operation_found_on_the_instance_path_only`)
/// show the instance `security_admin`s' reads and writes of such an
/// operation on a tenant path; this one adds the tenant readers, the
/// lists, and that the object waits for its approval.
#[tokio::test]
async fn a49_neg_an_operator_write_pending_over_the_wire_shows_on_no_tenants_path() {
    let fixture = fixture().await;
    operator(
        &fixture.pool,
        "sec_two",
        SEC_TWO,
        AdminRole::SecurityAdmin,
        None,
    )
    .await;
    seed_operator_target(&fixture.pool).await;
    fixture.gate_on().await;

    // (who, seed, uri): every list a tenant reader gets, and the instance
    // `security_admin`'s lists of the tenant paths and of the operators.
    let mut lists: Vec<(&str, u8, String)> = Vec::new();
    for reader in &READERS {
        for tenant in [reader.tenant, reader.other, "ten_zzz"] {
            lists.push((reader.who, reader.seed, list_uri(tenant, "")));
        }
        lists.push((reader.who, reader.seed, "/admin/v1/operations".to_owned()));
    }
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        lists.push(("the security_admin", SEC, list_uri(tenant, "")));
    }
    for uri in [
        OPERATORS,
        OPERATOR_ROLES,
        "/admin/v1/operators/adm_target/credentials",
    ] {
        lists.push(("the security_admin", SEC, uri.to_owned()));
    }
    let mut before = Vec::new();
    for (_, seed, uri) in &lists {
        before.push(fixture.get(*seed, uri).await);
    }
    let ledger_before = ledger(&fixture.pool).await;

    let mut operations = Vec::new();
    for (kind, method, uri, body) in gated_operator_writes() {
        let what = format!("the security_admin {method} {uri}");
        let answer = fixture.send(Some(&key(SEC)), &method, uri, &body).await;
        operations.push(fixture.assert_pending(&answer, (kind, None, "adm_first"), &what));
    }
    let after = ledger(&fixture.pool).await;
    assert_only_operations_written(&ledger_before, &after, 4, "the gated operator writes");

    // The control: the instance path shows them, as the 202s gave them.
    let pending: BTreeMap<String, Value> = operations
        .iter()
        .map(|operation| (id_of(operation).to_owned(), operation.clone()))
        .collect();
    let mut instance: Vec<String> = pending.keys().cloned().collect();
    instance.push("op_i1".to_owned());
    instance.sort();
    for (who, seed) in [("the security_admin", SEC), ("adm_sec_two", SEC_TWO)] {
        for operation in &operations {
            let uri = instance_op_uri(id_of(operation));
            let read = fixture.get(seed, &uri).await;
            let json = fixture.assert_ok(&read, &format!("{who} GET {uri}"));
            assert_eq!(&json, operation, "{who} GET {uri}");
        }
        fixture
            .assert_lists_pending(seed, "/admin/v1/operations", &instance, &pending, who)
            .await;
    }

    // Every list is as it was, with no trace of them.
    let traces: Vec<String> = operations.iter().flat_map(pending_traces).collect();
    for ((who, seed, uri), earlier) in lists.iter().zip(&before) {
        let what = format!("{who} GET {uri}");
        let answer = fixture.get(*seed, uri).await;
        assert_eq!(&answer, earlier, "{what}: not the answer before the writes");
        if !uri.starts_with("/admin/v1/operator") {
            assert_no_pending_trace(&answer, &traces, &what);
        }
    }

    // A single read on a tenant path is the read of a missing operation.
    let mut probes: Vec<(&str, u8, String)> = Vec::new();
    for reader in &READERS {
        for tenant in [
            Some(reader.tenant),
            Some(reader.other),
            Some("ten_zzz"),
            None,
        ] {
            probes.push((
                reader.who,
                reader.seed,
                tenant.map_or_else(
                    || "/admin/v1/operations".to_owned(),
                    |tenant| format!("/admin/v1/tenants/{tenant}/operations"),
                ),
            ));
        }
    }
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        probes.push((
            "the security_admin",
            SEC,
            format!("/admin/v1/tenants/{tenant}/operations"),
        ));
    }
    let mut singles = 0;
    for (who, seed, path) in &probes {
        let reference = fixture.get(*seed, &format!("{path}/op_missing")).await;
        let code = if *seed == SEC || path.contains(&format!("/{}/", tenant_of(*seed))) {
            "not_found"
        } else {
            "forbidden"
        };
        assert_wire_error(
            &reference,
            &wire_error(code),
            &format!("{who} {path}/op_missing"),
        );
        for operation in &operations {
            let uri = format!("{path}/{}", id_of(operation));
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(*seed, &uri).await;
            assert_eq!(answer, reference, "{what}: not the read of a missing one");
            assert_no_pending_trace(&answer, &traces, &what);
            singles += 1;
        }
    }
    assert_eq!(singles, (READERS.len() * 4 + 3) * 4);
    assert_unchanged("the reads", &after, &ledger(&fixture.pool).await);
    fixture.drop().await;
}

/// The tenant of the tenant reader `seed` ([`READERS`]).
fn tenant_of(seed: u8) -> &'static str {
    READERS
        .iter()
        .find(|reader| reader.seed == seed)
        .map(|reader| reader.tenant)
        .unwrap_or_else(|| panic!("no tenant reader of {seed:#x}"))
}

/// The four gated tenant writes of `ten_a`'s `trust_admin`, each
/// well-formed and acknowledged: the kind of the operation each is under
/// the gate, the method, the URI and the body. A version create in
/// `ks_a1`, the enable of `kv_a2` (which the test disabled, so at revision
/// 2), a create of the source `a49-gated-source`, and a widening update of
/// the source `source` (its name changed, enabled) at revision 1.
fn gated_tenant_writes(source: &str) -> [(&'static str, Method, String, String); 4] {
    let [(_, create_uri, create), (_, update_uri, update)] = source_writes("ten_a", source);
    let mut create: Value = serde_json::from_str(&create).unwrap();
    create["name"] = json!("a49-gated-source");
    let mut update: Value = serde_json::from_str(&update).unwrap();
    update["name"] = json!("a49-source-renamed");
    update["status"] = json!("enabled");
    update["acknowledge_widening"] = json!(true);
    [
        (
            "trust_keyset_version_create",
            Method::POST,
            versions_uri("ten_a", "ks_a1"),
            create_body("kv_gated"),
        ),
        (
            "trust_keyset_version_enable",
            Method::PATCH,
            version_uri("ten_a", "ks_a2", "kv_a2"),
            status_body("enabled", 2),
        ),
        (
            "trust_source_create",
            Method::POST,
            create_uri,
            create.to_string(),
        ),
        (
            "trust_source_update",
            Method::PATCH,
            update_uri,
            update.to_string(),
        ),
    ]
}

/// The tenant-policy gate's success path, for what the wire then shows of
/// it. Before the gate, `ten_a`'s `trust_admin` creates a trust source
/// (201) and disables `kv_a2` (200), the rows its gated writes then name;
/// with `widening_second_approver` turned on over the wire
/// ([`Fixture::gate_on`]), its four widening writes
/// ([`gated_tenant_writes`]: a keyset version create and enable, a trust
/// source create and update) are each 202 with a pending operation of
/// `ten_a`, and:
///
/// - nothing is applied: the versions lists of `ks_a1` and `ks_a2` are byte
///   for byte as before, and the writes changed the operation and audit
///   tables only (no version, no source);
/// - on `ten_a`'s path, the requester, `ten_a`'s `auditor` and the instance
///   `security_admin` read each, single and listed, as the 202 gave it (the
///   control); `ten_a`'s other `trust_admin` gets the 404 of `op_missing`
///   and its list as before;
/// - `ten_b`'s `trust_admin` and `auditor` get, byte for byte, the answer
///   to `op_missing` (404 on `ten_b`'s path, 403 on `ten_a`'s and on
///   `ten_zzz`'s) and their lists of `ten_b`, `ten_a` and `ten_zzz` as
///   before; the instance `security_admin` gets the 404 of `op_missing` on
///   `ten_b`'s, `ten_zzz`'s and the instance path, and its lists there as
///   before;
/// - none of those answers holds a trace of the operations
///   ([`pending_traces`]) or of `ten_a` ([`assert_no_keyset_trace_of`]).
#[tokio::test]
async fn a49_neg_a_tenant_write_pending_over_the_wire_shows_on_its_tenants_path_only() {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    operator(
        &fixture.pool,
        "sec_two",
        SEC_TWO,
        AdminRole::SecurityAdmin,
        None,
    )
    .await;
    registry::test_support::create_egress_allowlist_entry(
        &fixture.pool,
        &NewEgressAllowlistEntry {
            id: "egr_a49".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: "https://issuer.example/.well-known/openid-configuration".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    // Before the gate: the source and the disabled version the gated
    // writes name, applied at once.
    let [(method, uri, body), _] = source_writes("ten_a", "tsrc_missing");
    let answer = fixture
        .send(Some(&key(TRUST_A)), &method, &uri, &body)
        .await;
    let source = fixture.assert_applied(&answer, StatusCode::CREATED, &uri);
    let source = source["id"].as_str().unwrap().to_owned();
    let uri = version_uri("ten_a", "ks_a2", "kv_a2");
    let answer = fixture
        .send(
            Some(&key(TRUST_A)),
            &Method::PATCH,
            &uri,
            &status_body("disabled", 1),
        )
        .await;
    fixture.assert_applied(&answer, StatusCode::OK, &uri);
    fixture.gate_on().await;

    // (who, seed, uri): the lists that must not move.
    let mut lists: Vec<(&str, u8, String)> = vec![
        (
            "ten_a's second trust_admin",
            SECOND_A,
            list_uri("ten_a", ""),
        ),
        (
            "ten_a's trust_admin",
            TRUST_A,
            versions_uri("ten_a", "ks_a1"),
        ),
        (
            "ten_a's trust_admin",
            TRUST_A,
            versions_uri("ten_a", "ks_a2"),
        ),
    ];
    for (who, seed) in [("ten_b's trust_admin", TRUST_B), ("ten_b's auditor", AUD_B)] {
        for tenant in ["ten_b", "ten_a", "ten_zzz"] {
            lists.push((who, seed, list_uri(tenant, "")));
        }
    }
    for tenant in ["ten_b", "ten_zzz"] {
        lists.push(("the security_admin", SEC, list_uri(tenant, "")));
    }
    lists.push(("the security_admin", SEC, "/admin/v1/operations".to_owned()));
    let mut before = Vec::new();
    for (_, seed, uri) in &lists {
        before.push(fixture.get(*seed, uri).await);
    }
    let ledger_before = ledger(&fixture.pool).await;

    let mut operations = Vec::new();
    for (kind, method, uri, body) in gated_tenant_writes(&source) {
        let what = format!("ten_a's trust_admin {method} {uri}");
        let answer = fixture
            .send(Some(&key(TRUST_A)), &method, &uri, &body)
            .await;
        let expected = (kind, Some("ten_a"), "adm_trust_a");
        operations.push(fixture.assert_pending(&answer, expected, &what));
    }
    let after = ledger(&fixture.pool).await;
    assert_only_operations_written(&ledger_before, &after, 4, "the gated tenant writes");

    // The control: `ten_a`'s readers of every operation and the requester
    // read them on `ten_a`'s path, as the 202s gave them.
    let pending: BTreeMap<String, Value> = operations
        .iter()
        .map(|operation| (id_of(operation).to_owned(), operation.clone()))
        .collect();
    for (who, seed, seeded) in [
        ("ten_a's trust_admin", TRUST_A, &["op_a1", "op_c1"][..]),
        ("ten_a's auditor", AUD_A, all_of("ten_a")),
        ("the security_admin", SEC, all_of("ten_a")),
    ] {
        for operation in &operations {
            let uri = op_uri("ten_a", id_of(operation));
            let json = fixture.assert_ok(&fixture.get(seed, &uri).await, &uri);
            assert_eq!(&json, operation, "{who} GET {uri}");
        }
        let mut ids: Vec<String> = pending.keys().cloned().collect();
        ids.extend(seeded.iter().map(|id| (*id).to_owned()));
        ids.sort();
        fixture
            .assert_lists_pending(seed, &list_uri("ten_a", ""), &ids, &pending, who)
            .await;
    }

    // Every other list is as it was; outside `ten_a`, with no trace.
    let traces: Vec<String> = operations.iter().flat_map(pending_traces).collect();
    for ((who, seed, uri), earlier) in lists.iter().zip(&before) {
        let what = format!("{who} GET {uri}");
        let answer = fixture.get(*seed, uri).await;
        assert_eq!(&answer, earlier, "{what}: not the answer before the writes");
        // The requester's versions lists name its keysets and versions,
        // which the plans name too.
        if *seed != TRUST_A {
            assert_no_pending_trace(&answer, &traces, &what);
        }
        if *seed != SECOND_A && *seed != TRUST_A {
            assert_no_keyset_trace_of(&answer, "ten_a", &what);
        }
    }

    // A single read where the reader does not read them is the read of a
    // missing operation.
    let probes = [
        ("ten_a's second trust_admin", SECOND_A, "ten_a", "not_found"),
        ("ten_b's trust_admin", TRUST_B, "ten_b", "not_found"),
        ("ten_b's trust_admin", TRUST_B, "ten_a", "forbidden"),
        ("ten_b's trust_admin", TRUST_B, "ten_zzz", "forbidden"),
        ("ten_b's auditor", AUD_B, "ten_b", "not_found"),
        ("ten_b's auditor", AUD_B, "ten_a", "forbidden"),
        ("ten_b's auditor", AUD_B, "ten_zzz", "forbidden"),
        ("the security_admin", SEC, "ten_b", "not_found"),
        ("the security_admin", SEC, "ten_zzz", "not_found"),
        ("the security_admin", SEC, "instance", "not_found"),
    ];
    let mut singles = 0;
    for (who, seed, tenant, code) in probes {
        let uri_of = |id: &str| match tenant {
            "instance" => instance_op_uri(id),
            tenant => op_uri(tenant, id),
        };
        let reference = fixture.get(seed, &uri_of("op_missing")).await;
        let what = format!("{who} GET {}", uri_of("op_missing"));
        assert_wire_error(&reference, &wire_error(code), &what);
        for operation in &operations {
            let uri = uri_of(id_of(operation));
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(seed, &uri).await;
            assert_eq!(answer, reference, "{what}: not the read of a missing one");
            assert_no_pending_trace(&answer, &traces, &what);
            if seed != SECOND_A {
                assert_no_keyset_trace_of(&answer, "ten_a", &what);
            }
            singles += 1;
        }
    }
    assert_eq!(singles, probes.len() * 4);
    assert_unchanged("the reads", &after, &ledger(&fixture.pool).await);
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The trust source reads

/// The trust sources list (the `GET` of `TRUST_SOURCES`) of `tenant`, with
/// `query` (empty for none).
fn sources_read_uri(tenant: &str, query: &str) -> String {
    let uri = TRUST_SOURCES.replace("{tenant}", tenant);
    if query.is_empty() {
        uri
    } else {
        format!("{uri}?{query}")
    }
}

/// The single read (the `GET` of `TRUST_SOURCE`) of `tenant`'s `source`.
fn source_read_uri(tenant: &str, source: &str) -> String {
    TRUST_SOURCE
        .replace("{tenant}", tenant)
        .replace("{source}", source)
}

/// The sources the read tests add to [`SOURCES`] ([`seed_read_sources`]):
/// `(tenant, ID, status)`. With [`SOURCES`], `ten_a` holds `tsrc_a1`,
/// `tsrc_a2` (disabled) and `tsrc_c1`, and `ten_b` `tsrc_b1` and `tsrc_b2`
/// (disabled): by ID byte-wise `ten_b`'s fall between `ten_a`'s second and
/// third, so each tenant's IDs as a cursor fall inside the other's list.
const READ_SOURCES: [(&str, &str, Status); 3] = [
    ("ten_a", "tsrc_a2", Status::Disabled),
    ("ten_a", "tsrc_c1", Status::Enabled),
    ("ten_b", "tsrc_b2", Status::Disabled),
];

/// The IDs of `tenant`'s sources in the read tests ([`SOURCES`] and
/// [`READ_SOURCES`]), by ID byte-wise.
fn read_sources_of(tenant: &str) -> Vec<&'static str> {
    let mut ids: Vec<&str> = SOURCES
        .iter()
        .map(|(owner, id)| (*owner, *id))
        .chain(READ_SOURCES.iter().map(|(owner, id, _)| (*owner, *id)))
        .filter(|(owner, _)| *owner == tenant)
        .map(|(_, id)| id)
        .collect();
    ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    ids
}

/// The stored status of the read tests' source `id` ([`SOURCES`] are
/// enabled).
fn read_status(id: &str) -> &'static str {
    match READ_SOURCES.iter().find(|(_, source, _)| *source == id) {
        Some((_, _, status)) => status.as_str(),
        None => "enabled",
    }
}

/// The host of every URL of a source [`seed_read_source`] writes in
/// `tenant`: its issuer, discovery URL and audience name the tenant, so a
/// body that showed one of them would show it.
fn read_host(tenant: &str) -> String {
    format!("{}.issuer.example", tenant.replace('_', "-"))
}

/// The discovery URL of a source [`seed_read_source`] writes in `tenant`.
fn read_discovery(tenant: &str) -> String {
    format!(
        "https://{}/.well-known/openid-configuration",
        read_host(tenant)
    )
}

/// The name of the source `id` that [`seed_read_source`] writes in
/// `tenant`.
fn read_name(tenant: &str, id: &str) -> String {
    format!("a49-read-{id}-of-{tenant}")
}

/// The enabled egress allowlist entries of [`read_discovery`] of both
/// tenants (the database's backstop refuses a source without one).
async fn seed_read_entries(pool: &PgPool) {
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_egress_allowlist_entry(
            pool,
            &NewEgressAllowlistEntry {
                id: format!("egr_a49_read_{tenant}"),
                purpose: EgressPurpose::OidcDiscovery,
                exact_destination: read_discovery(tenant),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
}

/// Writes the `oidc_discovery` source `id` of `tenant` with `status`, at
/// revision 1, with `registry::test_support`'s unaudited writer: named
/// [`read_name`], its issuer, discovery URL and audience on
/// [`read_host`], and a `proof_bounds` of `{"pad": "x…x"}` with `pad`
/// bytes of pad (`{}` for none). Needs [`seed_read_entries`].
async fn seed_read_source(pool: &PgPool, tenant: &str, id: &str, status: Status, pad: usize) {
    let mut proof_bounds = JsonObject::new();
    if pad > 0 {
        proof_bounds.insert("pad".into(), json!("x".repeat(pad)));
    }
    insert_source(
        pool,
        NewTrustSource {
            id: id.into(),
            tenant_id: tenant.into(),
            name: read_name(tenant, id),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: format!("https://{}", read_host(tenant)),
            discovery_url: Some(read_discovery(tenant)),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec![format!("https://{}/audience", read_host(tenant))],
            algorithms: Some(vec!["ES256".into()]),
            proof_bounds,
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::SingleUse,
            status,
        },
    )
    .await;
}

/// [`seed_sources`], then [`READ_SOURCES`] ([`seed_read_source`], no pad).
async fn seed_read_sources(pool: &PgPool) {
    seed_sources(pool).await;
    seed_read_entries(pool).await;
    for (tenant, id, status) in READ_SOURCES {
        seed_read_source(pool, tenant, id, status, 0).await;
    }
}

/// [`assert_no_source_trace_of`] `tenant`, and neither the ID, the name nor
/// [`read_host`] of any of `ids`, `tenant`'s sources.
#[track_caller]
fn assert_no_read_trace_of(answer: &Answer, tenant: &str, ids: &[&str], what: &str) {
    assert_no_source_trace_of(answer, tenant, what);
    let body = String::from_utf8(answer.body.to_vec()).unwrap();
    let mut traces = vec![read_host(tenant)];
    for id in ids {
        traces.extend([(*id).to_owned(), read_name(tenant, id)]);
    }
    for trace in traces {
        assert!(
            !body.contains(&trace),
            "{what}: the body shows {trace} of {tenant}"
        );
    }
}

/// The IDs of `sources`, in order.
fn source_ids(sources: &[Value]) -> Vec<&str> {
    sources.iter().map(id_of).collect()
}

impl Fixture {
    /// `answer` is a trust sources list's 200: JSON with the catalogue's
    /// `Cache-Control`, of the members `next` and `sources` only, which are
    /// returned.
    #[track_caller]
    fn assert_sources(&self, answer: &Answer, what: &str) -> (Vec<Value>, Value) {
        let json = self.assert_ok(answer, what);
        assert_eq!(members_of(&json), ["next", "sources"], "{what}");
        let sources = json["sources"].as_array().expect("sources").clone();
        (sources, json["next"].clone())
    }
}

/// Each tenant's `trust_admin`s list, page and read their own trust
/// sources, and only those. The list of each tenant (`ten_a`'s two
/// `trust_admin`s get the same bytes) is 200 with exactly its sources by ID
/// byte-wise, enabled and disabled alike, each of its tenant at revision 1,
/// and `next` `null`; each listed source is the very object its single read
/// answers, and a query on the single read (well-formed or not) is ignored,
/// the same bytes (as an operation read ignores one). Paged with `limit=1`,
/// each page is the next source and its `next` that source's ID while a
/// source follows it, `null` on the last; the page after the last is empty
/// with `next` `null`; a full page with nothing behind it has `next`
/// `null`, one source short of it its last ID. No body shows an ID, name,
/// issuer, destination or audience of the other tenant's sources, nor any
/// other trace of the other tenant. No read writes anything. The tenant's
/// status is not read: once `ten_a` is disabled, its `trust_admin`s read
/// the same bytes.
#[tokio::test]
async fn a49_pos_each_trust_admin_lists_pages_and_reads_its_own_trust_sources() {
    let fixture = fixture().await;
    seed_read_sources(&fixture.pool).await;
    let tenants = [
        (
            "ten_a",
            "ten_b",
            vec![
                ("ten_a's trust_admin", TRUST_A),
                ("ten_a's second trust_admin", SECOND_A),
            ],
        ),
        ("ten_b", "ten_a", vec![("ten_b's trust_admin", TRUST_B)]),
    ];
    let before = ledger(&fixture.pool).await;
    // (who, seed, URI) and the answer, for ten_a, read again once it is
    // disabled.
    let mut ten_a_answers: Vec<(String, u8, String, Answer)> = Vec::new();
    for (tenant, other, readers) in &tenants {
        let ids = read_sources_of(tenant);
        let other_ids = read_sources_of(other);
        let mut first: Option<Answer> = None;
        for (who, seed) in readers {
            let mut record = |uri: &str, answer: &Answer| {
                if *tenant == "ten_a" {
                    ten_a_answers.push(((*who).to_owned(), *seed, uri.to_owned(), answer.clone()));
                }
            };
            let uri = sources_read_uri(tenant, "");
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(*seed, &uri).await;
            let (sources, next) = fixture.assert_sources(&answer, &what);
            assert_eq!(source_ids(&sources), ids, "{what}");
            for source in &sources {
                let id = id_of(source);
                assert_eq!(
                    [&source["tenant_id"], &source["status"]],
                    [*tenant, read_status(id)],
                    "{what}: {id}"
                );
                assert_eq!(source["revision"], 1, "{what}: {id}");
            }
            assert_eq!(next, Value::Null, "{what}: next");
            assert_no_read_trace_of(&answer, other, &other_ids, &what);
            let first = first.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the tenant's one page");
            record(&uri, &answer);

            // Each listed source is its single read; a query there is
            // ignored.
            for source in &sources {
                let uri = source_read_uri(tenant, id_of(source));
                let what = format!("{who} GET {uri}");
                let single = fixture.get(*seed, &uri).await;
                assert_eq!(&fixture.assert_ok(&single, &what), source, "{what}");
                assert_no_read_trace_of(&single, other, &other_ids, &what);
                for query in ["limit=1", "after=zzz", "x=1&limit=x&limit=y", "after=a%00b"] {
                    let uri = format!("{uri}?{query}");
                    let answer = fixture.get(*seed, &uri).await;
                    assert_eq!(answer, single, "{who} GET {uri}: the query was not ignored");
                }
                record(&uri, &single);
            }

            // Paged one at a time.
            let mut after: Option<&str> = None;
            for (position, id) in ids.iter().enumerate() {
                let query = match after {
                    Some(after) => format!("limit=1&after={after}"),
                    None => "limit=1".to_owned(),
                };
                let uri = sources_read_uri(tenant, &query);
                let what = format!("{who} GET {uri}");
                let answer = fixture.get(*seed, &uri).await;
                let (page, next) = fixture.assert_sources(&answer, &what);
                assert_eq!(page, [sources[position].clone()], "{what}");
                let want_next = if position + 1 < ids.len() {
                    json!(id)
                } else {
                    Value::Null
                };
                assert_eq!(next, want_next, "{what}: next");
                assert_no_read_trace_of(&answer, other, &other_ids, &what);
                after = Some(id);
            }
            let uri = sources_read_uri(tenant, &format!("limit=1&after={}", after.unwrap()));
            let what = format!("{who} GET {uri}");
            let (page, next) = fixture.assert_sources(&fixture.get(*seed, &uri).await, &what);
            assert!(page.is_empty(), "{what}: {page:?}");
            assert_eq!(next, Value::Null, "{what}: next");

            // A full page with nothing behind it, and one source short.
            let full = ids.len();
            for (limit, listed, next) in [
                (full, &ids[..], Value::Null),
                (full - 1, &ids[..full - 1], json!(ids[full - 2])),
            ] {
                let uri = sources_read_uri(tenant, &format!("limit={limit}"));
                let what = format!("{who} GET {uri}");
                let answer = fixture.get(*seed, &uri).await;
                let (page, got) = fixture.assert_sources(&answer, &what);
                assert_eq!(source_ids(&page), listed, "{what}");
                assert_eq!(got, next, "{what}: next");
            }
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the trust source reads", &before, &after);

    // A disabled tenant's sources stay readable, the same bytes.
    let disabled = registry::test_support::update_tenant(
        &fixture.pool,
        "ten_a",
        1,
        &TenantPatch {
            name: None,
            status: Some(Status::Disabled),
        },
    )
    .await
    .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let before = ledger(&fixture.pool).await;
    assert!(ten_a_answers.len() > 4, "{}", ten_a_answers.len());
    for (who, seed, uri, answer) in &ten_a_answers {
        let again = fixture.get(*seed, uri).await;
        assert_eq!(&again, answer, "{who} GET {uri} in the disabled tenant");
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the reads of a disabled tenant", &before, &after);
    fixture.drop().await;
}

/// The trust source reads tell a tenant's `trust_admin` nothing of another
/// tenant's sources.
///
/// - On the other tenant's path and on unknown-tenant forms (`TEN_B`,
///   `Ten_a`, `ten_b%20`, `ten_` with a Cyrillic `а`), the list (no query,
///   `limit=1`, and the other tenant's first source as the cursor) and the
///   single read of each of the other tenant's sources, of the caller's own
///   first source and of `tsrc_missing` are byte for byte the 403
///   `forbidden` of the same read on `ten_zzz`, a tenant that does not
///   exist: the binding is checked before any row is read.
/// - On the caller's own path, the single read of each of the other
///   tenant's sources and of the near-miss IDs of [`foreign_source_ids`]
///   (case, padded, look-alike, truncated and extended forms of the other
///   tenant's source and of the caller's own, and the other tenant's tenant
///   and operation IDs) is byte for byte the 404 `not_found` of
///   `tsrc_missing` there: the source is read by the path's tenant and its
///   ID.
/// - On the caller's own list, each of the other tenant's source IDs as the
///   cursor `after` is a plain ID compared byte-wise, as any string is
///   (`ListQuery::page`, the tenant-bound page of `list_trust_source_page`):
///   the page after it is the caller's sources after it, byte for byte the
///   page after the ID just behind it that no tenant holds (`<id>0`). That
///   a cursor is a position and not a lookup is inferred, not
///   contract-stated (as for the keyset versions read's cursor).
///
/// No answer holds a trace of the other tenant or of its sources, and the
/// whole database is as it was.
#[tokio::test]
async fn a49_neg_a_trust_source_read_across_tenants_is_the_answer_to_a_missing_tenant_or_source() {
    let fixture = fixture().await;
    seed_read_sources(&fixture.pool).await;
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let before = ledger(&fixture.pool).await;
    let callers = [
        ("ten_a's trust_admin", TRUST_A, "ten_a", "ten_b"),
        ("ten_b's trust_admin", TRUST_B, "ten_b", "ten_a"),
    ];
    let tenants = |other| [other, "TEN_B", "Ten_a", "ten_b%20", "ten_%D0%B0"];
    let mut first_403: Option<Answer> = None;
    let mut forbidden_probes = 0;
    let mut missing_probes = 0;
    let mut cursors = 0;
    for (who, seed, own, other) in callers {
        let own_ids = read_sources_of(own);
        let other_ids = read_sources_of(other);
        let reads = |tenant: &str| {
            let mut uris = vec![
                sources_read_uri(tenant, ""),
                sources_read_uri(tenant, "limit=1"),
                sources_read_uri(tenant, &format!("after={}", other_ids[0])),
            ];
            uris.extend(other_ids.iter().map(|id| source_read_uri(tenant, id)));
            uris.push(source_read_uri(tenant, own_ids[0]));
            uris.push(source_read_uri(tenant, "tsrc_missing"));
            uris
        };

        // Another tenant's path, and tenants that do not exist: the 403.
        let mut references = Vec::new();
        for uri in reads("ten_zzz") {
            let answer = fixture.get(seed, &uri).await;
            let what = format!("{who} GET {uri}");
            assert_wire_error(&answer, &forbidden, &what);
            let first = first_403.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the one 403");
            references.push(answer);
        }
        for tenant in tenants(other) {
            for (uri, reference) in reads(tenant).iter().zip(&references) {
                let what = format!("{who} GET {uri}");
                let answer = fixture.get(seed, uri).await;
                assert_eq!(
                    &answer, reference,
                    "{what}: not the 403 of an unknown tenant"
                );
                assert_no_read_trace_of(&answer, other, &other_ids, &what);
                forbidden_probes += 1;
            }
        }

        // The caller's own path, a source it does not hold: the 404.
        let reference_uri = source_read_uri(own, "tsrc_missing");
        let reference = fixture.get(seed, &reference_uri).await;
        assert_wire_error(
            &reference,
            &not_found,
            &format!("{who} GET {reference_uri}"),
        );
        let mut foreign: Vec<String> = other_ids.iter().map(|id| (*id).to_owned()).collect();
        foreign.extend(foreign_source_ids(own, other));
        for id in &foreign {
            let uri = source_read_uri(own, id);
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(seed, &uri).await;
            assert_eq!(answer, reference, "{what}: not the 404 of a missing one");
            assert_no_read_trace_of(&answer, other, &other_ids, &what);
            missing_probes += 1;
        }

        // The other tenant's IDs as the cursor of the caller's own list.
        for cursor in &other_ids {
            let expected: Vec<&str> = own_ids
                .iter()
                .copied()
                .filter(|id| id.as_bytes() > cursor.as_bytes())
                .collect();
            let missing_uri = sources_read_uri(own, &format!("after={cursor}0"));
            let missing = fixture.get(seed, &missing_uri).await;
            let what = format!("{who} GET {missing_uri}");
            let (page, next) = fixture.assert_sources(&missing, &what);
            assert_eq!(source_ids(&page), expected, "{what}");
            assert_eq!(next, Value::Null, "{what}: next");
            let uri = sources_read_uri(own, &format!("after={cursor}"));
            let what = format!("{who} GET {uri}");
            let answer = fixture.get(seed, &uri).await;
            assert_eq!(answer, missing, "{what}: not the page after a missing ID");
            assert_no_read_trace_of(&answer, other, &other_ids, &what);
            cursors += usize::from(!expected.is_empty());
        }
    }
    // Per tenant form, three lists and the single reads of the other
    // tenant's sources (two of ten_b's, three of ten_a's), the caller's own
    // and a missing one.
    assert_eq!(forbidden_probes, 5 * (3 + 2 + 2) + 5 * (3 + 3 + 2));
    assert_eq!(
        missing_probes,
        2 + 3 + 2 * foreign_source_ids("ten_a", "ten_b").len()
    );
    // ten_b's two IDs fall before ten_a's `tsrc_c1`; ten_a's first two
    // before ten_b's sources: four cursors with a page behind them.
    assert_eq!(cursors, 4);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the trust source reads across tenants", &before, &after);
    fixture.drop().await;
}

/// Without a usable peer the trust source reads are one 401
/// `unauthenticated`, byte for byte the 401 of an operation list without a
/// peer: with no peer and with a verified key that names no credential, on
/// `ten_a`'s, `ten_b`'s and an unknown tenant's path, for the list (with and
/// without a query) and the single read of either tenant's source and of a
/// missing one. The credential is decided before any row is read, so a
/// missing source is no 404 here. Nothing is written. The controls: usable
/// credentials get the 403 (another tenant's path, a tenant that does not
/// exist, the tenant's `auditor`), the 404 (a missing source) or the 200 of
/// their authority there, not the 401.
#[tokio::test]
async fn a49_neg_the_trust_source_reads_without_a_usable_peer_are_one_401() {
    let fixture = fixture().await;
    seed_read_sources(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    let mut probed = 0;
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        let mut uris = vec![
            sources_read_uri(tenant, ""),
            sources_read_uri(tenant, "limit=1&after=tsrc_a1"),
        ];
        uris.extend(
            ["tsrc_a1", "tsrc_b1", "tsrc_missing"]
                .iter()
                .map(|source| source_read_uri(tenant, source)),
        );
        for uri in &uris {
            for (who, peer) in [
                ("no peer", None),
                ("an unenrolled key", Some(unenrolled.as_str())),
            ] {
                let what = format!("GET {uri} with {who}");
                let answer = get_with(&fixture.router, peer, uri, &[]).await;
                assert_wire_error(&answer, &unauthenticated, &what);
                assert_eq!(answer, reference, "{what}: not the 401 of a read");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, 3 * 5 * 2);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a trust source read without a usable peer", &before, &after);

    // The controls: usable credentials are not 401 on these routes.
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    for (who, seed, uri, expected) in [
        (
            "ten_a's trust_admin",
            TRUST_A,
            sources_read_uri("ten_b", ""),
            &forbidden,
        ),
        (
            "ten_a's trust_admin",
            TRUST_A,
            source_read_uri("ten_zzz", "tsrc_a1"),
            &forbidden,
        ),
        (
            "ten_a's auditor",
            AUD_A,
            sources_read_uri("ten_a", ""),
            &forbidden,
        ),
        (
            "ten_a's auditor",
            AUD_A,
            source_read_uri("ten_a", "tsrc_a1"),
            &forbidden,
        ),
        (
            "ten_a's trust_admin",
            TRUST_A,
            source_read_uri("ten_a", "tsrc_missing"),
            &not_found,
        ),
    ] {
        let answer = fixture.get(seed, &uri).await;
        assert_wire_error(&answer, expected, &format!("{who} GET {uri}"));
    }
    let uri = sources_read_uri("ten_a", "");
    let what = format!("ten_a's trust_admin GET {uri}");
    let (sources, _) = fixture.assert_sources(&fixture.get(TRUST_A, &uri).await, &what);
    assert_eq!(source_ids(&sources), read_sources_of("ten_a"), "{what}");
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the controls", &after, &controls);
    fixture.drop().await;
}

/// The bytes of the object of an applied write's body,
/// `{"result":"applied","object":<object>}`, as the body wrote them.
#[track_caller]
fn written_object<'a>(answer: &'a Answer, what: &str) -> &'a [u8] {
    let body = &answer.body[..];
    let prefix = br#"{"result":"applied","object":"#;
    assert!(
        body.starts_with(prefix) && body.ends_with(b"}"),
        "{what}: {:?}",
        answer.body
    );
    &body[prefix.len()..body.len() - 1]
}

/// The fifteen mutable members of `object` (a source as a write answers
/// it), with `changes` applied, at `revision`, and the acknowledgement
/// when `acknowledge`: a full-replace update body.
fn replace_body(
    object: &Value,
    changes: &[(&str, Value)],
    revision: i64,
    acknowledge: bool,
) -> String {
    let mut body = json!({"expected_revision": revision});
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

impl Fixture {
    /// `ten_a`'s `trust_admin`'s trust source write `method uri body`,
    /// applied with `status`; then its single read of the written source,
    /// which must be byte for byte the object the write answered (and so
    /// member for member), writing nothing. The object is returned.
    async fn write_and_read_source(
        &self,
        method: Method,
        uri: &str,
        body: &str,
        status: StatusCode,
    ) -> Value {
        let what = format!("ten_a's trust_admin {method} {uri} {body}");
        let answer = self.send(Some(&key(TRUST_A)), &method, uri, body).await;
        let object = self.assert_applied(&answer, status, &what);
        let written = written_object(&answer, &what);
        assert_eq!(
            serde_json::from_slice::<Value>(written).unwrap(),
            object,
            "{what}"
        );
        let read_uri = source_read_uri("ten_a", id_of(&object));
        let before = ledger(&self.pool).await;
        let read = self.get(TRUST_A, &read_uri).await;
        let read_what = format!("ten_a's trust_admin GET {read_uri} after {what}");
        let json = self.assert_ok(&read, &read_what);
        assert_eq!(members_of(&json), members_of(&object), "{read_what}");
        assert_eq!(json, object, "{read_what}");
        assert_eq!(
            &read.body[..],
            written,
            "{read_what}: not the write's bytes"
        );
        assert_unchanged(&read_what, &before, &ledger(&self.pool).await);
        object
    }
}

/// A trust source reads as the object its last write answered: one type
/// (`SourceObject` of `admin_http::objects`) builds both. After each applied write of `ten_a`'s `trust_admin` (a
/// create of an enabled source, 201; a create of a disabled one, 201; a
/// widening full replace, a rename, acknowledged, 200; the disable-only full
/// replace of the renamed source, 200; the short disable of the seeded
/// `tsrc_a1`, 200), the single read of the written source is 200 with the
/// bare object, byte for byte the `object` the write's body held (so the
/// same members, in the same order, with the same values), and writes
/// nothing. The list then holds each of `ten_a`'s sources by ID, each
/// element the object of that source's last write and the single read of
/// it, two of them disabled.
#[tokio::test]
async fn a49_pos_a_trust_source_reads_as_the_object_its_write_answered() {
    let fixture = fixture().await;
    seed_sources(&fixture.pool).await;
    let [(post, create_uri, create), _] = source_writes("ten_a", "tsrc_a1");
    let mut objects: BTreeMap<String, Value> = BTreeMap::new();

    let created = fixture
        .write_and_read_source(post.clone(), &create_uri, &create, StatusCode::CREATED)
        .await;
    assert_eq!(
        [&created["status"], &created["name"]],
        ["enabled", "a49-source"]
    );
    let mut off: Value = serde_json::from_str(&create).unwrap();
    off["name"] = json!("a49-source-off");
    off["status"] = json!("disabled");
    let off = fixture
        .write_and_read_source(post, &create_uri, &off.to_string(), StatusCode::CREATED)
        .await;
    assert_eq!(off["status"], "disabled");
    objects.insert(id_of(&off).to_owned(), off);

    let uri = source_read_uri("ten_a", id_of(&created));
    let renamed = fixture
        .write_and_read_source(
            Method::PATCH,
            &uri,
            &replace_body(&created, &[("name", json!("a49-source-renamed"))], 1, true),
            StatusCode::OK,
        )
        .await;
    assert_eq!(renamed["name"], "a49-source-renamed");
    assert_eq!(renamed["revision"], 2);
    let disabled = fixture
        .write_and_read_source(
            Method::PATCH,
            &uri,
            &replace_body(&renamed, &[("status", json!("disabled"))], 2, false),
            StatusCode::OK,
        )
        .await;
    assert_eq!(disabled["status"], "disabled");
    assert_eq!(disabled["revision"], 3);
    objects.insert(id_of(&disabled).to_owned(), disabled);

    let short = fixture
        .write_and_read_source(
            Method::PATCH,
            &source_read_uri("ten_a", "tsrc_a1"),
            &short_disable(1),
            StatusCode::OK,
        )
        .await;
    assert_eq!([&short["id"], &short["status"]], ["tsrc_a1", "disabled"]);
    assert_eq!(short["revision"], 2);
    objects.insert("tsrc_a1".to_owned(), short);

    // The list: each source as its last write answered it, by ID byte-wise
    // (`BTreeMap` orders `String`s byte-wise), each its single read.
    let before = ledger(&fixture.pool).await;
    let uri = sources_read_uri("ten_a", "");
    let what = format!("ten_a's trust_admin GET {uri}");
    let (sources, next) = fixture.assert_sources(&fixture.get(TRUST_A, &uri).await, &what);
    assert_eq!(next, Value::Null, "{what}: next");
    let expected: Vec<Value> = objects.values().cloned().collect();
    assert_eq!(sources, expected, "{what}");
    for source in &sources {
        let uri = source_read_uri("ten_a", id_of(source));
        let json = fixture.assert_ok(&fixture.get(TRUST_A, &uri).await, &uri);
        assert_eq!(&json, source, "{uri}: not the listed object");
        assert_eq!(members_of(&json), members_of(source), "{uri}");
    }
    assert_unchanged("the list", &before, &ledger(&fixture.pool).await);
    fixture.drop().await;
}

/// A trust source read the router does not serve, or whose request is
/// malformed, shows no source, as the router-wide rules say
/// (module docs of `admin_http`, "Routes" and "Errors"; lead rulings on the
/// reads' shapes):
///
/// - A trailing slash (`.../trust-sources/`, on `ten_a`'s, `ten_b`'s and an
///   unknown tenant's path) is no route: with any peer (the tenant's
///   `trust_admin`, another tenant's, an `auditor`, a key that names no
///   credential) byte for byte the 404 `not_found` of an unknown path
///   (`/admin/v1/no-such-route`), and without a peer the 401.
/// - A list query with another parameter, a repeated `limit` or `after`, a
///   `limit` that is not an unsigned 32-bit integer or a cursor with a NUL
///   is byte for byte the catalogue's 400 `invalid_request`, from the
///   request alone: for the tenant's `trust_admin` on its own path, for it
///   on the other tenant's and an unknown tenant's path, and for another
///   tenant's `trust_admin` and a key that names no credential on `ten_a`'s
///   (the query before the credential and the binding); without a peer the
///   401.
/// - An empty tenant segment (`/admin/v1/tenants//trust-sources`, and the
///   single read under it) is a tenant that does not exist: with a usable
///   credential byte for byte the 403 of the list of `ten_zzz`; with a key
///   that names no credential and without a peer, the 401.
/// - A store that cannot be reached (a router on a closed pool) answers the
///   list and the single read of the tenant's `trust_admin` with 503
///   `auth_unavailable`, the catalogue's `Content-Type` and `Cache-Control`,
///   the body `{"error":"auth_unavailable"}` alone and no `Retry-After` (the
///   catalogue allows one on that code, so `wire_error` does not serve it:
///   it is checked here member by member); without a peer the 401 still.
///
/// Nothing is written.
#[tokio::test]
async fn a49_neg_an_unserved_or_malformed_trust_source_read_shows_no_source() {
    let fixture = fixture().await;
    seed_read_sources(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let invalid = wire_error("invalid_request");
    let before = ledger(&fixture.pool).await;
    let reference_401 = get_with(&fixture.router, None, &list_uri("ten_a", ""), &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        "an operation list without a peer",
    );
    let unenrolled = key(UNENROLLED);
    let peers = [
        ("ten_a's trust_admin", key(TRUST_A)),
        ("ten_b's trust_admin", key(TRUST_B)),
        ("ten_a's auditor", key(AUD_A)),
        ("an unenrolled key", unenrolled.clone()),
    ];
    let traces = |answer: &Answer, what: &str| {
        for tenant in ["ten_a", "ten_b"] {
            assert_no_read_trace_of(answer, tenant, &read_sources_of(tenant), what);
        }
    };
    let without_peer = |uri: &str| {
        let router = fixture.router.clone();
        let uri = uri.to_owned();
        async move { get_with(&router, None, &uri, &[]).await }
    };

    // A trailing slash: the router-wide 404.
    let unknown_uri = "/admin/v1/no-such-route";
    let reference_404 = fixture.get(TRUST_A, unknown_uri).await;
    assert_wire_error(&reference_404, &not_found, unknown_uri);
    for tenant in ["ten_a", "ten_b", "ten_zzz"] {
        let uri = format!("{}/", sources_read_uri(tenant, ""));
        for (who, peer) in &peers {
            let what = format!("{who} GET {uri}");
            let answer = get_with(&fixture.router, Some(peer), &uri, &[]).await;
            assert_eq!(answer, reference_404, "{what}: not the router's 404");
            traces(&answer, &what);
        }
        assert_eq!(
            without_peer(&uri).await,
            reference_401,
            "GET {uri} without a peer"
        );
    }

    // A malformed list query: the one 400, from the request alone.
    let queries = [
        "x=1",
        "cursor=tsrc_a1",
        "tenant=ten_b",
        "status=enabled",
        "limit=1&limit=2",
        "after=tsrc_a1&after=tsrc_b1",
        "limit=x",
        "limit=-1",
        "limit=1.0",
        "limit=4294967296",
        "limit=",
        "after=tsrc%00a1",
    ];
    let mut first_400: Option<Answer> = None;
    for query in queries {
        let mut probes: Vec<(&str, &str, String)> = peers
            .iter()
            .filter(|(who, _)| *who != "ten_a's auditor")
            .map(|(who, peer)| (*who, peer.as_str(), sources_read_uri("ten_a", query)))
            .collect();
        let trust_a = &peers[0].1;
        for tenant in ["ten_b", "ten_zzz"] {
            probes.push((
                "ten_a's trust_admin",
                trust_a.as_str(),
                sources_read_uri(tenant, query),
            ));
        }
        for (who, peer, uri) in probes {
            let what = format!("{who} GET {uri}");
            let answer = get_with(&fixture.router, Some(peer), &uri, &[]).await;
            assert_wire_error(&answer, &invalid, &what);
            let first = first_400.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the one 400");
        }
        let uri = sources_read_uri("ten_a", query);
        assert_eq!(
            without_peer(&uri).await,
            reference_401,
            "GET {uri} without a peer"
        );
    }

    // An empty tenant segment: the 403 of a tenant that does not exist.
    let reference_403 = fixture.get(TRUST_A, &sources_read_uri("ten_zzz", "")).await;
    assert_wire_error(&reference_403, &forbidden, "ten_a's trust_admin on ten_zzz");
    let empty = [
        sources_read_uri("", ""),
        sources_read_uri("", "limit=1"),
        source_read_uri("", "tsrc_a1"),
        source_read_uri("", "tsrc_missing"),
    ];
    for uri in &empty {
        assert!(uri.contains("/tenants//trust-sources"), "{uri}");
        for (who, peer) in &peers {
            let what = format!("{who} GET {uri}");
            let answer = get_with(&fixture.router, Some(peer), uri, &[]).await;
            if peer == &unenrolled {
                assert_eq!(answer, reference_401, "{what}: not the one 401");
            } else {
                assert_eq!(answer, reference_403, "{what}: not the 403 of no tenant");
            }
            traces(&answer, &what);
        }
        assert_eq!(
            without_peer(uri).await,
            reference_401,
            "GET {uri} without a peer"
        );
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the unserved and malformed reads", &before, &after);

    // A store that cannot be reached: 503, no Retry-After.
    let closed = fixture.db.pool().await;
    let unreachable = admin_router(AdminState::new(closed.clone(), Arc::new(FixedClock)));
    closed.close().await;
    for uri in [
        sources_read_uri("ten_a", ""),
        source_read_uri("ten_a", "tsrc_a1"),
    ] {
        let what = format!("ten_a's trust_admin GET {uri} on a closed pool");
        let answer = get_with(&unreachable, Some(&key(TRUST_A)), &uri, &[]).await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{what}: {:?}",
            answer.body
        );
        assert_eq!(
            answer.header(header::CONTENT_TYPE),
            reference_403.header(header::CONTENT_TYPE),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(fixture.cache_control.as_str()),
            "{what}"
        );
        assert!(
            !answer.headers.contains_key(header::RETRY_AFTER),
            "{what}: Retry-After"
        );
        assert_eq!(
            answer.json(),
            json!({"error": "auth_unavailable"}),
            "{what}"
        );
        let answer = get_with(&unreachable, None, &uri, &[]).await;
        assert_eq!(
            answer, reference_401,
            "GET {uri} without a peer on a closed pool"
        );
    }
    assert_unchanged(
        "a read of a closed pool",
        &after,
        &ledger(&fixture.pool).await,
    );
    fixture.drop().await;
}

/// A page of trust sources trimmed by the page budget (1 MiB of the body
/// as written) has a `next`, and walking the pages by `next` lists every
/// source of the tenant once, by ID, and none of another's. Four sources
/// of `ten_a` and two of `ten_b`, interleaved by ID, each with about
/// 400 KB of `proof_bounds` (so two of them fit in the budget, three do
/// not):
/// walked with no `limit`, `limit=500` and `limit=3`, `ten_a`'s first page
/// holds fewer sources than its `limit` and than the tenant holds, and its
/// `next` is its last ID; the pages, followed by `next` until it is `null`,
/// are each of `ten_a`'s sources exactly once in ID order, and no page shows
/// an ID, name or host of `ten_b`'s; `ten_b`'s walk likewise. Only these
/// stable properties are pinned: where a page is cut, and the body bytes,
/// are the service tests' (`service/tests/admin_http_sources_read.rs`).
/// Nothing is written.
#[tokio::test]
async fn a49_pos_a_trimmed_trust_sources_page_has_next_and_its_walk_misses_no_source() {
    let fixture = fixture().await;
    seed_read_entries(&fixture.pool).await;
    const PAD: usize = 400_000;
    let large = [
        ("ten_a", "tsrc_p1"),
        ("ten_b", "tsrc_p2"),
        ("ten_a", "tsrc_p3"),
        ("ten_b", "tsrc_p4"),
        ("ten_a", "tsrc_p5"),
        ("ten_a", "tsrc_p7"),
    ];
    for (tenant, id) in large {
        seed_read_source(&fixture.pool, tenant, id, Status::Enabled, PAD).await;
    }
    let of = |tenant: &str| -> Vec<&str> {
        large
            .iter()
            .filter(|(owner, _)| *owner == tenant)
            .map(|(_, id)| *id)
            .collect()
    };
    let before = ledger(&fixture.pool).await;
    for (who, seed, tenant, other) in [
        ("ten_a's trust_admin", TRUST_A, "ten_a", "ten_b"),
        ("ten_b's trust_admin", TRUST_B, "ten_b", "ten_a"),
    ] {
        let ids = of(tenant);
        let other_ids = of(other);
        for (query, limit) in [("", 100), ("limit=500&", 500), ("limit=3&", 3)] {
            let mut pages: Vec<Vec<String>> = Vec::new();
            let mut after: Option<String> = None;
            loop {
                assert!(pages.len() <= ids.len(), "{who} {query}: {pages:?}");
                let cursor = after
                    .as_deref()
                    .map(|id| format!("after={id}"))
                    .unwrap_or_default();
                let uri = sources_read_uri(tenant, &format!("{query}{cursor}"));
                let what = format!("{who} GET {uri}");
                let answer = fixture.get(seed, &uri).await;
                let (sources, next) = fixture.assert_sources(&answer, &what);
                assert_no_read_trace_of(&answer, other, &other_ids, &what);
                let page: Vec<String> = sources.iter().map(|s| id_of(s).to_owned()).collect();
                assert!(!page.is_empty(), "{what}: an empty page before the end");
                match next.as_str() {
                    Some(next) => {
                        assert_eq!(Some(next), page.last().map(String::as_str), "{what}: next");
                        after = Some(next.to_owned());
                        pages.push(page);
                    }
                    None => {
                        assert!(next.is_null(), "{what}: next {next}");
                        pages.push(page);
                        break;
                    }
                }
            }
            let walked: Vec<String> = pages.concat();
            assert_eq!(walked, ids, "{who} {query}: the walk {pages:?}");
            if tenant == "ten_a" {
                // Trimmed: fewer than its limit and than the tenant holds,
                // with a next.
                assert!(pages.len() > 1, "{who} {query}: {pages:?}");
                assert!(
                    pages[0].len() < limit.min(ids.len()),
                    "{who} {query}: {pages:?}"
                );
            }
        }
    }
    assert_unchanged("the walks", &before, &ledger(&fixture.pool).await);
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The instance security policy's read

/// The members of the policy object, sorted: the read's, the toggle's
/// 200's and the approve of a toggle's (one type; module docs of
/// `admin_http`, "Objects").
const POLICY_MEMBERS: [&str; 6] = [
    "audit_sink_config_digest",
    "audit_sink_validated_at",
    "instance_id",
    "revision",
    "single_actor_mode",
    "widening_second_approver",
];

/// `policy` is an object of exactly the six members of the policy
/// ([`POLICY_MEMBERS`]): none left out (the audit sink's two included,
/// `null` or not), none more.
#[track_caller]
pub(crate) fn assert_policy_members(policy: &Value, what: &str) {
    assert_eq!(
        members_of(policy),
        POLICY_MEMBERS,
        "{what}: the policy's members: {policy}"
    );
}

/// `policy`'s audit sink members are present and `null`: no sink is
/// configured (the bootstrapped policy).
#[track_caller]
pub(crate) fn assert_no_audit_sink(policy: &Value, what: &str) {
    let members = policy.as_object().expect("an object");
    for member in ["audit_sink_config_digest", "audit_sink_validated_at"] {
        assert_eq!(
            members.get(member),
            Some(&Value::Null),
            "{what}: {member} is not a present null: {policy}"
        );
    }
}

/// The bootstrapped policy of [`fixture`] as the read answers it: the
/// instance's ID, the gate off, not single-actor, no audit sink, revision 1.
fn bootstrapped_policy() -> Value {
    json!({
        "instance_id": INSTANCE_ID,
        "widening_second_approver": false,
        "single_actor_mode": false,
        "audit_sink_config_digest": null,
        "audit_sink_validated_at": null,
        "revision": 1,
    })
}

/// Queries the policy read ignores (it takes none): unknown parameters,
/// the lists' parameters with values they refuse, a NUL, repeated and
/// malformed ones, an empty query, and the policy's own members.
const POLICY_QUERIES: [&str; 14] = [
    "?x=1",
    "?limit=0",
    "?limit=x",
    "?limit=4294967296",
    "?after=a%00b",
    "?x=1&x=2",
    "?limit=1&limit=2",
    "?%zz=%",
    "?=&&=",
    "?",
    "?revision=2",
    "?instance_id=other",
    "?widening_second_approver=true",
    "?tenant=ten_b",
];

/// The policy read's URI with `query` (`?...`, or empty for none).
fn policy_uri(query: &str) -> String {
    format!("{INSTANCE_SECURITY_POLICY}{query}")
}

/// A stored audit sink digest: 32 bytes whose hex has every digit and
/// letter, so an uppercase or base64 rendering differs.
const SINK_DIGEST: [u8; 32] = [
    0xc0, 0xff, 0xee, 0x00, 0x0a, 0xbc, 0xde, 0xf1, 0x23, 0x45, 0x67, 0x89, 0x9a, 0xbc, 0xde, 0xf0,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];

/// Another digest, the reconfigured sink's.
const SINK_DIGEST_TWO: [u8; 32] = [
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];

/// `bytes` in lowercase hex, computed here (not with the service's
/// encoder).
fn lowercase_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Sets the audit sink's two mirrored columns as the deployment's startup
/// mirror does (the owner's raw SQL, one transaction; a mirrored column
/// keeps the revision): the digest's bytes and the validation time, given
/// as PostgreSQL text. Returns the stored digest as PostgreSQL encodes it
/// in hex and the stored time in whole microseconds since the Unix epoch
/// as PostgreSQL computes it (`extract(epoch ...)` is exact `numeric`).
async fn set_audit_sink(pool: &PgPool, digest: &[u8], validated_at: &str) -> (String, i64) {
    let mut transaction = pool.begin().await.unwrap();
    let stored: (String, i64) = sqlx::query_as(
        "UPDATE instance_security_policy SET audit_sink_config_digest = $1, \
           audit_sink_validated_at = $2::text::timestamptz \
         RETURNING encode(audit_sink_config_digest, 'hex'), \
           (extract(epoch FROM audit_sink_validated_at) * 1000000)::bigint",
    )
    .bind(digest)
    .bind(validated_at)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    stored
}

/// Sets the deployment's mirrored `single_actor_mode` as the startup
/// mirror does (raw SQL; the revision stays).
async fn set_single_actor_mode(pool: &PgPool, on: bool) {
    let mut transaction = pool.begin().await.unwrap();
    let updated = sqlx::query("UPDATE instance_security_policy SET single_actor_mode = $1")
        .bind(on)
        .execute(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    transaction.commit().await.unwrap();
}

/// The bytes of the object of an approve's body,
/// `{"result":"applied","operation_id":"<operation>","object":<object>}`,
/// as the body wrote them.
#[track_caller]
fn approved_object<'a>(answer: &'a Answer, operation: &str, what: &str) -> &'a [u8] {
    let body = &answer.body[..];
    let prefix = format!(r#"{{"result":"applied","operation_id":"{operation}","object":"#);
    assert!(
        body.starts_with(prefix.as_bytes()) && body.ends_with(b"}"),
        "{what}: {:?}",
        answer.body
    );
    &body[prefix.len()..body.len() - 1]
}

impl Fixture {
    /// `answer` is a policy read's 200: JSON with the catalogue's
    /// `Cache-Control`, exactly the six members. The object is returned.
    #[track_caller]
    fn assert_policy(&self, answer: &Answer, what: &str) -> Value {
        let policy = self.assert_ok(answer, what);
        assert_policy_members(&policy, what);
        policy
    }

    /// Both instance `security_admin`s read the policy: the same bytes,
    /// which are `object` (the bytes of a write's or approve's object),
    /// byte for byte. The read is returned.
    async fn assert_policy_reads_as(&self, object: &[u8], what: &str) -> Value {
        let answer = self.get(SEC, INSTANCE_SECURITY_POLICY).await;
        let policy = self.assert_policy(&answer, &format!("{what}: the read"));
        assert_eq!(
            &answer.body[..],
            object,
            "{what}: the read is not the answer's object byte for byte"
        );
        let second = self.get(SEC_TWO, INSTANCE_SECURITY_POLICY).await;
        assert_eq!(second, answer, "{what}: adm_sec_two's read");
        policy
    }
}

/// Each instance `security_admin` reads the one policy, whatever the
/// query. The bootstrapped instance `security_admin` reads the policy (200,
/// JSON, the catalogue's `Cache-Control`): exactly the six members, the
/// fixture's instance ID, `widening_second_approver` and
/// `single_actor_mode` false, both audit sink members present and `null`,
/// revision 1, with no trace of either tenant; a second instance
/// `security_admin`, `adm_sec_two`, gets the same bytes; every query of
/// [`POLICY_QUERIES`] (unknown, refused by the lists, with a NUL, repeated,
/// malformed, empty, naming the policy's members or a tenant) leaves the
/// answer as it is, byte for byte, for both (the read takes no query: one
/// is ignored, module docs of `admin_http`, "The instance security
/// policy"). Nothing is written.
#[tokio::test]
async fn a49_pos_each_instance_security_admin_reads_the_one_policy_whatever_the_query() {
    let fixture = fixture().await;
    operator(
        &fixture.pool,
        "sec_two",
        SEC_TWO,
        AdminRole::SecurityAdmin,
        None,
    )
    .await;
    let before = ledger(&fixture.pool).await;
    let what = format!("adm_first GET {INSTANCE_SECURITY_POLICY}");
    let answer = fixture.get(SEC, INSTANCE_SECURITY_POLICY).await;
    let policy = fixture.assert_policy(&answer, &what);
    assert_no_audit_sink(&policy, &what);
    assert_eq!(policy, bootstrapped_policy(), "{what}");
    assert!(policy["revision"].is_i64(), "{what}: revision {policy}");
    for tenant in ["ten_a", "ten_b"] {
        assert_no_trace_of(&answer, tenant, &what);
    }
    assert_eq!(
        fixture.get(SEC_TWO, INSTANCE_SECURITY_POLICY).await,
        answer,
        "adm_sec_two GET {INSTANCE_SECURITY_POLICY}: not the same bytes"
    );
    for query in POLICY_QUERIES {
        let uri = policy_uri(query);
        for (who, seed) in [("adm_first", SEC), ("adm_sec_two", SEC_TWO)] {
            assert_eq!(
                fixture.get(seed, &uri).await,
                answer,
                "{who} GET {uri}: the query changed the answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the policy reads", &before, &after);
    fixture.drop().await;
}

/// The policy reads as the object its toggle and the approve of a toggle
/// answered, byte for byte. With the audit sink's mirrored columns set in
/// raw SQL (a 32-byte digest and a validation time with six fractional
/// digits), the read shows the digest as the lowercase hex of the stored
/// bytes (computed here, and by PostgreSQL's `encode`) and the time as the
/// integer of whole microseconds since the Unix epoch that PostgreSQL's
/// `extract(epoch ...)` gives, at revision 1. Then, under the gate (the
/// bootstrapped `single_actor_mode` off), the instance `security_admin`'s
/// toggle on is 202 (the read unchanged), and `adm_sec_two`'s approve is
/// 200 with the policy as its `object`: the read after it is that object
/// byte for byte, the earlier read with the flag on and revision 2. With
/// another digest and a time given with seven fractional digits (stored
/// rounded to the microsecond), the read shows them, revision still 2.
/// Under `single_actor_mode` (set in raw SQL, revision kept), a toggle
/// applies at once (the toggle's 200, `{"result":"applied","object":...}`):
/// the toggle off (acknowledged) and on again, each by another instance
/// `security_admin`, and after each the read is the toggle's object byte
/// for byte (revision 3, then 4), and both `security_admin`s read the same
/// bytes.
#[tokio::test]
async fn a49_pos_the_policy_reads_as_the_object_its_toggle_and_approve_answered() {
    let fixture = fixture().await;
    operator(
        &fixture.pool,
        "sec_two",
        SEC_TWO,
        AdminRole::SecurityAdmin,
        None,
    )
    .await;

    // The audit sink's mirrored columns: lowercase hex and microseconds.
    let (hex, micros) =
        set_audit_sink(&fixture.pool, &SINK_DIGEST, "2026-12-11 10:20:30.123456+00").await;
    assert_eq!(hex, lowercase_hex(&SINK_DIGEST), "PostgreSQL's hex");
    assert_eq!(hex.len(), 64);
    assert_eq!(micros.rem_euclid(1_000_000), 123_456, "{micros}");
    let mut expected = bootstrapped_policy();
    expected["audit_sink_config_digest"] = json!(hex);
    expected["audit_sink_validated_at"] = json!(micros);
    let what = "the read with an audit sink";
    let read = fixture.get(SEC, INSTANCE_SECURITY_POLICY).await;
    let policy = fixture.assert_policy(&read, what);
    assert_eq!(policy, expected, "{what}");
    assert!(policy["audit_sink_validated_at"].is_i64(), "{what}");
    assert_eq!(
        fixture.get(SEC_TWO, INSTANCE_SECURITY_POLICY).await,
        read,
        "{what}: adm_sec_two's read"
    );

    // Under the gate: the toggle's 202 changes nothing; the approve's
    // object is the read.
    let what = "the toggle on under the gate";
    let body = json!({"widening_second_approver": true, "expected_revision": 1}).to_string();
    let answer = fixture
        .send(
            Some(&key(SEC)),
            &Method::PATCH,
            INSTANCE_SECURITY_POLICY,
            &body,
        )
        .await;
    let toggle = fixture.assert_pending(
        &answer,
        ("instance_security_policy_update", None, "adm_first"),
        what,
    );
    assert_eq!(
        fixture.get(SEC, INSTANCE_SECURITY_POLICY).await,
        read,
        "{what}: the read of a pending toggle"
    );
    let uri = format!("{}/approve", instance_op_uri(id_of(&toggle)));
    let approve = fixture
        .send(Some(&key(SEC_TWO)), &Method::POST, &uri, &echo(&toggle))
        .await;
    let json = fixture.assert_ok(&approve, what);
    assert_eq!(json["result"], "applied", "{what}");
    assert_policy_members(&json["object"], what);
    let object = approved_object(&approve, id_of(&toggle), what);
    let policy = fixture.assert_policy_reads_as(object, what).await;
    expected["widening_second_approver"] = json!(true);
    expected["revision"] = json!(2);
    assert_eq!(policy, expected, "{what}");

    // Another digest, and a time given with nanosecond digits.
    let (hex, micros) = set_audit_sink(
        &fixture.pool,
        &SINK_DIGEST_TWO,
        "2026-12-11 10:20:31.6543217+00",
    )
    .await;
    assert_eq!(hex, lowercase_hex(&SINK_DIGEST_TWO), "PostgreSQL's hex");
    assert_eq!(micros.rem_euclid(1_000_000), 654_322, "{micros}");
    expected["audit_sink_config_digest"] = json!(hex);
    expected["audit_sink_validated_at"] = json!(micros);
    let what = "the read with another audit sink";
    let read = fixture.get(SEC_TWO, INSTANCE_SECURITY_POLICY).await;
    assert_eq!(fixture.assert_policy(&read, what), expected, "{what}");

    // Under single_actor_mode: the toggle's 200, off and on again.
    set_single_actor_mode(&fixture.pool, true).await;
    expected["single_actor_mode"] = json!(true);
    let read = fixture.get(SEC, INSTANCE_SECURITY_POLICY).await;
    assert_eq!(
        fixture.assert_policy(&read, "single_actor_mode on"),
        expected,
        "single_actor_mode on"
    );
    for (who, seed, on, revision) in [
        ("adm_first", SEC, false, 2),
        ("adm_sec_two", SEC_TWO, true, 3),
    ] {
        let what = format!("{who}'s toggle to {on} under single_actor_mode");
        let mut body = json!({"widening_second_approver": on, "expected_revision": revision});
        if !on {
            body["acknowledge_widening"] = json!(true);
        }
        let answer = fixture
            .send(
                Some(&key(seed)),
                &Method::PATCH,
                INSTANCE_SECURITY_POLICY,
                &body.to_string(),
            )
            .await;
        let json = fixture.assert_ok(&answer, &what);
        assert_eq!(json["result"], "applied", "{what}");
        assert_policy_members(&json["object"], &what);
        let object = written_object(&answer, &what);
        let policy = fixture.assert_policy_reads_as(object, &what).await;
        expected["widening_second_approver"] = json!(on);
        expected["revision"] = json!(revision + 1);
        assert_eq!(policy, expected, "{what}");
    }
    fixture.drop().await;
}

/// The policy read without a usable peer is one 401. No peer and a key
/// that names no credential, on the policy read with and without a query,
/// get the 401 `unauthenticated` of an operation list without a peer, byte
/// for byte, and write nothing. The controls: the instance
/// `security_admin` reads the bootstrapped policy (200), and usable
/// credentials without the role (`ten_a`'s `trust_admin` and `auditor`,
/// `ten_b`'s `trust_admin`) get the 403 `forbidden`, not the 401.
#[tokio::test]
async fn a49_neg_the_policy_read_without_a_usable_peer_is_one_401() {
    let fixture = fixture().await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let before = ledger(&fixture.pool).await;
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let unenrolled = key(UNENROLLED);
    let mut probed = 0;
    for query in ["", "?x=1", "?limit=0", "?after=a%00b"] {
        let uri = policy_uri(query);
        for (who, peer) in [
            ("no peer", None),
            ("an unenrolled key", Some(unenrolled.as_str())),
        ] {
            let what = format!("GET {uri} with {who}");
            let answer = get_with(&fixture.router, peer, &uri, &[]).await;
            assert_wire_error(&answer, &unauthenticated, &what);
            assert_eq!(answer, reference, "{what}: not the 401 of a read");
            probed += 1;
        }
    }
    assert_eq!(probed, 4 * 2);
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a policy read without a usable peer", &before, &after);

    // The controls: the instance security_admin reads; the role-less are
    // 403, not 401.
    let what = format!("adm_first GET {INSTANCE_SECURITY_POLICY}");
    let policy = fixture.assert_policy(&fixture.get(SEC, INSTANCE_SECURITY_POLICY).await, &what);
    assert_eq!(policy, bootstrapped_policy(), "{what}");
    for (who, seed) in [
        ("ten_a's trust_admin", TRUST_A),
        ("ten_a's auditor", AUD_A),
        ("ten_b's trust_admin", TRUST_B),
    ] {
        let answer = fixture.get(seed, INSTANCE_SECURITY_POLICY).await;
        assert_wire_error(
            &answer,
            &forbidden,
            &format!("{who} GET {INSTANCE_SECURITY_POLICY}"),
        );
    }
    let controls = ledger(&fixture.pool).await;
    assert_unchanged("the controls", &after, &controls);
    fixture.drop().await;
}

/// An unserved policy path or method is the router's own answer. Under
/// the policy path (a trailing slash, a segment, the instance ID as a
/// segment, a segment with a query), and with the methods the path does
/// not serve (`PUT`, `DELETE` and `POST`, each with the toggle's
/// well-formed body; `HEAD`, which `axum` would answer with the read), the
/// instance `security_admin`, `ten_a`'s `trust_admin` and `auditor` and an
/// unenrolled key get the 404 `not_found` of an unknown path, byte for
/// byte; without a peer, the 401 of an operation list without a peer
/// (module docs of `admin_http`, "Routes" and "Writes": the fallback). A
/// `HEAD` gets that answer's status (404 with a peer, 401 without), and no
/// body; its other headers (`content-length` included) are not compared, as
/// the docs state only the status. No answer, `HEAD` included, carries an
/// `Allow` header (the admin router drops the one `axum` would add;
/// API-157), with a peer or without. Nothing is written, and the policy
/// reads as before.
#[tokio::test]
async fn a49_neg_an_unserved_policy_path_or_method_is_the_routers_answer() {
    let fixture = fixture().await;
    let unauthenticated = wire_error("unauthenticated");
    let not_found = wire_error("not_found");
    let before = ledger(&fixture.pool).await;
    let policy_before = fixture.get(SEC, INSTANCE_SECURITY_POLICY).await;
    fixture.assert_policy(&policy_before, "the read before");
    let reference_401 = get_with(&fixture.router, None, &list_uri("ten_a", ""), &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        "an operation list without a peer",
    );
    let unknown_uri = "/admin/v1/no-such-route";
    let reference_404 = fixture.get(SEC, unknown_uri).await;
    assert_wire_error(&reference_404, &not_found, unknown_uri);
    let unenrolled = key(UNENROLLED);
    let peers = [
        ("the instance security_admin", key(SEC)),
        ("ten_a's trust_admin", key(TRUST_A)),
        ("ten_a's auditor", key(AUD_A)),
        ("an unenrolled key", unenrolled),
    ];
    let toggle = json!({"widening_second_approver": true, "expected_revision": 1}).to_string();
    let mut probes: Vec<(Method, String, String)> = [
        format!("{INSTANCE_SECURITY_POLICY}/"),
        format!("{INSTANCE_SECURITY_POLICY}/x"),
        format!("{INSTANCE_SECURITY_POLICY}/{INSTANCE_ID}"),
        format!("{INSTANCE_SECURITY_POLICY}/x?y=1"),
    ]
    .into_iter()
    .map(|uri| (Method::GET, uri, String::new()))
    .collect();
    for method in [Method::PUT, Method::DELETE, Method::POST] {
        probes.push((method, INSTANCE_SECURITY_POLICY.to_owned(), toggle.clone()));
    }
    for uri in [policy_uri(""), policy_uri("?x=1")] {
        probes.push((Method::HEAD, uri, String::new()));
    }
    // The admin router serves no `Allow` header on any answer: it is
    // asserted absent (a stripped one would hide a regression). A `HEAD` is
    // pinned to the status of the `GET` of an unknown path and no body, not
    // to its other headers (the docs state only the status).
    let assert_answer = |answer: Answer, reference: &Answer, method: &Method, what: &str| {
        assert!(
            answer.headers.get(header::ALLOW).is_none(),
            "{what}: an Allow header"
        );
        if *method == Method::HEAD {
            assert_eq!(answer.status, reference.status, "{what}: the status");
            assert!(answer.body.is_empty(), "{what}: a body {:?}", answer.body);
        } else {
            assert_eq!(&answer, reference, "{what}: not the router's answer");
        }
    };
    let mut probed = 0;
    for (method, uri, body) in &probes {
        for (who, peer) in &peers {
            let what = format!("{who} {method} {uri}");
            let answer = fixture.send(Some(peer), method, uri, body).await;
            assert_answer(answer, &reference_404, method, &what);
            probed += 1;
        }
        let what = format!("{method} {uri} without a peer");
        let answer = fixture.send(None, method, uri, body).await;
        assert_answer(answer, &reference_401, method, &what);
    }
    assert_eq!(probed, probes.len() * peers.len());
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the unserved policy paths and methods", &before, &after);
    assert_eq!(
        fixture.get(SEC, INSTANCE_SECURITY_POLICY).await,
        policy_before,
        "the read after"
    );
    fixture.drop().await;
}
