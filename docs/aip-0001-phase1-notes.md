# Phase 1 notes: AIP-0001 pilot (Verus-verified authorization core)

Kept by the lead session so that work survives sandbox restarts. Not a contract:
[aip-0001-verus.md](https://github.com/skyoauth/skyoauth/blob/main/docs/aip-0001-verus.md),
the design, the task list and the contracts decide. Lives on branch
`claude/nifty-pascal-9rnk7s`. Last updated 2026-12-23.

## Mandate

The owner approved AIP-0001 (PR #464, merged as 47896b7) on 2026-12-23 and asked
the lead to drive it to completion. M1a work continues in parallel.

## Plan (the proposal's six migration steps)

| Step | Work | Session | State |
| --- | --- | --- | --- |
| 0 | Spike: a pinned Verus, Z3 and Rust that verify one function here and build under the workspace's ordinary toolchain | coding | done 2026-12-23 |
| 1 | `skyoauth-core`: scope resolution, binding matching, required predicates, with specifications and tests; no production caller changes | coding | merged 2026-12-23, #466 (ac51c8b) |
| 2 | Old and new decisions compared on the same facts, off the write path | coding (design first), test for protected files | merged 2026-12-23, #468, #469 |
| 3 | `service_grant_create` approval exercised in a test harness | coding, test | waits for 2 |
| 4 | The proof is part of the build: pins, `--no-cheating`, `-V check-api-safety`, every executable body matched to a verified one, trusted-item list, two negative tests of the gate | test (protected CI) | design can start after 0 |
| 5 | Measure proof lines, CI latency, review effort, test volume; recommend whether to expand | lead, then the owner | waits for 3 and 4 |
| 6 | Switch production callers, remove superseded code | coding | only after 4 and 5 pass |

One PR or more per step. The lead reviews and merges; the usual protected-path
sign-off applies.

## Rulings and picks for the pilot

- New crates from crates.io published by the Verus project (`vstd` and its
  `verus_builtin*` companions), pinned exactly, are approved for the pilot.
- Review question 1: the pilot proves unique IDs and grant membership only;
  tenant, actor, source and status filters stay in SQL under A25 and A50.
- Review questions 2 and 3 are answered from steps 3 and 5.

## Pins and spike findings (step 0)

- Verus `release/0.2026.12.20.7c69201`, its Rust 1.100.1 (`rustc-dev`,
  `llvm-tools`), Z3 4.16.0 (PyPI `z3-solver==4.16.0.0`), `vstd`
  `=0.0.0-2026-12-20-0236`. Approved transitive crates: `convert_case` 0.4.0,
  `synstructure` 0.13.2.
- Verify with `cargo-verus verify -p skyoauth-core --locked`, then
  `cargo-verus focus -p skyoauth-core --locked -- --no-cheating -V check-api-safety`
  (the AIP's `check-safe-api` is the wrong flag name; `--no-cheating` cannot be
  given to `verify`).
- A plain function outside `verus!` passes every flag silently, and a cached
  re-run verifies nothing yet exits 0: the step 4 gate must cover both.
- On 4 cores: source build and install about 5.5 min, clean verify 3 min.

## Step 4 gate design (TEST, accepted 2026-12-23; design only)

- New `verus-proof` job in `ci.yml` (ubuntu x86_64, every code change, not
  required until the owner says); `scripts/ci/verus-gate.sh` and
  `verus-pins.env`.
- Lead ruling: build Verus from source at the pinned commit (no release
  archive); Z3 from the hash-pinned PyPI wheel; no cache of built tools at
  first.
- Fresh target dir; verify, then focus with the flags; each must report
  "N verified, 0 errors" with N at or above a committed floor.
- Every body verified: compare the compiler's MIR listing of the ordinary
  build with what Verus reports. Open: needs a spike once step 1 exists; the
  weaker fallback needs a lead ruling.
- Committed trusted-item list, equality required, target empty.
- Two negative tests by patch on a copy (resolver outside `verus!`; unreviewed
  `assume_specification`), each asserting its message.

## Step 4 body-comparison spike (TEST, on #466, 2026-12-23)

Feasible; no weaker fallback needed. `--output-json --time` lists verified
bodies; a small `rustc_private` driver lists the ordinary build's bodies with
matching names. Verus alone passes a resolver marked `external`. Lead ruling:
driver and name match; span check paired by name (catches `cfg` twins); source
rule for `verus_keep_ghost`, `verus_keep_ghost_body`, `verus_only`; anonymous
const bodies fail unless reviewed. Driver without crates.io dependencies,
outside the workspace, failing closed. Three negative tests (resolver outside
verification, unreviewed trusted assumption, `cfg` twin). Floor on
`verification-results.verified`; an unchanged rerun writes no JSON and exits 0.

## Step 2 design (CODING, approved 2026-12-23)

- PR A (merged, #468, 599d69f): newtypes `BindingId`, `ClaimName`, `ClaimValue`, `ScopeToken`,
  `Revision`; `select_binding` returns `Option<&Binding>`.
- PR B (merged, #469, f8fd25a): `service/tests/core_differential.rs`, no database; `skyoauth-core` as a
  path dev-dependency of `skyoauth-service`; fixtures and exhaustive bounded
  enumeration; intended differences asserted.
- "Proposed writes and audit intent" move to step 3's grant-approval design.
- Verify in one command:
  `cargo verus verify --locked -p skyoauth-core --fwd-verus-args-to roots -- --no-cheating -V check-api-safety`.

## Step 4 review (e21d746, 2026-12-23): not signed off

The gate ran and failed closed, but 11 bypasses got past it. Lead ruling:
allow-lists, not deny-patterns. Required: no glob imports but
`vstd::prelude::*`; imports under `cfg(verus_keep_ghost)` only spec or proof
names; no other `cfg`, `env!`, `include!`, `#[path]` or features in core;
scan the compiler's source-map files, all `core/src/**/*.rs`; check
`cargo metadata` (lib only, no build script, pinned dependency closure, no
patch or trusted crates); `python3 -I`; non-termination attribute counted as
trusted. A negative test per class. Lesson for step 5: the gate costs more
than the pilot code; count it.

TEST's fixes: branch `claude/verus-proof-gate` at 58b87e6 (15 negative tests,
full gate about 7 min locally). Re-attack: the 11 classes closed; two new P1s
(a `[alias] verus` shim, a symlinked `.cargo`) to fix, then verify those two
proofs of concept and sign off. Threat model to write down: the gate does not
defend against a change that also edits the gate, `.cargo/`, CI or build
tooling; lead review does. PoCs: lead scratchpad (not durable).
Both fixed at c8c7173 (17 negative tests, verified); signed off scoped, TEST
asked to open the PR.

PR #471: hosted-runner time 6 min 16 s. vicaya: two P2s (failed ordinary build
ignored; vstd "0 verified" accepted) and two P3s, being fixed on side branch
`claude/verus-proof-gate-fix` for sign-off. vicaya's step 5 expansion criteria
(issue comment on #471): at least 20% less active review time, proof upkeep
within the time saved, p95 CI growth below the smaller of 10% and 2 minutes;
make the job required before switching production callers; test a commit
receipt from a different attempt with identical rows.

Carried to the next change of the gate (vicaya, #471): `ensures !(x)` is
rejected as a macro `ensures!` (fails closed); the vstd count-1 test control
uses an invalid root report; `tools DIR` inside the checkout trips the symlink
check (document an outside directory or check early). Temporary branch
`claude/verus-proof-gate-fix` can be deleted (TEST's delete was cut off).

## Step 3 design (CODING, approved 2026-12-23)

- PR A: `core/src/approval.rs` (`check_operation`, `check_grant_create`,
  `finish_approval` returning a commit intent with the audit order). PR B:
  `service/src/operation/pilot.rs` under `cfg(test)` only, comparing the pilot
  path with `approve_operation` on the same seeded database (rolled back).
- Accepted for the pilot: a duplicated loader; `PlanIntegrity` for new result
  mismatches (step 6 decides the wire mapping).
- Keep line counts and times for step 5.

## Status 2026-12-23 12:05

- Step 4 gate merged: #471 (37623bc); job `verus-proof` not required (owner
  decides). Hosted runner about 6 min.
- Step 3 PR A: #472 (branch `claude/core-grant-approval`, 243277b), in review;
  CODING to merge main, run the gate, raise VERIFIED_FLOOR (lead sign-off).
  PR B (`operation/pilot.rs`, `cfg(test)`) follows.
- #472 review (lead agent + vicaya): no P1; to fix in PR A: staged
  `check_grant_create` mirroring the lock steps, typed audit steps (actor,
  object, revision, time), test gaps, floor. PR B must test the adapter
  obligations (fact provenance, savepoint-scoped adapter, rollback/retry,
  list-check cost at 1,024). Step 5 input: the refusal chains restate the
  code, so precedence rests on tests and review, not on the proof.
- S3c-3a-2 merged: #470 (b28a0b6); stale `check_grant_answer` wording in the
  tasks checklist goes in CODING's next tasks.md change.

## Other open follow-ups (not AIP)

- A37 M1a merged: #474 (f60e172). Carried: one "another repository" comment in
  `tests/security/a37.rs` (~1442); stale lines
  `docs/proposals/workload-admin-routes.md` ~877 and
  `second-approver-gated-writes.md` ~2657 (CODING's next docs change).
- Step 5 input (gate maintenance cost): a `vstd` helper replacing a loop lowers
  the verified floor (98 to 97); an enum placed before a module's last impl
  renumbers hidden impls and breaks the gate's body comparison.
- PRs open: #475 (A22 close; P2 fixes pending on a side branch), #476 (A48
  partial), A43 partial signed off (6548cf2). A32 (e65e7db) fixes with TEST.
  Carried: a43_admin.rs cross-tenant probe should use a second assigned
  audience; its module doc should name the all-roles operator.

- A22 (PR #475) and A32 (`claude/close-a32-m1a`) stage-closing
  branches in lead review before TEST opens PRs.
- #472: delta review passed at 6b4cd71; one more push (vicaya's proved write
  order, digest test, reuse) then verdict.

- 2026-12-23: #472 (step 3 PR A) merged bb4046d; floor now 97. PR B started
  by CODING with obligations: one savepoint/attempt, rollback/retry and
  two-connection tests, fact provenance, 1,024-member timing, persisted audit
  order incl. approval.audit_id == approve_event_id, foreign commit receipt.
- A32 M1a signed off (ebdd995), PR pending. #475, #476 held for TEST fixes.

- PR B (claude/grant-approval-pilot, 4678a00): MENTIONS rows signed off; PR to
  be opened. Measurement: finish_approval at 2x1,024 ids of 255 bytes takes
  0.71-0.84 s under locks (O(n^2) count_of in check_sorted_copy). Core fix PR
  approved, needed before step 6. Also: approval.rs `locked.revision + 1`
  unchecked at i64::MAX (small service fix).

- 2026-12-23 17:36: merged #475 #478 #477 #476 #479 #481 (A22, A32 M1a closed;
  A04/A43/A48/A65 partial). #480 (pilot, 6dd74dd) awaiting CI; then core
  count_of PR, then checked_add fix. A05/A49 commit pending from TEST.

- 18:03: #480 merged (6f017b6). Step 3 done. CODING: core count_of PR (report
  step-5 numbers), then checked_add. After it: step 5 measurement report to
  the user. #482 (A05/A49 partial) in CI.

- 18:20: #482 at ae1ba02 (signed off; external-review gaps fixed), CI running.
  Carried to TEST: shared fixtures between a05_wire and a05_binary.

- 18:48: #483 (list check n log n: 329.5 -> 0.97 ms at 726; floor 102) in
  review + CI. Then: revision-overflow service fix; then a core PR for
  check_assignments/check_bindings (21 ms each at 726), after #483.

- 18:55: #482 merged (a5ce898). TEST's M1a list done; carried cleanups sent.
  #483 needs one plain merge of main after review.

- 19:11: #484 (overflow fix) waiting on one rerun: known timing flake in
  admin_http_role_timeouts (300 ms statement_timeout), fix in TEST's cleanup
  PR. CODING docs: s7-admin-listener.md:619 then needs updating.

- 19:2x: #483 lead review ready (no P1/P2). Step-5 inputs: proof now relies on
  vstd multiset axioms; whole-approval time (first lock to commit, interleaved
  input) still unmeasured; earlier steps dominate lock time at 726/1024.
  Merge order: #484, then #483 after one main merge.

- 19:3x: TEST cleanup a8af448 signed off; PR to open. Carried: pg15 count
  step; 200 ms flake risk in admin_http/write.rs serve-loop test.
  CODING docs: s7-admin-listener.md:619.

- 19:41: merged #484 (e2b5d6f) and #483 (65bb92c). Open: #485 (TEST
  cleanup), CODING's lookups core PR. Then the step-5 report.

- 20:4x: merged #486 (c5d0706, lookups; floor 117). Step 5 experiment started
  by CODING: same new scope refusal on two throwaway branches
  (claude/step5-scope-change-service / -core, never merged). Then lead: one
  review agent per branch with identical briefs, record durations; write the
  report with the criteria from #471 (>=20% less active review time, proof
  upkeep within time saved, p95 CI growth < min(10%, 2 min)). Limitation to
  state: agent review time is a proxy for human review time.

- Step-5 history (CODING, 2026-12-23): wall start->merge / agent run /
  vicaya heads / lead rounds / Verus CI min on branch:
  #466 1h49/-/3/1/-; #468 1h09/-/2/-/-; #469 0h32/-/2/1/-;
  #471 4h02 (first commit)/-/2/-/12.2; #472 3h01 (build)/112m/3/2/12.2;
  #480 3h32/125m/5/2/28.7; #483 1h38/32m/2/1/16.0; #486 1h05/25m/1/-/7.9.
  "-" = not measured. No active-time figures; steps overlapped.
  Lead review agents: #483 39 min, #486 27 min (run time).

- 21:21: #485 merged (06c18e0). No PRs open from CODING/TEST. Waiting on the
  step-5 branches. After step 5: one CODING docs PR (held items).

- Step 5 experiment (branches claude/step5-scope-change-{service f8fb131,
  core 4e189f6}, never merge). Wall: 11m06 vs 25m32; lines impl/proof/test
  20/0/156 vs 100/214/215; CI dispatch 14m47 vs 16m05. Service review 33m14,
  1 P2 (assignment FOR SHARE is load-bearing, untested) + 4 P3. Core review
  running. Docs PR #487 open (wait vicaya).

- 22:5x: core review 27m18 (6 P3, ready). Step 5 report:
  docs/aip-0001-step5-report.md (recommend not expanding). Awaiting the
  owner's decision (OWNER_ITEMS.md). #487 merged (105d349).

- 23:28: #488 (S10-0 workload contract) merged a650f91; M1a resumed, CODING on
  S10a-1. OQ-WR-10: vicaya also favours no second approver in M1a, with a
  test of a direct assignment enable beside a pending grant audience add.

- 12-24 01:30: S10a-1 merged (#489, 14224d3). CODING on S10a-2. Carried:
  U+FFFD empty-page assertion; full replace over undecodable
  constraint_versions (task row in skyoauth-tasks.md).

- 12-24 03:17: S10a-2 merged (#490). CODING on S10a-3. Carried: existence-only
  parent checks. OQ-WR-10 input: an approve after a direct assignment write is
  refused 409 not_approvable (tested).

- 12-24 05:37: S10a-3 merged (#491). CODING on S10a-4. Carried: assert 400 for
  POST {} to a missing server; optional test tidy; IR-103 write-time rejection
  tracked on T14.4.

- 12-24 07:30: S10a-4 merged (#492). CODING on S10a-5. Carried (T14.3): a
  checker set member with no tenant row cannot be removed via DELETE.

- 12-24 09:27: S10a-5 merged (#493). CODING on S10a-6. Carried (T13.8):
  list fetch-budget test gap; comment fix in admin_http_tenants.rs.

- 12-24 11:27: S10a-6 merged (#494). CODING on S10a-7. Carried (tasks): no
  compile-fail probe for test-only &str namespace; tests/demo text says the
  generator awaits a ruling (TEST).

- 12-24 15:12: #495 and #496 (S10a-7) merged. CODING on S10a-8. API-162 now:
  a lost create is never attributed without independent confirmation.
  Leftover branch claude/s10a-7-signoff (delete got 403; user may delete).
  TEST's next demo change: m1a_9 trust-source line, binding-writer wording.

- 12-24 19:10: #497 (S10a-8 binding routes) merged. CODING on S10a-9, incl.
  checking other gated writes for unapprovable queued requests. Follow-ups:
  POST error order omits the 255-byte ID check; duplicated test body parser.
  Leftover branches claude/s10a-7-signoff, s10a-8-signoff (delete 403).

- 12-24 22:44: #498 (S10a-9 grant routes) merged: all S10a admin routes are in.
  Next: CODING trust-source unapprovable-queueing slice (+ strict-decoder
  create case, audience-ADD existence check); TEST A48 wire/library chain and
  stage text; then S10b. Leftover branch claude/s10a-9-signoff too.

- 12-25 00:29: #499 (A48 served grant chain, demo text) merged. TEST carried:
  Stage::approved reads as APPROVER; a48_grants_tls missing from CREATEROLE
  lists. #500 (trust-source pre-gate checks) with CODING for review fixes.

- 12-25 01:11: #500 (trust-source pre-gate checks) merged. CODING on S10b-1
  (remote resource-servers), proposal order 1..10. #500 test-only P3s go in
  S10b-1's tasks entry.

- 12-25 02:15: #501 (S10b-1 remote resource-servers) merged. Next S10b-2.
  Carry into it: constraint_versions count check; `get --json` in the
  full-update reconcile hint.

- 12-25 03:36: #502 (S10b-2 remote tenant-assignments) merged. Next S10b-3.
  Follow-ups recorded in tasks (unparseable constraint_versions; other
  families' below-expected-revision text).

- 12-25 05:22: #503 (S10b-3 remote actions) merged. Next S10b-4; it carries a
  tasks line for the exit-1 hint wording.

- 12-25 07:30: #504 (S10b-4 remote checkers) merged. Next S10b-5; it carries
  tasks lines (create-conflict hint; flaky root-only transport test, TEST).

- 12-25 09:13: #505 (S10b-5 remote tenants) merged. Next S10b-6 (carries the
  keyset-versions duplicate-create tasks line). Follow-up in tasks: service
  byte bound on tenant names.

- 12-25 10:40: #506 (S10b-6 remote principals) merged. Next S10b-7 (carries
  distinct workload names in two fixtures).

- 12-25 12:44: #507 (S10b-7 remote services) merged; room guard dropped (lead
  ruling). Next S10b-8, carrying the service unwritable-create line and the
  tenant tasks-line note.

- 12-25 15:05: #508 (S10b-8 remote bindings) merged. Next S10b-9, carrying
  the update plan prior-policy-vs-profile check. Trust source/keyset approve
  without --tenant is in tasks.

- 12-25 16:45: #509 (S10b-9 remote grant reads) merged without a vicaya review
  (none in 70+ min; check for a late one). Next S10b-10, the last S10b row.

- 12-25 19:40: #510 (S10b-10 grant writes) merged; S10b complete (S10b-1..10).
  #509 and #510 had no vicaya review (user told). Next: pick the next M1a work.

- 12-25 19:45: assigned next M1a work: CODING D6d (audit sink change handover),
  TEST over-the-wire M1a journeys (M1a-1 first).
- 12-25 21:40: merged #511 (M1a-1 over the wire) and #512 (D6d sink handover); vicaya reviewed neither. D6 done. Next: CODING M1a-1 stale docs; TEST next over-the-wire journey (M1a-2).
- 12-25 23:50: merged #513 (docs) and #514 (M1a-2 over the wire; vicaya reviewed b47a6b0, fixes followed). D7 moved to T20.2 (M2), no M1a code. Next: CODING M1a-2 docs; TEST next wire journey.
- 12-26 01:10: merged #515 (docs) and #516 (M1a-4 over the wire; vicaya reviewed, two P3s go in the M1a-6 PR). Next: CODING M1a-4 docs; TEST M1a-6 wire.
- 12-26 02:50: merged #517 (docs) and #518 (M1a-6 over the wire). Over-the-wire journeys done: M1a-1, -2, -4, -6. Next: CODING M1a-6 docs; then assess what M1a work remains.
- 12-26 02:55: #519 open. Gate M1a audit (main bdadf54): 10/20 M1a stages implemented; planned: A03 A04 A05 A43 A48 A49 A53 A54 A64 A65; no gate job in ci.yml. Three scope questions in OWNER_ITEMS. Working meanwhile: keyset parent writer/route (CODING), A48 stage, A65, A64 harness (TEST), gate job.

- 12-26 03:34: #519 merged (49e9037). #520 (M1a-5 on the built binary, head 3b65980, signed off) open. A48 stage branch 5c41ed5+4195ab8 in my review. A65 not stampable yet (TEST adds three items after A48). CODING on keyset A1.

- 12-26 04:50: #521 merged (398c5f8): A48 M1a implemented (11/20 M1a stages). #520 to re-resolve README/pg.rs after it (TEST sends resolution first). #522 (keyset A1) in my review. Next: TEST A65 items; CODING A2/A3 and M1a-5 docs follow-up.

- 12-26 05:08: #522 (keyset A1) merged (2177057); vicaya and lead P3s routed to A2. #520 (cd9e5fd) in CI.

- 12-26 05:57: #520 merged (6433f66): M1a-5 over the wire. Next: CODING A2/A3 + M1a-5 docs follow-up (incl. demo-walkthroughs :626-635); TEST A65 items then A64 harness. Later test change: PrivateDir path(name) cleanup.

- 12-26 06:10: #523 merged (9220d35). CODING A2 needs a22_tls_write_refusals sign-off. TEST on claude/a65-m1a-stage.

- 12-26 06:28: #524 (keyset A2 routes, b721de1) open, in review. A65 branch a1c6edd in review (sign-off pending). A64 harness plan accepted (starts after A65 PR). TEST follow-up: m1a_4 demo text says no keyset parent route; CODING A3 (CLI) after #524.

- 12-26 07:50: #524 (fa868f1) and #525 (5881809, A65 implemented) merged. Next: CODING A3 (CLI + runtime-role test + T24.2) and A65 proposal docs follow-up; TEST A64 harness (+ challenge_algorithm reuse, PrivateDir path, m1a_4 keyset text + layout:41). OWNER_ITEMS scope questions still open.

- 12-26 08:30: #526 (7b737e6) and #527 (keyset CLI, A3) merged: keyset parent work complete. Follow-up: operator help wording (args.rs not_found, approve tenant kinds). A64 harness branch 4c9a664 in review.
- 12-26 10:15: #528 merged (4ebae24). #529 (A64 harness) open; second vicaya-fix round (0267eb1) signed, waiting for CI.
- 12-26 11:30: #529 merged (f1dbac2): A64 harness; A64 stays planned (14 partial tests). TEST asked to list what blocks the 8 planned M1a stages, then do the unblocked ones.
- 12-26 11:35: rulings on TEST's gap table: A43 tenant-admin negative is A43's own (served routes); OQ-IR-9 does not block A43 M1a, raised in OWNER_ITEMS; unwired live_keys is not A04 evidence. TEST order: A49 cross-tenant probes, A43, A64 pg leg, M1a-4 keysets create, A53 partials. CODING idle.
- 12-26 14:20: merged #530 (A64 remote write), #531 (M1a-4 remote keysets), #532 (A49 route probes), #533 (walkthrough docs). Open: #534 (A43 implemented; coverage-claim fix pending), #535 (A53 partials). Follow-ups: checker public_mtls_identity compare, A49 request generator, shared secret scanner (operator/tests), demo-walkthroughs A43 line after #534.
- 12-26 14:47: #534 merged (556535f): A43 M1a implemented, M1a 13 of 20. #535 (A53 partials) awaiting main merge + CI. CODING doing the demo-walkthroughs A43 line. Remaining M1a planned: A03 A04 A05 A49 A53 A54 A64, mostly waiting on OWNER_ITEMS decisions.
- 12-26 15:12: #535 (44e7d77) and #536 (9908a30) merged. M1a 13 of 20; planned A03 A04 A05 A49 A53 A54 A64, mostly waiting on OWNER_ITEMS. TEST: small follow-ups PR, then A05 hermetic partials. CODING idle.
- 12-26 16:55: merged #537 (test follow-ups), #538 (jwk module docs), #539 (public-api status wording), #540 (A05 hermetic partials; A05 stays planned, 29 partials). M1a 13 of 20. All sessions idle. Next work waits on OWNER_ITEMS decisions. Follow-ups: share A05 fixture builders, A49 request generator, shared secret scanner.
- 12-27 OWNER DECISIONS. All OWNER_ITEMS defaults approved: tag no alpha before a hybrid-aware build (T13.11); open-group writes need no second approver (OQ-WR-10); pending write exits 0 (OQ-WR-11); `verus-proof` required only before production callers switch to the verified core; token verifier/fetcher (T11.2/5/7/8, incl. A04 window) and export/import (T10.5) move to M2; hardware signer = interface only in M1a, PKCS#11 + SoftHSM2 before first release; audiences printable ASCII only, byte for byte (OQ-IR-9). AIP-0001 step 5, owner's words: "I'd expect more gains in M2. Proofs have stronger guarantees than a few tests. So as long as it doesn't slow down develop dramatically (3x longer total time), it's worth it." Lead reading: expand the verified core for the M2 workload-exchange policy, production calling it (step 6 for that policy), then make `verus-proof` required; stop and tell the owner if total time approaches 3x the service-only estimate (pilot: about 2.3x).
- 12-27 00:15 lead rulings on restage: A03 wholly M2; A04 validity-window negative M2; A53 M1a = DB refuses a stored active record, startup rejection M2 with import; A64 failing RecoverySigner counts for M1a, adapter selection + PKCS#11/SoftHSM2 gate before first release. CODING: scope docs, audience ASCII, signer scope, then T13.11 PR 1a. TEST: restage PR, then flip A54/A05/A49 after row check.
- 12-27 03:40: merged #541 (scope docs), #542 (restage), #543 (signer seam), #544 (printable-ASCII audiences), #545 (T13.11 PR 1a); vicaya silent on all five (said in verdicts). Open: TEST finish PR (A04 A05 A49 A53 A54 -> implemented, P2 doc fixes pending) and A64 flip (claude/a64-key-source-cases, under review). CODING: walkthrough lines, then T13.11 PR 1b.
- 12-27 03:55 Gate M1a list beyond the matrix (review of A64 flip): gate PR on a main merge-base with every M1a stage passed on all legs in trusted runs (reporter does not enforce trusted runs; join is manual; not a docs-only commit); audit sink: forwarder open question 2 (A19 local record wording) and D6d heartbeat timing test through run(); public-signer refusal holds by absence until T20.2 (D7); non-mechanical review of tasks §3-§7 coverage.
- 12-27 05:10: #546 merged (c99fc18): A04 A05 A49 A53 A54 M1a implemented; M1a 18 of 19 (A64 branch with TEST, key-export negative added). #547 (T13.11 PR 1b) open, reviewed; PR 2 must fix restore check order vs proposal §4 and check the pair key equals the plan's before signing.
- 12-27 06:15: #549 merged (2676505): all 19 M1a stages implemented. Gate M1a itself still open (list above). Next: #547 (reviewed, green; re-merge main), #548 (walkthrough docs + A64 rows).
- 12-27 06:20 Lead ruling (forwarder OQ2): A19's local append-only record = database audit chain + head sequence/hash log line; no file. CODING: docs PR + D6d heartbeat timing test through run().
- 12-27 06:40: #547 merged (6624dc1, T13.11 PR 1b). Queued: #548; CODING PRs sink-local-record (5f948c0) and heartbeat-run-test (bfd1dad). PR 2 plan to lead before code.
- 12-27 06:45: T13.11 PR 2 plan approved: small neutral-refactor PR first, then one cutover PR (amend 0005/0006 in place; feature ed25519-recovery; §4 check-order text fixed; pair signing path checks plan key and verifies). CODING lists failing protected files for TEST; no push until signed off. #550, #551 open.
- 12-27 07:15: #551 merged (0a45df1). #550, #548, #552 to merge one at a time (CODING merges main). review-agent doing the M1a gate readiness pass (tasks §3-§7, gate run).
- 12-27 07:35 Gate M1a readiness (review-agent): 19/19 stages passed on trusted main runs; gate NOT met. Lead dispositions: CODING G1 IssuerKeyVersion table, G2 tenant egress-allowlist read, G3 missing-sink and restore/bootstrap warnings, G4 bounded migration lock wait, G5 docs readings (T11.4 M2; PolicyRevision M2; T10.8 met by exhaustive tests+Verus; alert routing T50.6; "restore" = local recovery + dump/restore keeps replay state). Diff/dry-run (T13.3) not in gate paragraph: after gate, before first release. TEST: dump/restore test, egress listener test, gate-run scripting. Gate merge-base must be a code commit whose push run ran all legs; once M1a is in gates_passed, PRs amending A32/A64 rows must re-stamp.
- 12-27 08:10: merged #548, #550, #551, #552. Open gate work: #553 docs readings, #554 gate-collect, #555 dump/restore negatives (A64), #556 warnings (G3); CODING G2/G4/G1 + cutover; TEST gate-verdict workflow. Owner item: badges ruleset (OWNER_ITEMS.md).
- 12-27 09:05: merged #553 (d8de579), #555 (9027e5b), #554 (510335b). Pending: #556 (G3), G2/G4/G1 PRs (G1 needs sign-off: demo golden counts 29 tables), TEST gate-verdict workflow, cutover (T13.11 PR 2), then gate PR on a code merge-base.
- 12-27 09:50: merged #556 (a484f8b, G3), #557 (257bef4, G4). Pending: #558 gate-verdict, G2 PR (a22 signed off at 75876eb), G1, egress listener test (TEST), then gate-verdict dispatch and gate PR.
- 12-27 10:20: #558 merged (fcfe581). #559 (G2) in CI; G1 signed off at 3fd8ebf, PR pending; TEST trying first gate-verdict dispatch. Then: egress listener test (TEST), T13.11 cutover, gate PR.
- 12-27 11:05: first Gate verdict dispatch (run 52098902694, commit fcfe581) exit 0: M1a 19/19 passed. Not yet the gate: #559, #560, egress listener test first, then name the merge-base and gate PR (changes gates_passed). Cutover PR after that must re-stamp A32/A64 if rows change.
- 12-27 12:20: #559 #561 #560 merged (fd36fc2 = M1a gate merge-base; TEST runs verdict then opens gate PR). Cutover on side branch claude/recovery-cutover (no PR); TEST edits protected files for lead sign-off.
- 12-27 14:11: **GATE M1a PASSED AND DECLARED** (#562 → b60fb1c; verdict run 52112262358 on fd36fc2, 19/19). Now: T13.11 PR 2 (claude/recovery-cutover + -tests, lead-signed tests at cca9e10; fixes in progress; A32 row/a32_pair + re-stamp M1a next), then PR; M1b/M2 planning.
- 12-27 14:30: M2 plan in docs/aip-0001-phase2-notes.md; owner items U1-U10 in OWNER_ITEMS.md. Start T2 (Verus gate fixes) when TEST is free; no M2 code before T13.11 PR 2 merges and owner answers.
- 12-27 16:15: #563 merged (77f3eaf): T13.11 PR 2 (hybrid recovery key cutover). Remaining of T13.11: PR 3 (keygen/A64 rows) per the proposal; follow-up: demo second rotation (needs clock advance in installation.rs). Next: TEST Verus gate fixes; CODING idle until owner answers U1-U10 (M2), except T13.11 PR 3 / T13.3 diff-dry-run.
- 12-27 18:30: #564 merged (b55cf4d, Verus gate fixes). #565 (keygen, T13.11 PR 3) reviewed: merge after CODING fixes four P3s; then T13.11 done except the release-time change (switch default off). After that nothing unblocked for M2 until owner answers U1-U10.
- 12-27 19:13: #565 merged: T13.11 done except the release-time change (switch default off, before first tag). Coding/test sessions idle pending owner answers U1-U10 (M2). Unblocked candidates: T13.3 diff/dry-run (before first release).
- 12-27 20:11: T13.3 dry-run: PR1 #566 (reviewed; fixes in 91ea31b, CI), PR2 (row diff + routes; P3-4/P3-5 carried; TEST owns route security tests), PR3 CLI. #567 TEST shared helpers (signed at 54a9cbb). Then policy 'blocked' enforcement. Dependabot PRs stay held and #354 parked (earlier ruling).
- 12-27 21:55: T13.3 PR2 = claude/dry-run-routes (ff8350c); lead signed ungated_writes_private.rs MENTIONS; lead review running; TEST drafting security coverage. S9c needs cryptoki 0.12 + softhsm2: asked owner as U11.
- 12-27 22:20: #568 (PR2) review: no P1; 2 P2 + P3s sent to CODING. Follow-ups after T13.3: dry run at deadline = 503 without Retry-After; dry runs hold write locks, share the write in-flight cap, have no rate limit, log nothing on success. TEST tests signed at e037cfe.
- 12-27 23:40: #568 merged (1f7cfa8; vicaya is reviewing again). Next: TEST dry-run tests PR; CODING T13.3 PR3 (CLI), then policy 'blocked' (plan first).
- 12-27 23:42 lead rulings, slice 4 'blocked' (after PR3): per request 401 (not 403); TLS handshake alert deferred (documented as not built); blocking the only security_admin's algorithm allowed with WARN, restore-with-allowed-key tested. Checker and keyset-verification parts wait for T11.7/T11.2.
- 12-28 00:36: #569 merged (afb8d20). CODING: PR3 (operator --dry-run) running full checks; then slice 4. TEST: real-service CLI --dry-run tests after PR3.
- 12-28 02:03: #570 merged (2c72c88): T13.3 dry-run done (TEST binary tests PR pending). CODING on slice 4 'blocked'.
- 12-28 03:35: slice 4 on claude/algorithm-policy-blocked (5f5a47e, no PR). Lead: last-security_admin guard must ignore blocked-key-only admins (close in slice). TEST writing the protected A65 edits on a side branch for sign-off. #571 fix (e62ceea) signed, awaiting CI.
- 12-28 03:45: #571 merged (c7d293f): T13.3 complete incl. tests. TEST's slice-4 updates signed (edd5bf5); CODING merges them + admin guard, then opens slice-4 PR.
- 12-28 06:05: #572 (slice 4) reviewed and fixed (head 2905535), blocked only by a recovery_offline secret-scan flake (pair c all-zero seed matches signature padding). TEST fixes in own PR; then CODING merges main into #572.
- 12-28 07:30: #573 flake fix merged (ece830d). CODING merging main + vicaya follow-ups into #572 (slice 4); then verdict/merge.
- 12-28 08:15: #572 slice 4 'blocked' merged. Carry: docs P3 (d3fb527, coding's next PR); handshake alert and checker/keyset parts deferred. Release-scope leftovers: S9c PKCS#11 (owner U11), T13.11 release-time change. M2 waits for U1-U10.
- 12-28 08:20: assigned CODING M1b filler B2 (T14.4 stream fields + IR-103, carry d3fb527); TEST demo second-rotation follow-up.
- 12-28 08:20: B2 plan approved (claude/action-stream-fields): option A, lease 1..=15 only until OQ-IR-8; duration 1..=3600|null; amend 0003; TEST edits protected tests on side branch, lead signs exact commit, then one PR with d3fb527.
- 12-28 10:35: merged #574, #576 (demo second rotation), #575 (stream settings). Next: CODING B1 (plan first); TEST A53 M1b forward-migration harness (plan OK'd, keep planned).
- 12-28 10:36: B1 plan approved: 3 PRs, migrations 0014-0016 (C1 takes the next free number); keyed digests passed in, no key loading; no subject link/enrollment policy. TEST A53 harness signed off (b5a010b1), PR next.
- 12-28 12:15: #578 merged. #579 (B1 PR 1) lead review sent to CODING (2 P2 + P3s). Follow-ups: A29 closed list lacks 0014's cross-tenant references (TEST); policy audience vs client list left to handler work.
- 12-28 13:47: #579 merged (B1 PR 1, 0014). CODING on PR 2 (0015), carrying 2 P3s.
- 12-28 15:52: #580 merged (B1 PR 2, 0015). CODING on PR 3 (0016).

- 12-28 ~21:15: #581 merged (4bfd05e, 0016). B1 (M1b schema, 0014-0016) is DONE. M2 waits on owner U1-U10.

- 12-29 06:07: #354 merged (45b20da, one PG pin script, yaml 2.9.1 approved by owner). TEST on its P3 follow-up (scripts/ci; needs my sign-off before PR).

- 12-29 07:09: #612 merged (4f7404e). Two P3s held for the next change to check-postgres-pins (import.meta.main fallback; alias expansion in setImage). Both sessions idle.

- 12-29: owner agreed with defaults for U1-U10. M2 started; see the phase 2 notes, section 0.

- 12-29: owner approved U11 (cryptoki 0.12 crate; softhsm2 distro package in CI). S9c (PKCS#11 adapter) queued for CODING as M2 filler; its CI part needs lead sign-off.

## Environment facts

- GitHub release downloads of `verus-lang/verus` answer 403 in cloud sessions
  (repository not attached). Anonymous `git clone` works, crates.io and PyPI
  (`z3-solver`) are reachable, and the source build works here. GitHub Actions
  runners can download releases (not tried).

## Sessions

- Coding: `session_01HFL8qUrY3nvHxm5mdej3dM`
- Test: `session_01HFL8qV2u96zwiYp1uzLw9u`

## Open alongside the pilot (M1a), as of 2026-12-23

- #453 (S3c-3b): head 7e5f96d, vicaya's last P2 routed out; needs the opus review
  (after the usage reset, 19:00 UTC) and a merge of main. Then S3c-3a-2, then the
  S10a and S10b slices of `docs/proposals/workload-admin-routes.md`.
- #463 (test): fix signed off, waits for the owner's push approval in the test
  session. Then PR 5c.
- #354: parked. Dependabot PRs: held (#454 and #456 break CI).
- Waiting on the owner: alpha-tagging answer for T13.11, OQ-WR-10, OQ-WR-11.
