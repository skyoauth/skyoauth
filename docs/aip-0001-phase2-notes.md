# AIP-0001 phase 2 (M2) notes

Work plan from the lead's readiness consultation at main b60fb1c (M1a declared). Line, time and ratio figures are estimates from one sample. M2 can start now; M1b runs only as filler until the owner decides otherwise (U10). Two things gate the first M2 code: T13.11 PR 2 merged, and the owner's answers to U1-U9 (written into the C0 decision record).

## 0. Status

- 12-29: the owner agreed with the defaults for U1-U10 (answering the lead's request for those ten; U11 is still open). Both gates on M2 code are met (T13.11 PR 2 merged as #563). Next free migration: 0017. Started: C0 (CODING), T1 (TEST).

- 12-29 ~08:55 owner: "add ES384 token signing to M2. Put crypto agility in M2 as well in case we need ML-DSA and friends." Amends U2: ES256 default or ES384 by configuration. Crypto agility work packages are to be added by C0; whether M2 ships ML-DSA itself is not decided (C0 reports cost).

- 12-29 ~09:10 owner: "a target use case for this bridge is act as external auth for envoy and minkgw/minkgw (my main integration target). The latter already implemented crypto agility." Read at minkgw 03fcfac (public repo, read only): docs/auth-design.md §3.3, §4, §5 is its contract with the bridge (gRPC ext_authz v3; fail closed, default 5 s timeout; honors headers_to_remove and append_action, so strip/overwrite identity headers; no dynamic_metadata; TLS to the bridge via BackendTLSPolicy, optional client cert). Its crypto agility is TLS policy on GatewayClass (enforce/audit, blockedKeyAlgorithms incl. P-256, kxGroups incl. X25519MLKEM768) and covers ext_authz connections; no ML-DSA found in it; it verifies no JWTs, so token algorithms only concern backends. So SkyOAuth's ext_authz listener must serve TLS that survives a P-256 block (P-384 or Ed25519 cert, X25519MLKEM768). M3: minkgw recommends a parent-domain cookie; SkyOAuth design says app-local (minkgw also supports same-origin callbacks). Open: a minkgw e2e leg in M2 (asked the owner).

- 12-29 owner: "yes, add a minkgw end-to-end test to M2". Required for the M2 gate alongside Envoy. TEST: after T1, own PR; include a P-256-blocking tlsPolicy run. CODING: amend plan/spec in C0.

- 12-29 triage of audit issues #582-#609, #611. Now (CODING after S9c): #604, #583, #582. Before M1b handlers/gate: #595, #593 (design), #594, #596 (owner A), #597. Into M2 record (#613): #585 (issuance log, design before WP5), #586, #587, #588, #589, #590, #591, #592, #611 Check part. Lead: Check-serving processes get no signing key (OQ-TM-10), so U3 needs process roles. Before first alpha: #584, #602, #603, #607, #608 (T13 boxes stay unticked), #609 (keep today's group order explicitly). Later: #598 (M3), #599, #600, #601, #605, #606.

- 12-29 #613 (C0) merged. Follow-up docs PR owed by CODING: review N1-N10 (N4, N5 before WP4). T1 PR1 signed off (d5c72c5). T3 to TEST after T1.

- 12-29 11:07 merged: #614 (01bf2d4, follow-ups), #615 (fc24eec, envoy-k3s leg). Open: #616 (PKCS#11), T1 PR2 (signed ded7b24). CODING on WP1 (order C, D, A, B; A fixtures need my sign-off). minkgw leg PR carries #615 P3s.

- 12-29 12:45 merged: #616 (3f95de7). Branches must be up to date: serialize #617 -> #618 -> #621 (WP1 PR A, signed ab14118) / #619 (reviewed; docs fix pending) / #620 (T3, signed 6567fac). Sessions merge main only when told.

- 12-29 13:41 merged: #617 (cdf335e, envoy-k3s backend). Next: #618 (merging main), then #620, #621, #619.

- 12-29 14:14 merged: #618 (9615113, WP1 C policy_revision). Merging main into #621 (WP1 A), then #619 (WP1 D), #620 (T3; fix in review). WP1 B next.

- 12-29 14:43 merged: #621 (9c877ae, WP1 A fixtures). #619 (WP1 D) merging main; then #620 (T3). CODING on WP1 PR B (claude/constraint-schema-writers; demo-denials P3 edit needs sign-off).

- 12-29 15:31 merged: #619 (80086ca, WP1 D), #620 (401140f, T3 mocks). All PRs of this round merged (#614-#621). Open work: CODING WP1 B; TEST rest of T3 then minkgw leg.

- 12-29 19:12 merged: #623 (WP1 B), #624, #625, #626, #627 (T3 follow-ups), #628 (minkgw smoke on k3s, in CI passed). Open: #629 (#623 P3s), #630 (#582 listener timeouts, fixes pending). CODING: then #604 (ruling: credential check before body read; default write deadline 50 -> 90 s), then next WPs. #631: request bounds and connection cap on the public listener, needed before /oauth/token. TEST: minkgw external-auth leg, plan first. minkgw smoke's first run hit the 30-min timeout once, cause unknown.

- 12-29 ~22:50 merged: #629, #630 (#582), #632 (minkgw external auth with stand-in Check), #634, #633 (#604; 784e8e2). Open: #635 (#583; same endpoint+name re-keys, other identity skips with WARN), then #636 (minkgw request-shape tests). CODING next: #633 low follow-ups (approve read Retry-After, stale doc claims, pkcs11 TOTAL_WAIT), then next WPs. TEST next: in-repo parts of #584/#607/#608. For #611/WP11: minkgw 0.8.2 drops fragments and re-encodes literal backslash and bad `%` before Check; other hostile targets arrive as sent, so Check must refuse them.

- 12-30 ~00:40 merged: #635 (#583), #636 (minkgw request shapes), #637 (31db0de, follow-ups). Open: #638 (#584 weekly npm audit; merging main), #639 (SECURITY.md; held until the owner enables private vulnerability reporting). #584 action pinning waits for the owner (OWNER_ITEMS F). TEST next: #607 (approved plan: tasks.md recovery-key wording, `check-release-features --tagged`, tag-triggered release workflow that publishes nothing). CODING next: next WPs; #631 before /oauth/token.

- 12-30 ~02:07 merged: #638, #640 (#607: `--tagged` guard, v* tag workflow; 1432d58). Open: #639 (held), #641 (WP2 JWS verifier; review fixes with CODING; ruling: inbound nbf optional), #642 (#631 listener bounds; in review). Follow-ups for the next change to release.yml/tasks.md, before any release publishes: AWS_LC_SYS_USE_SYSTEM "0"; T13.11 stale 'Still open' encoding entry.

- 12-30 ~04:25 merged: #641 (WP2 JWS verifier, 0e3ed0a), #642 (#631 public listener bounds, 94db229), #644 (wif profile fixture, c5f6f3d), #643 (log secret scan, 2b64918). #645 (WP3 verifier, 1f826ac) merged ~05:03. #646 (gateway log tails), #650 (WP4 PR 1, V4, 6d11ddc), #648 (a02, 264399c) merged by ~07:30. #649 (A03 partial), #652 (fixtures), #651 (proof_bounds, 0018, 36f5df8) merged by ~10:00. #654 (0018 message, 366ede9), #653 (WP4 PR 2, 02f6ddf) merged ~11:10: WP4 done. Open: #639 (held). Next: CODING follow-up (scope docs, check_claim, differential test), then WP5 plan. Carry: Refusal::Constraints wire mapping (WP6), keyset facts to WP8, EligibleBindings construction with first production caller. Before WP6 also: one shared proof_bounds parser (create/replace/approve, existing rows, pending plans); IR-153 for TokenReview sources. Follow-ups: #643 assert_eq P3 and ci.yml log tails (TEST); proof_bounds write-side validation before WP6; max_lifetime_seconds <= replay max_proof_ttl (WP9). WP3 carries the #641 and #642 P3s (A04 comments + 34-bit parity case; VerifiedProof Debug prints timestamps; slot test panic-path leak).
- 12-30 ~13:30 merged: #655 (claim lookup, floor 186), #656 (WP19 issuance log design; owner items H-N open), #657 (WP16 PR 1 algorithm registry). Next: CODING WP16 PR 2 (a65.rs signed 9e9bc00e), then finish_reusable, then WP5 5a-5d (plan first). WP5 decisions: audiences from the registry; key directory + PKCS#8 file name; issuer-key CLI later.
- 12-30 ~15:30 merged: #658 (WP16 done), #659 (finish_reusable, floor 217; WP6 adapter must carry tenant in VerifiedEvidence), #660 (WP5 5a signer). Next: CODING plans WP5 5b (issuer keys). WP22 carry: independent-library signature check.
- 12-30 ~17:45 merged: #661 (WP5 5b-1 issuer keys, 0019). Picks: server kid; every standby->active ungated by sink; disabled final; wait 450 s (DB 420, commit margin not enforced); 5c serves JWKS from committed rows, no server cache. Next: 5b-2 routes (TEST does a22/a49/a22_wire).
- 12-30 ~20:00 merged: #662 (WP5 5b-2 issuer key admin API). Next: CODING plans 5c (JWKS + metadata; needs a retirement time for the overlap, no server cache). CLI PR carry: 409 causes, WITHOUT_COMMAND.
- 12-30 ~22:35 merged: #663 (WP5 5c JWKS, own 2-conn pool; metadata + SKYOAUTH_ISSUER held for the token endpoint WP). Next: 5d roles (Check role refuses a signing key), then WP6 token endpoint; plan first.

## 1. Coding lane (one PR each, in order; C7 and C14 can move earlier to fill gaps)
| ID | Work (tasks) | Needs | Closes, with test WP |
|---|---|---|---|
| C0 | Decision record: U1-U9, lead items in §6, requirement-to-theorem map for V1-V5, core API signatures (docs) | user answers | - |
| C1 | Next free migration number (B1 takes 0014-0016): `policy_revision` + runtime grants; digest-key config loading (T10.4, T12.6, T10.9) | T13.11 PR 2 merged, U4 | - |
| C2 | Pure JWS/JWK verification: strict JSON (duplicate members refused), header policy (none/jku/x5u/jwk/crit refused), aws-lc-rs signatures, iss/aud/exp/nbf/iat with skew (T11.5, T24.3, T20.4 inbound) | C0 | - |
| C3 | Selected-source verifier for uploaded_jwks: tenant taken from the source, version window, disabled parent unusable (IR-052), evidence carries version IDs/revision/fingerprint (T11.6-7, T24.1-2) | C2 | - |
| C4 | **Verus** V4 `check_signable` + V2 `decide_exchange` | C0, T2 | - |
| C5 | Signer, `/.well-known/jwks.json` (max-age <=300 s, disabled key removed at once), metadata, `/admin/v1/issuer-keys` with the D7 sink refusal, every signature logged to the sink; `remote issuer-keys` CLI (T20.1-2, T20.6, T20.8) | C1, C4, U2, U3 | A30 A55 (T4) |
| C6 | `/oauth/token` WIF, reusable path: form parser, ERR-024 errors, verifier -> core -> PolicyRevision -> sign; production calls core, `verus-proof` becomes required (T21.1-6, T20.3, T20.5) | C3-C5 | A04 A23 A25 A26 A29 A38 A50 (T5) |
| C7 | Egress fetcher + oidc_discovery/GitHub: exact allowlist URL, no redirects, size/time bounds, bounded cache, unknown-kid limit, degraded signal, fail closed (T11.2, T11.4, T22.1-2) | C2, U6 | A03 A05 (T4) |
| C8 | **Verus** V1 consumption rows + receipt match; V3 `finish_reusable`/`finish_consumption` | C4 | - |
| C9 | Single-use path: atomic consumption; fresh finalize transaction with shared/exclusive advisory locks so writers progress (AIP); digest-key rotation drain (T21.6, T21.8, T22.7) | C6, C8 | A24 A35 (T6) |
| C10 | Tenant secret resolver (IR-034) + TokenReview source: fixed endpoint/CA/reviewer, timeout, no fallback, single_use refused (T11.8, T11.11, T23.2-4, T23.6-7) | C6, U5 | A06 A07 A28 (T7) |
| C11 | ext_authz gRPC v3 on the private listener: WIF profile check, original credential kept, identity/assertion headers stripped, mixed credentials denied (T25.1-4) | C5, U6 | A10 A13 A18 A19 A43 (T8) |
| C12 | `clients/rust` skyoauth-client: selectors, redaction, memory cache, cancellable transport, GitHub and projected-token providers, reconnect helper (T21.9, T22.3, T23.5, T26.6) | C6 wire | A12 (T8) |
| C13 | **Verus** V5 + `/internal/v1/policy/check`: checker mTLS, audience/tenant set, superseded authorization denied, unavailable never allows (T26.1-5, T14.3) | C9 | A31 A45 (T10), A21 (T6) |
| C14 | Export/import v1: redacted; semantic diff, preconditions, approval; ID mapping; active impersonation and single_use refused at import and startup; operator commands (T10.5, T14.8, T10.11) | C0 | A49 A53 A54 (T11) |
| C15 | Step-6 cleanup (retire the service `policy::` resolvers), T20.7/T24.4 docs, task ticks | all | - |

## 2. Test lane (runs alongside)
| ID | Work | Needs | Closes |
|---|---|---|---|
| T1 | envoy-k3s leg: k3d x2, pinned Envoy Gateway/egctl/Envoy, PG, reference backend (RB) with raw capture, artifact and gate-collect wiring, smoke test | pins, U7 | - |
| T2 | Fix the carried Verus gate items (§5.3); add `verus-proof` to `ci-passed` at C6 | - | - |
| T3 | GH mock with fetch counter, TRm mock, `_profiles/wif.v1.json`, shared A05 builders, A49 generator, shared secret scanner | C0 | - |
| T4 | Hermetic suites: A03, A05, A30, A55; A13 and A19 hermetic halves | C5, C7 | A03 A05 A30 A55 |
| T5 | pg exchange suites, incl. the A02 pg part and the A43 issuance half | C6 | A04 A23 A25 A26 A29 A38 A50 |
| T6 | Replica and lock suites: A24 across replicas, A35, A21 with two connections and writer progress | C9, C13 | A21 A24 A35 |
| T7 | TokenReview suites on pg (TRm) and k3s; A54 renewal; nightly kubelet-rotation leg | C10, C12, T1 | A06 A07 A28 |
| T8 | Envoy suites: A10, A13, A18, A19 Envoy half, A43 backend half, A12 bearer close and reconnect | C11, C12, T1 | A10 A12 A13 A18 A19 A43 |
| T9 | live-wif-push and live-wif-negative jobs (id-token: write on these two only); deploy/examples github, k3s, envoy | T1, C7, C11, C12, U8 | A01 A02 A36 |
| T10 | Live-check suites | C13 | A31 A45 |
| T11 | Export/import suites | C14 | A49 A53 A54 |
| T12 | Fuzz targets: form parser, selectors, profile roles (T21.7) | C6 | - |
| T13 | M2 demo journeys; gate verdict on a code merge-base (dispatch live-wif-negative there, since unfinished legs block); gate PR | all | gate |

Pairing: T1 to T3 run beside C0-C4; T4 and T5 beside C5-C9; T6, T7 and T12 beside C9-C11; T8 to T10 beside C12-C14; T11 and T13 at the end.
Critical path: C2 -> C3 -> C4 -> C5 -> C6, then C11/C12 with T1 -> T9 for the live rows. If T13.11 PR 2 slips, move C1 to just after C4.

## 3. Verus: where proofs add most (calibration: the pilot's approval.rs is 2.1k nonblank lines plus 1.4k test lines; the step-5 rule change took 2.3x, one sample)
| V | Decision (tasks; stages) | Core lines (exec+spec+proof) | Why it pays |
|---|---|---|---|
| V4 | `check_signable` (T20.2; A30 A55) | 0.3-0.5k | The last guard before every signature: typ/profile, iss, a registered `aud` string, the exact WIF claim set, act.iss, exp-iat <=300 s. It holds whatever bug sits upstream. Best value per line. |
| V2 | `decide_exchange` (T21.3-5, T12.3-8, IR-083; A25 A26 A29 A43 A50) | 1.5-2.5k | Exact sub/act/aud/scope/constraints/expiry. The audience must be in the grant, in an active assignment, and in the delegated service's set too. Reuses the proved scope, binding and predicate checks. ERR-024 precedence still rests on tests (step-5 finding). |
| V1 | Consumption rows + receipt (T21.6, T21.8; A24 A35) | 0.8-1.2k | Checked retain_until/drain arithmetic; a retiring-version row exactly when consumed_at < drain_until; an exact receipt match that ignores row order. Its bugs are one-microsecond replay holes that tests sample poorly. |
| V3 | Finalizers (AIP "Final issuance"; A21) | 0.8-1.2k | Identities, revision vector and PolicyRevision unchanged; expiry checked at final_now; key version still eligible. Locks and commit stay in the adapter, under the two-connection tests. |
| V5 | Live-check decision (T26.3-5; A31 A45 A21) | 0.8-1.3k | Checker authority, action rule, superseded authorization denied, "unavailable never allows". |
| V6 | Inbound key/claim acceptance (T11.5/7, IR-052; A03 A04) | 0.6-1k | Optional: tests already cover windows and skew well. |
- Total for V1-V5: about 4.2-6.7k core lines in 3 of 16 coding PRs (AIP allotted M2 2.4k verified + 9.6k proof lines). At 2.3-3.5x on those PRs, total M2 coding time comes to about 1.3-1.7x.
- Not worth proving: the form parser (fuzz it), JWS/JSON parsing and crypto, the fetcher and SSRF guards, the TokenReview client, ext_authz glue, the Rust client, export/import (round-trip tests instead).
- Stop rule: per PR, record wall and active time, proof edits, review findings and CI p95 (as the step-5 table did). Report at C6 and C13. Warn at 2x cumulative; stop and ask the owner as it nears 3x. Also check the cost of 1,024-member lists in V1/V2, as #483 and #486 had to.

## 4. M1b alongside M2 (one coding and one test session)
- Now, no session time: the lead settles the five pre-M1b blockers: OQ-GW-15 + the §3 RouteBundle.kind and issuer-host scope (GW-116), OQ-ADR012-4, OQ-API-15, OQ-ADR021-3.
- Worth doing as filler, because it is unblocked and shares no code with M2:
  - B1: human-state schema and repositories with no handlers (T10.3, the M1b part of T10.9, T10.10: client, code, browser flow, refresh family, session, all keyed hashes). It takes 0014-0016 (3 PRs; C1 takes the next free number).
  - B2: T14.4 stream fields + the IR-103 write-time rejection (carried from S10a-3).
  - Test side: the A53 M1b forward-migration harness, which also exercises 0014.
- Defer:
  - T14.5/T14.9 route bundles and A58: the largest item, blocked by OQ-GW-15.
  - T13.9 provider transition and A16/A17/A47/A63: blocked by three OQs.
  - A29/A46/A48 M1b: they need B1 and the routes first.
- Trade-off: M1b (about 22k implementation lines, against M2's 24k in the AIP estimate) is M3's other prerequisite. With filler only, M3 starts about one M1b-length after M2 (U10).

## 5. Carried follow-ups that block
1. T13.11 PR 2 (claude/recovery-cutover) amends 0005/0006 in place and changes the A32/A64 rows, which must be re-stamped now that M1a is in gates_passed. Merge it before C1 and before any other registry-row edit.
2. D7: C5 must refuse issuer-key enrollment, activation and publication without a validated sink, in the same PR that adds the routes. Gate M1a held this only because no such operation existed.
3. Verus gate items carried from #471: `ensures !(x)` parsed as a macro; the vstd count-1 control uses an invalid root report; a tools DIR inside the checkout trips the symlink check; an enum placed before a module's last impl renumbers hidden impls and breaks the body comparison. T2 fixes them before C4.
4. `verus-proof` becomes required at C6. The owner sets the branch ruleset; T2 adds the job to `ci-passed`.
5. The owner must approve the new dependencies (U6, U7) before C7, C10, C11 and T1.
6. Items moved to M2 and now due: PolicyRevision (C1, with A21), the fetcher side of T11.4 (C7), IR-052 (C3).
7. Retiring `policy::` (AIP step 6) touches code under the implemented M1a stages A02, A25, A26, A37, A50 and demo m1a_3. Do it in C15 with TEST, and re-stamp if the rows change.
8. TEST's carried items (A05 builders, A49 generator, shared secret scanner) feed the A05/A49 M2 stages and the T20.6 log-redaction tests. They go in T3.
Not blocking: the admin wire-fixture byte match; T13.3 diff/dry-run (C14's import diff can share it); the PKCS#11 adapter; the list fetch-budget test gap.

## 6. Decisions for the owner (default in brackets; U1-U10 decided as the defaults on 12-29)
- U1 Verus scope: [V1-V5 in C4/C8/C13; V6 only if the cumulative ratio is <=2x at C9. The pilot grant approval stays test-only and is not switched. `verus-proof` becomes required at C6.]
- U2 Algorithm of issued tokens (OQ-TP-3): [ES256 only for issuer keys. Freeze inbound to the six provisional names under the deployment policy. Post-quantum JWS waits for crypto-agility.]
- U3 Public-signer custody (`signing_key_reference`): [in-process signer reading the active key from a deployment-mounted file. The standby private key is not mounted on serving replicas; promotion is a redeploy. KMS/PKCS#11 later (T50.3).]
- U4 Replay digest key: [HMAC-SHA-256 keys in deployment config files with versioned IDs. Rotation at restart under the migrations README drain rule. Never stored in the DB or exported.]
- U5 Tenant secret references (IR-034; TokenReview CA and reviewer): [a file-backed resolver `<root>/<secret_namespace>/<ref>`, so the service holds no Kubernetes Secret read rights] versus Kubernetes API reads.
- U6 Dependencies: [hyper client features + the hyper-util client for egress; tonic/prost for gRPC ext_authz with vendored generated code, so no protoc in the build; no reqwest, and no JWT crate: our own JWS on aws-lc-rs].
- U7 Reference backend: [TypeScript connect-node + jose under tests/. It gives an independent verifier and needs no Go toolchain.]
- U8 Live legs: [an in-runner k3s stack with no persistent environment or secrets; live-wif-negative daily and on dispatch].
- U9 Rust crate: [skyoauth-client stays publish = false through M2, with a consumer test from a `cargo package` tarball; the crates.io name is decided at release].
- U10 Capacity: [keep one coding and one test session on M2, with M1b as filler; revisit after C9] versus a second pair for M1b to protect M3's start.
- Lead items (each blocks the WP named), defaults to settle in C0:
  - OQ-API-5 check wire [JSON; 200 with allow or deny; 503 when unavailable; no-store] (C13).
  - OQ-API-8 metadata [RFC 8414; list only implemented grants, token-exchange and the private URI; nothing implying two-token delegation] (C5).
  - OQ-ERR-7 store failure at /oauth/token [503 + bounded Retry-After + no-store, never invalid_grant] (C9).
  - OQ-ERR-9 and who closes A12's streams [the backend closes at exp; Envoy max_stream_duration as a backstop] (C11, T8).
  - OQ-LT-11 cache values [unknown-kid refetch <=1/min per source; negative cache 60 s; discovery refresh <=1 h; hard staleness <=24 h] (C7).
  - OQ-IR-11 [dedupe repeated scope tokens, matching the core's sorted unique output] (C4).
  - OQ-TP-7 [the two versions are independent, both 1] (C5).
  - OQ-IR-6 [export v1 uses the §3 storage names] (C14).
  - Public-standby tripwire at the WIF live check [deny and alert on signing_state=standby] (C13).
  - Pins [Envoy Gateway v1.10.x as cited in §12, with its Envoy; k3s] (T1).

## Not verified

Nothing was built. Not checked: hosted-runner feasibility of the Envoy/k3s leg, library algorithm support, crate maturity, and the cost figures. ADR-005/015/016 and design sections 5-6 were not read in full.

## M2 plan to the token endpoint (approved 12-30 ~22:40)

1 WP21 binding fit (TEST: a37/a02 diffs) and 2 WP20 signer keys (parallel) -> 3 exchange DB role/pool -> 4 adapters (tenant in VerifiedEvidence) -> 5 issuance record (0021; NEEDS owner items H-N first) -> 6b /oauth/token (stop-rule report due; verus-proof becomes required) -> 7 metadata -> 8 sealing/delivery/pruning (before WP6 gate). 6a request/response shapes any time; CLI for issuer keys is filler. Lead picks: no role variable; SKYOAUTH_DATABASE_EXCHANGE_URL required with the signing key dir; re-exchange limit 10/min per proof digest, per replica; token route on the public listener.
- 12-31 ~01:35 merged: #664 (WP21 binding fit). Carry: selection refuses stored misfit bindings (PR 4); #588 open (runner_environment, negatives). #665 in fix round (start read bounded, read failure refuses start, expired key alerts); PR 3 pushed on claude/exchange-db-role, opens after #665.
- 12-31 ~02:05 merged: #665 (WP20 signer key load). Next: PR 3 (exchange DB role/pool), then PR 4 adapters.
- 12-31 ~03:55 merged: #666 (6a /oauth/token shapes, unrouted; route obligations under T21). #667 (exchange role) in fix round.
- 12-31 ~07:05 merged: #667 (exchange DB role/pool). Next: PR 4 adapters (tenant in VerifiedEvidence; selection refuses stored misfit bindings; lock order). PR 5 needs owner items H-N.
- 12-31 ~09:30 merged: #668 (4a adapters; template fit in core). 4b: registry -> Authority + policy snapshot; carries two doc P3s from Astra on #668; held until owner item O (lock-only grants vs Q-roles ruling).
- 12-31 ~10:30: #669 review found FOR SHARE starves disables (H1). Ruling: advisory xact locks (exchange shared I,T; writers exclusive; migration 0021 triggers enforce; issuance record -> 0022); no UPDATE grants. Held for re-review + owner item O (INSERT on policy_revision).
- #670 merged (operator issuer-keys CLI).
- #669 at f9279b84: CI and both reviews clean; merges once the owner approves item O. M4 (validate constraint values on write) starts stacked on it.
  Follow-ups after merge: PG15 job runs the writer-queue test (TEST, .github); one pg_locks read per row in the 0021 guard; duplicate binding-id query; timeout wording ("lock and statement timeouts"); shared race-test helper in service/tests/common (TEST); wiring PR bounds the whole finalize under 5 s.
- Owner rulings 2027-01-01: item O approved (exchange login inserts policy_revision, ten columns); signature log items H-N take the defaults (H sink outage: keep issuing up to 1,000,000 records / 24 h, then refuse; I record before handout, send later; J 30-day retention after delivery; K one audit chain, batches of 100; L no sink: issue nothing; M live check does not look up records in v0.1; N accept unrecorded signing by a compromised token server). #669 merged. Next: M4 PR, then the issuance record (migration 0022).
- Owner rulings 2027-01-01 (A-G): A yes (#596, CODING after PR 5); B Envoy Gateway first (#611, M3); C, D, G owner actions (OWNER_ITEMS); E minkgw 0.9+ supports tlsPolicy enforce (TEST: bump pin, add the test); F TEST may read taiki-e/install-action for the v2 commit.
- #672 merged (PG15 writer-queue test). Optional: reuse junit-count.mjs for the PG15 summary at the next edit (TEST).
- minkgw 0.9.1 (TEST): resolves dot segments and unreserved encodings before external auth and routing, so SkyOAuth's Check cannot refuse them there (Check and backend see the same path). The future minkgw gateway contract (WP for M2 minkgw e2e) must address GW-002.
- #671 merged (constraint values validated on write). Follow-up: operator CLI classify a non-list success answer as unaccepted.
- #673 merged (minkgw 0.9.1, P-256 block test). TEST follow-up: offer check must assert the selected group is offered.
- Before WP6 wiring (#674 M1): a post-insert bound refusal burns an id; with a gap near max_rows, refusals widen it and recovery can need a full drain. Fix (e.g. SECURITY DEFINER read of the sequence) or accept and size max_rows.
- #674 merged (issuance record 5a). Next: 5b sealing, 5c forwarder, 5d prune; condition 9 before WP6 wiring. Render demo videos was still running at merge: check on main.
- #675 merged (5b sealing). Next: 5c forwarder delivery, then 5d prune.
- #676 merged (5c delivery). Next: 5d prune + half-bound alert; then wiring PR (condition 9, issuer-key lock, finalize bound) and 6b /oauth/token (stop-rule report due; verus-proof required).
- #677 merged (5d prune + half-bound alert). Signature log parts 1-5 done. Next: wiring PR (conditions 8-10, issuer-key lock, finalize bound), then 6b /oauth/token (stop-rule report due; verus-proof required). Owner should hear: lead amendment to condition 5 (every replica alerts while no lease is live).
- #678 merged (wiring PR1, writers' lock, 8 s floor). #679 (PR2 bound) in fixes; then PR3 finalize core, PR4 guard 0025 (before 6b route).
- #679 merged (wiring PR2, bound conditions 8-10). Next PR3 finalize core (grant diffs OK'd), PR4 guard 0025, 6b.
- #680 merged (wiring PR3, finalize core, unrouted). Next PR4 guard 0025, then 6b /oauth/token (stop-rule report to owner; verus-proof required = owner action).
- #681 merged (wiring PR4, guard 0025) and #682 (verus-proof in CI passed). Wiring done. Next: 6b-1/6b-2 /oauth/token, then 6c metadata, 7/8 before WP6 gate. TEST P3: assert verus gate step has no if:.
- #683 merged (6b-1). Next 6b-2 route (check: body read before permit, signing-input digest, SKYOAUTH_ISSUER_URL), then 6c metadata.
- #684 merged (6b-2 /oauth/token). Follow-ups: pool release helper PR (+ hostaddr test, verifier doc), issuer pinning across replicas, 6c metadata, TEST conformance scenarios A04 A23 A25 A26 A29 A38 A50.
- WP6 stop-rule raw (open->merge min / core files): 664 98/0; 665 123/0; 666 101/0; 667 262/0; 668 84/4; 669 1299/1; 670 47/0; 671 76/0; 674 168/0; 675 74/0; 676 118/0; 677 101/0; 678 151/0; 679 162/0; 680 58/0; 681 50/0; 682 21/0; 683 48/0; 684 210/0.
- #685 merged (bounded pool release). Carried: sqlx pin comment, lossy proxy count, release-timeout WARN, admin/pool.begin sites.
- #686 merged (6c metadata, token-exchange + delegation). Next: #687 scenarios batch 1, batch 2; WP6 wrap-up, then WP7.
- #687 merged (T5 batch 1: A25/A26/A29/A50 M2). Open: batch 2 (A04/A23/A38, fixture doc nit); C7 7a-7c (design approved 2027-01-02: disabled entry -> cached keys only until refresh age; private networks opt-in via SKYOAUTH_EGRESS_PRIVATE_NETWORKS/CA_FILE; webpki-roots awaits owner; #686 P3 issuer path in 7c).
- #688 merged (C7 7a egress fetcher). Next: SealTask shutdown-race fix PR, then 7b cache, 7c wiring.
- #689 merged (T5 batch 2: A04 implemented, A23/A38 partial). Follow-ups: A38 compare snapshots with registry grant revision; shared grant-update helper; 7b takes #688's two P3s (matched quote pair; Accept jwk-set+json).
- #692 (7b key cache) under review. Follow-up (not M2): IdPs whose JWKS RSA keys omit alg (e.g. Microsoft Entra) get no usable key; revisit with the source's algorithm list.
- #691 merged (A38/A23 follow-ups; A26 helper cleanup next batch).
- #690 merged (SealTask shutdown fix). #692 fixes in progress (M1/M2/L1-L4/L6); L5 and 503 mapping go to 7c.
- #692 merged (7b key cache). Carried to 7c: per-source flight/permits across revisions; Refused vs Unavailable on the wire; degraded signal/alert; issuer-path [ ] lowercase escapes; alg-less RSA limit in contract; public roots (webpki-roots awaits owner).
