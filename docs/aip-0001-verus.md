# AIP-0001 — SkyOAuth redesign around a Verus-verified authorization core

**Proposed for external review** · 22 December 2026

Should SkyOAuth use Verus to verify workload policy and the approval of
a new service grant? Start with three existing Rust functions and one
pending operation, `service_grant_create`. Expand only if the pilot shows
that the guarantees justify the maintenance cost.

The [design](skyoauth-design.md), [task list](skyoauth-tasks.md) and
[contracts](contracts/README.md) remain authoritative. This proposal changes
no code, schema, protocol or release gate.

Retain the Rust service, PostgreSQL schema and workstation operator. Keep database
access, time sampling, credential checks and signing in the service. A small Rust
library decides which actions the supplied facts permit.

For current behavior, the central estimate is **48.2k implementation lines, 12k
specification and proof lines, and 214.3k test lines**. That totals 274.5k lines
against 276.0k today. A refactor alone projects to 264.5k. The pilot should show
whether stronger guarantees about authorization decisions justify the extra 10k
lines over that refactor.

This proposal uses [SkyOAuth at 70fc9d7][skyoauth-at-70fc9d7] and the
[milestone dependencies][milestone-dependencies]. The first comparison holds
behavior at that commit constant. Workload exchange, human login and the rest of
v0.1 are separate estimates. No Verus proof has been run for this proposal.

## Repository status at 70fc9d7

**M1a, the workload and operator foundation, is in progress.** [PR #452][pr-452]
added the pending paths for creating, updating and deleting a service grant. The
[grant writers][grant-writers] already enforce the widening acknowledgement and
choose between a direct write and a second approval. When a second approval is
required, principal binding writes and additions to a grant’s binding or audience
set still return `SecondApproverRequired` at this snapshot. The
[workload routes and CLI families][routes] remain separate work.

**The operator tests have expanded.** [PR #423][pr-423], [PR #461][pr-461] and
[PR #462][pr-462] added 21 [A22 cases][a22-cases] using the built operator against
the real listener for decisions, tenant writes and egress allowlist changes. The
[operator stage remains planned][a22-status]. Keep these partial tests and the
separate [drift checks][drift-checks] for destination length and keyset time
bounds.

**Workload identity federation (WIF) is partially implemented.** The
[conformance registry][conformance-registry] marks the M1a stages for consumption
(A24), grant selection (A25), scope resolution (A26), predicate omission and
removal (A37) and matching (A50) implemented. The [M1a workload tasks][m1a-dependencies]
include [T11.7][selected-verifier], verification at the selected registered
source only. The [A03 verifier selection stage][a03] remains planned with no
registered tests. M2 adds the GitHub, Kubernetes and generic source adapters,
exchange, issuance and the bearer gateway.

## What the core decides

Create one small Rust workspace crate, `skyoauth-core`, starting with types,
matching and scopes. Add approval and authority checks for the pilot. Defer
recovery and replay modules until the pilot has been evaluated. The service calls
the executable functions Verus checks. Each module keeps its declarative
specification and lemmas beside the executable code. Keep existing production
callers in place until the [migration gates](#migration-and-acceptance) pass.

```mermaid
flowchart TD
    Req["Grant approval request"] --> Input["Authenticate and prepare the plan"]
    Input --> Tx["Reauthorize and lock operators, then operation"]
    Tx --> Op["Core checks operation, plan and echo"]
    Op -->|Refuse| Roll["Roll back the savepoint"]
    Op -->|Checked operation| Load["Lock tenant and load grant dependencies"]
    Load --> Core["Core checks dependencies"]
    Core -->|Refuse| Roll
    Core -->|Staged change| Exec["Apply the conditional write"]
    Exec -->|Write result and time| Final["Check the result and expiry in the core"]
    Final -->|Refuse| Roll
    Final -->|Commit intent| Audit["Record approval, audit and consumption"]
    Audit --> Commit["Commit the outer transaction"]
    Commit -->|Confirmed| Reply["Return success"]
    Commit -->|Unknown| Check["Reconcile the outcome"]
```

This is the proposed approval path. The service owns the transaction and handles
errors at every database step. Only the three decision boxes in the core are proof
targets. Reads need no staged change. M2 uses the separate consumption protocol
below.

### Four rules for the interfaces

1. **Keep identities distinct.** Use separate types for tenant, actor, audience,
   grant, binding, operation, revision and time. Carry the issuer, source and
   audience with the evidence. Distinguish omitted scope from an explicit empty
   list. Compare opaque IDs and claim values byte for byte.

2. **Validate the boundary.** Accept bounded sequences of records and bytes. Check
   uniqueness, limits and cross-references before relying on them. Reject
   duplicate claims before converting them to a map. Let the verifier prove any
   required sorting or uniqueness inside the core, or let a checked constructor
   establish it. Avoid assumptions about the order of SQL rows. Use existing input
   limits. If a proof requires a tighter limit, resolve that contract change
   separately before deploying it.

3. **Return typed decisions.** Use a closed enum for refusals, pending operations
   and proposed changes. A change names its target, expected revision, dependency
   versions, exact new values and required audit records. Keep constructors
   private. Expose no handler API for changing the tenant or grant after a
   decision. Test that the executor persists exactly the authorized values. No
   arbitrary SQL, JSON patches, private keys or raw tokens enter the decision API.

4. **Specify both directions.** For every admissible input, acceptance must imply
   the policy holds and every policy-permitted input must produce the prescribed
   answer. State the exact output, denial precedence and unchanged fields. Prove
   termination of bounded loops and check arithmetic bounds. A function that
   denies every request must fail verification.

### Where each guarantee stops

| Subsystem | Property to prove in executable Rust | Evidence still required outside the core |
| --- | --- | --- |
| Matching and scopes | Check unique binding IDs and membership in the selected grant. Select the lowest matching ID in byte order. Return the exact sorted, unique requested or default scope set, or refuse the whole set. | Source authentication, duplicate claim detection, completeness of eligible rows, tenant, actor and source joins, and current status. |
| Administrative writes | Check the caller’s scoped role, target, revision, operation kind, widening rules, acknowledgement and allowed direct or pending path. Preserve unrelated fields and the 1,024-member limit on each list set. | Credential authentication, query isolation, row locks, SQL constraints and concurrent writers. |
| Second approval | Bind the operation, reviewed plan, supplied digest, actor identities and dependencies. Require a distinct approver for pending approvals. Allow only valid terminal transitions. | Digest computation and encoding, credential revocation, time sampling, durable consumption and rollback. |
| Recovery and replay | Describe the permitted replacement, revocations and audit records. Require a committed receipt matching the attempt and every consumption row, including retention times. | Signature verification, key custody, fresh output IDs, clock and rotation state, durable commit, database uniqueness across replicas, outage behavior and restore. |
| Operator | Check typed receipts against the command, scope, revision and expected result. Preserve an unknown outcome when success is ambiguous. | CLI flags, byte-level compatibility, mTLS, timeouts, redaction, server identity and interrupted writes. |
| Human identity and migration | Advance the proper epoch, preserve unaffected authority and prevent reuse of consumed state. | Actual provider protocol, browser behavior, deployment enforcement and a migration rehearsal with unchanged clients. |

Keep the [operator’s independent build][operator-build]. Its optional verified
receipt checker can be a separate leaf crate. Keep service authority out of the
CLI. Share stable wire fixtures and check both encoders against independently
reviewed examples. The [current client][current-client] validates the returned
object by kind only for kinds it knows. For a service grant it checks that the
value is an object. Treat a stronger grant receipt check as future work. A common
dependency must never pull the service or SQL into the operator.

### The first three proof obligations

- **Scope resolution (T12.8, A26).** Use only explicit defaults for an omitted
  scope and only the requested list for an explicit scope. Succeed if and only if
  the chosen list is nonempty, each token is valid and each belongs to the
  resource server, assignment, grant and any target service ceiling. Sort the
  result byte-wise and remove duplicates. Otherwise return the single scope error.
  For example, a default of `[read, write]` fails after a ceiling shrinks to
  `[read]`. The current [resolver][resolver] tolerates repeats within a list.
  OQ-IR-11 is decided for a WIF `scope` value: a repeated token is removed
  (identity-registry IR-060); it stays open for refresh.

- **Binding selection (T12.3, A25, A50).** Pass the grant’s `allowed_binding_ids`
  and eligible rows together. Before matching, the core rejects duplicate IDs in
  either input and any row outside the allowlist. Eligible IDs can be a strict
  subset. Keep the [tenant, actor, source and status checks][eligibility] and
  completeness of that subset with SQL, covered by A25 and A50. The adapter
  rejects duplicate claim names before building a map. A match requires a
  nonempty policy with every named claim present and byte-equal to its configured
  value. Return the original matching row with the least ID in byte order, or no
  row exactly when none match. Input order cannot affect the result. Never
  combine permissions.

- **Required predicates (T12.2, A37).** For the selected template, return the
  first missing or empty required value in the [declared order][declared-order],
  or accept exactly when every required value is present and nonempty. Whitespace
  alone is nonempty. Keep parity tests with [migration 0008][migration-0008].
  Source-to-template compatibility and evidence about reusable workflows require
  separate checks.

## Grant approval and workload exchange

### Grant approval on the existing service

For a direct or delegated grant create, the tenant’s `trust_admin` must
acknowledge widening. With the gate off the service applies the write directly.
With the gate on, `single_actor_mode` permits a direct write only when that same
requester also holds instance `security_admin`. Otherwise the request stores the
reviewed plan and its audit event without inserting the grant. Preserve the
separate rules for dormant impersonation creates and disable-only updates. When
approving a pending grant, the service does not read the toggle again.

Keep the service’s existing `prepare_approval` for preliminary reads and parsing.
In the [approval transaction][approval-transaction], preserve `READ COMMITTED`,
authorization before revealing the operation, and the locks on both operators
before the operation lock. Recheck the requester’s original credential and tenant
`trust_admin` role and the distinct approver’s instance `security_admin` role.
Preserve the
[clock sample after the domain write and before the audit head][clock].

```text
check_operation(locked_operators, locked_operation, prepared_plan, echo)
    -> Refusal | CheckedOperation
begin_grant_create(checked_operation), then one check per dependency read,
    in lock order: tenant, assignments, actor, target, principal, bindings,
    stored objects
    -> Refusal | StagedChange
finish_approval(staged_change, actual_write, json_equal, sampled_time)
    -> Rollback | CommitIntent
```

- Require an open operation before checking its digest. The adapter recomputes the
  digest over the locked operation. Check the stored digest first, then compare it
  to the approver’s echo and the prepared digest. Check the echoed revision
  against the locked row. Match operation, tenant, kind, expected revision (zero
  for create) and the exact [plan contents][plan-contents]. On success return a
  private `CheckedOperation` bound to this transaction and plan. Test that a
  consumed operation or bad echo fails before a conflicting tenant lock can
  delay the refusal or a disabled tenant can change its reason.

- Only then may the adapter read the tenant and grant dependencies. Recheck
  the enabled tenant, assignments and grant references in the
  [existing lock order][existing-lock-order]. For the stored snapshots of
  bindings, resource servers and optional target service principal,
  [compare every ID and revision before comparing contents][compare-snapshots]. A
  moved dependency takes precedence over unequal contents elsewhere. With all
  revisions unchanged, unequal contents mean `PlanIntegrity`.

- Stage only the named insert. Keep the staged change private to this transaction.
  Preserve the [reviewed order][plan-lists] of `allowed_binding_ids` and
  `resource_server_ids` for the digest and insert, including repetitions so the
  existing duplicate errors survive. For a successful insert, compare the
  [returned lists][grant-insert] with byte-sorted copies of the reviewed lists,
  without deduplication. Require the planned grant ID, tenant, revision 1 and
  exact values for the remaining non-JSON fields.
  Test both lists in reverse order. A plan with `[bnd_2, bnd_1]` must accept
  `[bnd_1, bnd_2]` and roll back on `[bnd_1, bnd_3]`. Verify that a repeated
  member still fails the insert.

- For `scopes`, `default_scopes` and `resource_constraints`, use the
  [update path’s PostgreSQL comparisons][grant-json]. Compare the stored
  `jsonb` columns to the reviewed values in the same transaction, keyed by
  tenant, grant ID and revision. Use `IS NOT DISTINCT FROM` for nullable
  defaults. Preserve array order. The adapter supplies the three equality
  results as trusted facts. The core requires all three for this write.
  Roll back on a missing row, failed comparison or query error. Test that
  `{"v":1e16}` matches its stored form `{"v":10000000000000000}` despite a
  different Rust number representation, while a changed value or reordered
  scope array fails. This comparison leaves the reviewed digest unchanged.

- Sample the clock once after the write, floor to microseconds and require
  `now < expires_at`. A result mismatch or expiry rolls back the savepoint
  even if the caller later commits the outer transaction. Expiry at this sample
  is the policy boundary. The proof cannot bound time spent waiting for audit
  or commit.

- Use that same time for the approval event (approver), the domain event
  (requester) and consumption. Insert the linked approval operation between the
  two events, then consume the pending operation as `applied` in the same
  transaction. Report success only after confirmed commit. Reconcile an ambiguous
  commit before any retry. Retain the [grant database tests][grant-database-tests]
  and two-connection tests for concurrent approvals, cancellation and authority
  changes.

### Workload exchange for M2

Use [the exchange contract in T21][exchange] for the first new verified path. The
[registry selector][registry-selector] already accepts a tenant, source, grant and
mode. M2 must derive the tenant from registered state with no request override.
Authenticate evidence at the selected source only, carry its ID and revision with
the claims, then reload authority. Refuse a changed source revision. Check that
the tenant, source, grant, binding, actor and any target principal and service
are enabled. Check grant mode, activation and `valid_until`, proof validity,
profile, restrictions and all ceilings. Under [IR-083][audiences], the core
must resolve exactly one requested audience to an enabled resource server
with an active same-tenant assignment. Require its ID in the grant’s
`resource_server_ids` and, for delegation, in the target service’s set too.
Test a tenant assigned A and B requesting B when only A appears in the grant
or the delegated service’s set. Each omission must deny issuance.

Preserve [ERR-024][exchange-errors]. Check request shape first. For otherwise
valid requests, test an unknown audience, one unassigned to the tenant and
one outside the grant. With a valid source, grant, binding and proof, require
identical `invalid_target` responses. Repeat with an invalid proof and require
identical `invalid_grant` responses. Report audience and scope errors only
after the source, grant, binding and proof checks pass.

For `uploaded_jwks`, bind the [verifying version][key-version] to the
evidence. Carry its tenant, keyset and version IDs, revision, fingerprint,
`effective_at` and optional `expires_at` through both exchange paths.
[Version status changes independently][version-update] of the source.

```text
decide_exchange(request, verified_evidence, authority, now, output_jti, replay_facts)
    -> Refusal | Reusable(Candidate) | NeedsConsumption(Pending)
finish_reusable(candidate, current_authority, snapshot, final_now)
    -> Refusal | IssuancePermit
finish_consumption(pending, committed_receipt, current_authority, snapshot, final_now)
    -> Refusal | IssuancePermit
```

The core decides the exact tenant, actor, subject, audience, binding, scopes,
restrictions, revision vector and expiry under the
[300-second maximum][300-second-maximum]. Direct exchange uses the workload as
`sub`. Delegation uses the preapproved service as `sub` and the workload as `act`.

The service allocates a fresh `output_jti` for each attempt. The core binds it
unchanged to the output claims in either path, including through `Pending` to
the final permit. Freshness across calls is the generator’s responsibility.
Test two exchanges of the same reusable proof with the clock frozen. Both must
reevaluate policy, and the two signed tokens must have distinct output IDs.

Only the selected source’s [stored replay mode][replay-mode] chooses the
branch. Only `reusable` can return `Reusable`. A `single_use` source requires
an on-demand assertion from an eligible `oidc_discovery` or `uploaded_jwks`
source with a locally verified signature and a nonempty signed input `jti`.
Refuse missing, empty or unverified IDs and
ineligible sources before consumption. Never substitute the output ID or
fall back to `Reusable`. Reject single-use mode for projected Kubernetes tokens
and TokenReview sources. Test each refusal with no permit and no signer call.

For single use, `replay_facts` supplies skew, current and retiring key versions,
drain deadlines and each version’s adapter-computed digest of the tenant, source,
exact issuer and verified **input** `jti`. Changing the grant or output ID cannot
change this replay identity. The core binds `Pending` to the claims, attempt
(`output_jti`) and exact [consumption rows][row-fields]. Each row carries the
tenant, source, digest, key version, `consumed_at` and `retain_until`. Use the
same whole-microsecond `now` for consumption across versions. Apply the
[rotation rules][drain] with checked time arithmetic.

- For the current version, set `retain_until = proof_exp + skew` using the
  verified input proof’s expiry.
- For each retiring version, include a row if and only if
  `consumed_at < drain_until`. Set its deadline to
  `min(proof_exp + skew, drain_until)`. Every deadline must exceed `consumed_at`.

The [registry][registry] enforces uniqueness across replicas and
[inserts the set atomically][consume-set]. The adapter constructs a receipt
only after `Consumed` and confirmed commit, using the attempt and rows actually
submitted. Compare the attempt and every field of every row with `Pending`,
independent of row order. Reject missing, extra or repeated rows. A matching
receipt is necessary but still requires the final authority and time checks.
Extend the [rotation fixture][rotation-test] with a
positive case and a receipt with identical keys but one deadline shortened by
one microsecond. The latter must yield no permit.

#### Final issuance after a wait

The [insert can block][consume-wait]. After confirmed consumption, start a
fresh, bounded transaction for issuance. Reusable exchanges enter this same
step without an insert.

For [A21][disable-rule], continuous exchange traffic must not delay a
disable indefinitely. [Overlapping `FOR SHARE` locks][reader-overlap]
can starve a writer. Once a conflicting authority write queues, later exchanges
on any replica must wait behind it or fail closed. Bound the time already
admitted exchanges can hold locks, including signing, so they drain within
the writer’s lock budget.

One option is to take transaction-level advisory locks before the authority
row locks, shared for issuance and exclusive for every conflicting write.
All paths must use the same keys for overlapping authority and acquire them
in a common order. Verify writer progress on each supported database version.

Lock the relevant authority rows in the service’s established order, including
the parent rows whose revisions guard membership changes. Reload all decision
dependencies under those locks. For uploaded keys, [lock the parent keyset
before reading the verifying version][version-lock] in a new statement.
Protect both through signing.

In that transaction, persist or resolve the immutable [`PolicyRevision`][policy-row]
for the decision. Read back the snapshot by its ID and protect it against
invalidation through signing. The adapter guarantees the ID names that row.
Both finalizers require a non-invalidated record matching the exact
tenant, profile, resource server, typed dependency revisions, binding, grant,
effective scopes and effective constraints, with no human policy. Bind that
row’s ID into the permit as [`skyoauth_policy_revision`][policy-claim].
Refuse a missing or mismatched record. Roll back staged writes on refusal.

Sample `final_now` after all waits, including snapshot persistence. Both
finalizers require the same identities and revision vector, recheck the
eligibility and audience rules above and reject any expired proof, grant or
proposed token. For uploaded keys, require the enabled parent and the same
enabled version with all evidence fields unchanged, effective by `final_now`
and unexpired at that instant. Keep the original token expiry.

Under those locks, immediately consume the private permit to sign the fixed
claims once. No permit may escape the transaction. Withhold the token on
timeout, loss of serialization or ambiguous commit. Release the response only
after confirmed success. The adapter owns locking, time and signer behavior.
The core proves the decision over the supplied facts. A committed consumption
can burn the proof even when the final check refuses.

Test with two connections. In an isolated database, have the first transaction
hold a `SHARE` lock on `consumed_assertion`. Once the second connection’s
insert is waiting, disable the grant on the first and commit. Let the insert
succeed and commit. Require no permit, signature or token. Repeat with no
disable and advance the clock past expiry during the wait. Include a positive
control with unchanged authority and time remaining.

Repeat while keeping the source revision fixed. Expire or disable the
verifying version during the wait. Neither case may yield a permit. Adding
an unrelated version while the original remains eligible must still succeed.

Test two allowed scope subsets with identical dependency revisions. Require
distinct snapshot IDs and check each signed claim against the stored scopes.
Swapping the IDs before lookup must fail both decisions. Roll back a new
snapshot after signing and verify that no token reaches the caller.

Test writer progress separately. Keep exchanges on one grant overlapping
across replicas. Queue a disable while signers hold the locks, then start
more exchanges and let the original signers finish. Require the disable to
commit on its first attempt within the [default admin timeouts][write-bounds]
without stopping traffic. No later arrival may sign ahead of the waiting
disable, and no exchange may sign under the revoked grant after commit.

Verus cannot establish that a caller actually committed. Replay, failure and
ambiguity withhold issuance. A crash after consumption can burn the proof. Keep
the database tests and require issuance tests across grants, rollback, rotation,
restart, restore and replica races. Backend resource authorization stays with
the application.

## Engineering budget for current behavior

Count nonblank, non-comment lines of Rust, SQL and TypeScript. Implementation
includes the verified executable subset. Proofs include specifications, ghost
code, invariants, lemmas and proof annotations. Tests include inline test modules,
fixtures written as code, harnesses and conformance tests. Exclude CI scripts,
demos, generated artifacts, data files and prose. The
[changes since 717186c][changes-since-717186c] leave the service, operator and
TypeScript counts unchanged. Counting tracked Rust under `tests/` except
`tests/demo/`, skipping blank lines and lines starting with `//` after trimming,
gives 48,186 lines, up 2,105. Carry that increase through every scenario.

### Measured baseline

| Component | Implementation | Tests |
| --- | ---: | ---: |
| Trust and policy | 4,282 | 11,067 |
| Admin commands and approvals | 6,901 | 33,481 |
| Registry and SQL | 12,397 | 47,737 |
| Admin HTTP and TLS | 5,711 | 29,618 |
| Local recovery, audit and runtime | 4,417 | 15,721 |
| Operator library and CLI | 14,838 | 41,525 |
| TypeScript client | 42 | 95 |
| Scenarios and harness | 0 | 48,186 |
| **Total** | **48,588** | **227,430** |

### Proposed allocation

These are engineering targets rounded by component, with the existing TypeScript,
scenario and harness counts held constant. The exact sums support comparison. They
do not predict output to the nearest line.

| Component | Implementation | Of which verified | Proofs | Tests |
| --- | ---: | ---: | ---: | ---: |
| Trust and policy | 4,400 | 600 | 2,400 | 10,800 |
| Admin commands and approvals | 6,900 | 1,400 | 5,600 | 30,000 |
| Registry and SQL | 12,400 | 200 | 800 | 45,000 |
| Admin HTTP and TLS | 5,700 | 0 | 0 | 28,000 |
| Local recovery, audit and runtime | 4,500 | 300 | 1,200 | 15,300 |
| Operator library and CLI | 14,300 | 500 | 2,000 | 36,900 |
| TypeScript client | 42 | 0 | 0 | 95 |
| Scenarios and harness | 0 | 0 | 0 | 48,186 |
| **Total** | **48,242** | **3,000** | **12,000** | **214,281** |

The proposed allocation leaves roughly 45,200 conventional lines. The registry
allocation covers predicates over records. PostgreSQL execution stays outside
Verus. The proof budget assumes four specification and proof lines per verified
executable line. This is an uncalibrated planning assumption.

**What saves tests.** The model assumes 10,149 fewer lines through shared setup
and table-driven cases, another 5,000 retired after proof review, and 2,000 added
for adapter and equivalence checks. This yields a net reduction of 13,149, or
5.8%. Many tests mix business rules and protocol checks. Retire only the
assertions the proof covers. Keep all 48,186 scenario and harness lines in both
alternatives.

Start with the repeated database and actor setup in [egress tests][egress-tests]
and [workload tests][workload-tests]. Consolidate the fixtures while keeping each
test’s authorization intent visible. Use a separate reviewed oracle for expected
policy decisions. A helper that computes expected answers from the production
policy would weaken the tests.

### What verification costs on its own

| Current scope | Implementation | Proofs | Tests | Combined |
| --- | ---: | ---: | ---: | ---: |
| Measured | 48,588 | 0 | 227,430 | 276,018 |
| Refactor only | 47,242 | 0 | 217,281 | 264,523 |
| **Refactor with Verus** | **48,242** | **12,000** | **214,281** | **274,523** |

The refactor-only comparison assumes the same fixture reuse and 1k fewer lines of
conversion and checked input handling. Adding Verus to that alternative costs
about 10k net lines. Compared with today’s code, the central estimate saves only
1.5k lines. Holding everything else constant, a proof ratio of 2 to 8 gives a
combined range of 268.5k to 286.5k. This is sensitivity to one assumption. The
uncertainty in test consolidation is separate.

## What remains through v0.1

The following is a sizing scenario for additional work beyond the measured commit,
in thousands of lines. Both approaches deliver the
[same release scope][milestone-dependencies]. A conventional implementation and a
verified design are assigned equal future executable size so the comparison gives
no automatic credit for smaller production code. Each verified subset is already
included in implementation.

| Remaining work | Impl. | Verified | Proofs | Conventional tests | Retained tests |
| --- | ---: | ---: | ---: | ---: | ---: |
| Finish M1a | 14 | 0.6 | 2.4 | 42 | 40.8 |
| M2 workload exchange | 24 | 2.4 | 9.6 | 72 | 67.2 |
| M1b human authority | 22 | 1.5 | 6 | 66 | 63 |
| M3 browser and gateway | 40 | 2.5 | 10 | 120 | 115 |
| M4 native OAuth | 17 | 1 | 4 | 51 | 49 |
| M5 and release gates | 8 | 0.5 | 2 | 24 | 23 |
| **Additional work** | **125** | **8.5** | **34** | **375** | **358** |

- **M1a** includes the T11 selected-source verifier and A03 verifier selection
  in its 14k implementation and 42k conventional test estimates, alongside
  remaining approval kinds, routes, operator commands and provisioning.
  The [route proposal][route-proposal] budgets 5,150
  route lines and 8,950 CLI lines including doc comments and inline tests. The 14k
  here is a separate executable budget that also includes the other M1a work.
  Recount after one route and command family.

- **M2** allocates roughly 8k to issuer and exchange, 6k to provider-specific
  adapters (T22–T24, excluding the shared T11 verifier), 5k
  to the bearer gateway and live checks, and 5k to the Rust workload client.
  Verify grant selection, claim construction, scope, lifetime and replay
  decisions. The [M2 acceptance test][m2-acceptance-test] remains real GitHub
  Actions and k3s workloads reaching protected APIs through Envoy.

- **M1b and M3** reserve 22k for human authority, enrollment, route and provider
  state, and 40k for browser login, sessions, routing, deployment controls and the
  SPA library. Verify transition legality, route choice, epoch invalidation and
  session eligibility. Keep browser behavior, the gateway controller and provider
  interactions under integration test. M1b can run alongside M2.

- **M4 and M5** add native OAuth, renewal and the independent Rust client, then
  migration, recovery and release work. Verify confirmation, refresh-family and
  provider-switch rules. Keep real-client rehearsal and unchanged-artifact
  migration tests. Include the
  [non-alpha recovery key requirement in T13.11][recovery-gate] as integration
  work. Device flow and active impersonation remain out of scope.

**Forecast assumptions.** The current operator has 2.8 test lines per
implementation line and the service has 4.1, excluding the separate conformance
harness. For new work assume three test lines per ordinary line, including new
scenario coverage, and one retained test line per verified line. That saves two
test lines per new verified line. These are explicit hypotheses. The future
figures have much lower confidence than the snapshot. An extra test line per
implementation line across all three approaches adds 125k to each release total.

### Cumulative comparison in thousands of lines

| Scope | Design | Implementation | Proofs | Tests | Total |
| --- | --- | ---: | ---: | ---: | ---: |
| Current | Measured | 48.6 | 0 | 227.4 | 276.0 |
| Current | Refactor only | 47.2 | 0 | 217.3 | 264.5 |
| Current | Verus | 48.2 | 12 | 214.3 | 274.5 |
| Through M2 | Current style | 86.6 | 0 | 341.4 | 428.0 |
| Through M2 | Refactor only | 85.2 | 0 | 331.3 | 416.5 |
| Through M2 | Verus | 86.2 | 24 | 322.3 | 432.5 |
| Full v0.1 | Current style | 173.6 | 0 | 602.4 | 776.0 |
| Full v0.1 | Refactor only | 172.2 | 0 | 592.3 | 764.5 |
| Full v0.1 | Verus | 173.2 | 46 | 572.3 | 791.5 |

Through M2 includes finishing M1a and the workload path. Full v0.1 includes those
plus M1b and M3–M5. The refactor-only case keeps the fixture savings and uses
the conventional estimates for all new work. Adding Verus costs **10k lines
today, 16k through M2 and 27k at release** relative to that baseline.

At release, 11.5k verified executable lines carry 46k specification and proof
lines. The model saves 20k test lines over the refactor and adds 1k executable
lines, leaving 19k lines for proofs at parity. That allows **1.65 proof lines
per verified line** (19 / 11.5), versus 2.65 against the current style.
Even a ratio of 2 leaves Verus 4k lines above the refactor.

### How the assumptions change the budget

For full v0.1, start at 791.5k lines. Each additional proof line per verified line
adds 11.5k. Each extra test line saved per newly verified line removes 8.5k.
Achieving half the planned fixture consolidation adds 5.1k. With other assumptions
fixed, a proof ratio of 2 gives 768.5k lines, and a ratio of 8 gives 837.5k.
Compare those with 776.0k for the current design and 764.5k for the refactor
alone. The pilot should measure these ratios before the team commits to a wider
rollout.

## Migration and acceptance

Steps 1–3 run in a test harness. Existing production callers remain in place
until the proof gate in step 4 and the acceptance criteria in step 5 both pass.

1. **Prove the workload policy first.** Extract
   [scope resolution][scope-resolution], [binding matching][binding-matching] and
   [required predicates][required-predicates]. Use an independent set-based
   specification and bounded executable sequences. Prove exact success and
   rejection, canonical ordering and the lowest-ID rule. Retain the
   reference-identity test unless the proof also entails that it returns the
   original input element. Budget 250–450 executable lines, 0.7–2k proof lines and
   0.3–0.6k direct test lines within the allocation above.

2. **Compare old and new decisions off the write path.** Run the same in-memory
   facts through both implementations on fixtures and generated cases. Compare
   selected IDs, revisions, scopes and rejection order. Resolve differences
   against the published contract.

3. **Exercise one grant approval in the harness.** Cover `service_grant_create`.
   Defer update and delete. Keep the existing [approval races][approval-races],
   stale dependency, failed audit and rollback tests. Require tests for actual
   response bytes and the 1 MiB limit wherever applicable. No proof of an abstract
   size bound can certify the serializer by itself. Compare the proposed writes
   and audit intent with the current implementation's, and execute each
   database change only once.

4. **Make the proof part of the build.** Pin compatible Rust, Verus and solver
   versions. Verify the production sources and features. Review the Verus guidance
   on [trusted assumptions][trusted-assumptions] and
   [unverified callers][unverified-callers]. Run `--no-cheating` and
   `-V check-api-safety` on the pilot in one command,
   `cargo verus verify --locked -p skyoauth-core --fwd-verus-args-to roots -- --no-cheating -V check-api-safety`,
   which verifies `vstd` too and passes both flags to the crate alone: Verus
   refuses to build `vstd` with `--no-cheating` (`--is-vstd` is not allowed
   with it). CI runs it in the proof gate
   ([README](../README.md#verified-core)).
   [Verification is opt-in][verus-coverage].
   Independently enumerate every executable function and method in the
   production build of `skyoauth-core`, including macro expansions. Match
   each to a verified body in the same build configuration. Fail CI on any
   skipped or unmatched body, including `#[verifier::external]`, or if the
   comparison cannot be established. Check all trusted items, including
   inherited `#[verus::trusted]` scopes, external specifications and assumptions,
   against the reviewed list. Fail on unreviewed changes. Test the gate by
   moving a resolver outside verification and by adding an unreviewed trusted
   assumption. Each must fail independently. The gate catches code of
   `skyoauth-core` that is unverified, trusted without review, or built
   differently from what Verus verified. It does not defend against a change
   that also edits the gate, `.cargo/`, CI or the build tooling; review of
   those changes controls that. Keep the
   [conformance registry][conformance-registry-rules] and mandatory execution
   legs intact.

5. **Decide whether to expand.** Keep a map from requirement to theorem,
   assumptions and retained boundary tests. Apply the same scope rule change to
   the refactor-only and verified branches. Compare review time, proof edits,
   end-to-end PR CI latency and test volume on equivalent runners. Before
   switching production callers, require zero unexplained decision differences,
   a reviewed list of assumptions and passing boundary, race and rollback tests.
   If the pilot needs trusted policy predicates or large duplicated models,
   narrow the verified surface and repeat the checks.

6. **Switch the accepted paths.** Route production callers to the checked
   executable functions only after both gates pass. Remove the superseded
   implementations. Keep further extraction independent of exchange delivery.

### Step 5 decision, 2026-12-27

The owner (relayed by the lead) expects more gains in M2, where proofs give
stronger guarantees than a few tests, and judges them worth it as long as
they do not slow development dramatically, to about three times the total
time. The lead reads this as: expand the verified core for the M2
workload-exchange policy, with production calling it (step 6 for that
policy), then make `verus-proof` a required check. Work stops and goes back
to the owner if the total time approaches three times the estimate without
verification; the pilot measured about 2.3 times.

The [M2 decision record](proposals/m2-decision-record.md) holds the proof map
and the core API for that expansion.

## Questions for external review

1. Is checking unique IDs and grant membership enough for the pilot, or should
   the core also prove the tenant, actor, source and status filters over a larger
   set? Either choice depends on completeness of the database read.

2. Can the proposed write result and consumption receipt bind the decision to one
   attempt without duplicating SQL or moving time and transaction handling into
   the core? Which existing integration tests would expose a mismatch?

3. What proof maintenance cost, change in CI latency and reduction in review
   effort would justify expanding beyond grant creation? Which tests must stay
   even after the decision predicates are proved?

[skyoauth-at-70fc9d7]: https://github.com/skyoauth/skyoauth/tree/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0
[m1a-dependencies]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L866-L876
[selected-verifier]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L505
[a03]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/tests/conformance/scenarios.toml#L70-L86
[grant-json]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/admin/workload.rs#L708-L736
[audiences]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/contracts/identity-registry.md#L849-L858
[replay-mode]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/adr/ADR-016-replay-constraints.md#L63-L84
[consume-wait]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/assertion.rs#L34-L47
[disable-rule]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L777
[exchange-errors]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/contracts/errors-retry.md#L131-L155
[policy-row]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L372-L374
[policy-claim]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/contracts/token-profiles.md#L131-L136
[key-version]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/trust.rs#L249-L264
[version-lock]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/trust/keyset.rs#L1660-L1668
[version-update]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/trust.rs#L544-L562
[reader-overlap]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/recovery.rs#L505-L510
[write-bounds]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/contracts/public-api.md#L615-L629
[verus-coverage]: https://github.com/verus-lang/verus/blob/7c69201dc9760da87be2306d74fc2f281a4fbf50/source/docs/guide/src/verus-guarantees.md
[milestone-dependencies]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L829-L844
[pr-452]: https://github.com/skyoauth/skyoauth/pull/452
[grant-writers]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/admin/mod.rs#L523-L569
[routes]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/proposals/workload-admin-routes.md#L650-L705
[pr-423]: https://github.com/skyoauth/skyoauth/pull/423
[pr-461]: https://github.com/skyoauth/skyoauth/pull/461
[pr-462]: https://github.com/skyoauth/skyoauth/pull/462
[a22-cases]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/tests/conformance/scenarios.toml#L629-L652
[a22-status]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/tests/conformance/scenarios.toml#L558-L575
[drift-checks]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/tests/harness/remote_bounds_drift.rs#L1-L26
[conformance-registry]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/tests/conformance/scenarios.toml
[operator-build]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/operator/Cargo.toml#L14-L19
[current-client]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/operator/src/remote/decide.rs#L118-L133
[resolver]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/policy/scope.rs#L13-L44
[declared-order]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/predicate.rs#L37-L104
[migration-0008]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/migrations/0008_binding_required_predicates.sql
[approval-transaction]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/operation/approval.rs#L628-L717
[clock]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/operation/approval.rs#L802-L857
[plan-contents]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/operation/grant_plan.rs#L9-L36
[existing-lock-order]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/operation/approval.rs#L1245-L1303
[compare-snapshots]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/operation/approval.rs#L1210-L1243
[grant-database-tests]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/tests/grant_approval.rs#L1-L33
[exchange]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L569-L577
[registry-selector]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/selection.rs#L5-L50
[eligibility]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/selection.rs#L128-L142
[plan-lists]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/operation/grant_plan.rs#L578-L599
[grant-insert]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/grant.rs#L553-L596
[row-fields]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/assertion.rs#L86-L106
[drain]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/migrations/README.md#L1475-L1498
[rotation-test]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/tests/registry_assertion.rs#L374-L393
[300-second-maximum]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L558-L564
[registry]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/assertion.rs#L1-L41
[consume-set]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/assertion.rs#L167-L200
[changes-since-717186c]: https://github.com/skyoauth/skyoauth/compare/717186cb58019f1d88356ee1933e3b70a04f969a...70fc9d7b4bf892cf57a386e03fcde2c81170c0a0
[egress-tests]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/tests/admin_egress.rs#L121-L177
[workload-tests]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/tests/admin_workload.rs#L135-L191
[route-proposal]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/proposals/workload-admin-routes.md#L631-L705
[m2-acceptance-test]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L623
[recovery-gate]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/docs/skyoauth-tasks.md#L825
[scope-resolution]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/policy/scope.rs#L107-L144
[binding-matching]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/policy/matching.rs#L101-L113
[required-predicates]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/src/persistence/registry/predicate.rs#L85-L104
[approval-races]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/service/tests/operation_approval.rs#L2751-L2876
[trusted-assumptions]: https://github.com/verus-lang/verus/blob/7c69201dc9760da87be2306d74fc2f281a4fbf50/source/docs/guide/src/tcb.md
[unverified-callers]: https://github.com/verus-lang/verus/blob/7c69201dc9760da87be2306d74fc2f281a4fbf50/source/docs/guide/src/calling-verified-from-unverified.md
[conformance-registry-rules]: https://github.com/skyoauth/skyoauth/blob/70fc9d7b4bf892cf57a386e03fcde2c81170c0a0/tests/conformance/README.md#L78-L86
