# Proposal (spike): disallowing a signature algorithm without recompiling

Status: spike for the lead, 2026-12-11. Proposes, implements nothing: no
code, no migration, no dependency, no contract and no test registry
change. Every change of slice scope below goes to the user through the
lead. Line numbers refer to `main` at `9cf82ea`. Labels, as in
[the signature algorithm policy](signature-algorithm-policy.md) (here
"the policy proposal"): **(pick)** a choice made here that no source
fixes; **(inferred)** a reading of the sources that no text states;
**(to verify)** a claim not checked in this repository.

## Who decided what

- **The request** (the owner, relayed by the lead, 2026-12-11): be able
  to disallow certain algorithms without recompiling the binary.
- **User rulings this spike must not widen** (the user, 2026-12-04,
  relayed by the lead; the policy proposal's
  [Questions](signature-algorithm-policy.md#questions)): U1, defaults
  every key `allowed`, `p256` and `rsa2048` flaggable, the recovery key
  exempt for the first alpha release, refusing an identity algorithm by
  deployment policy allowed; U2, `refused` means refuse new only and
  `blocked` is not built (slice 4 deferred); U3, W1, a start-time
  acknowledgement of one widening, audited as `system`; U4, TLS out of
  scope; U5, deployment-wide; U6, logs and audit only until a metrics
  exporter exists.
- **User rulings of 2026-12-11** (relayed by the lead): the recovery key
  moves to ML-DSA, a hybrid of Ed25519 and ML-DSA, or SLH-DSA, as a
  release gate (tasks T13.11); the migration path, per-use rotation, is a
  lead proposal accepted with that ruling, not separately ruled.
  Its format is in
  [the recovery-key signature format note](recovery-key-signature-format.md).
- **Earlier rulings it keeps:** the canonical public identity accepts
  exactly Ed25519 and P-256 (the user, 2026-11-27; tasks §13,
  "Canonical public identity"); IR-053, deployment configuration is
  read-only online (identity-registry :560-566); the pre-beta migration
  exception (the user, 2026-11-23; `service/migrations/README.md`
  :30-37).
- **Lead picks it builds on:** the policy proposal's picks, notably L3
  (requests enforce the mirrored row, not the process's variable) and the
  provisional keyset algorithm set (OQ-TP-3, open;
  `service/src/jwk/key.rs`:78-90).

## 1. What the policy gives without a recompile, and its limits

**Implemented at `9cf82ea`** (the policy proposal, slices 0, 1a and 1b,
#274, #285, #303): the variable `SKYOAUTH_SIGNATURE_ALGORITHMS`
(`service/src/persistence/config.rs`:44, read at :749-785), its parse
and canonical text (`service/src/algorithm_policy.rs`:307-357), the
nothing-usable check (:375-386), the mirrored column with its `CHECK`
(`service/migrations/0002_foundation.sql`:152-164), W1 and its
acknowledgement variable (`config.rs`:51-52; `mirror.rs` `check_widening`,
:636), the `change_algorithms` event (`mirror.rs`:145;
`event_actions.rs`:107), the start WARN counts (`main.rs`:346-352,
:585-660) and the `key_algorithm` columns. **Not built:** enforcement
(slice 2: "No policy refusal anywhere: that is slice 2", the policy
proposal, "Slice 1b implemented"), the listing (slice 3), `blocked`
(slice 4, deferred by U2) and metrics (slice 5, U6).

What it gives once slice 2 lands, with no recompile:

- **Narrowing at a restart.** Set a key `flagged` or `refused` and
  restart; the mirror writes the row, one `system` event records it, and
  no acknowledgement is needed (policy proposal section 3, "Widening
  needs an acknowledgement"). Under L3 every request reads the row, so
  one replica's restart narrows the whole instance (the last start wins,
  O7(b) of [the mirror rule](mirror-revision-rule.md); inferred for
  enforcement, which slice 2 builds).
- **Widening back** only with W1's `<event>;<from>;<to>` acknowledgement,
  once (U3; `algorithm_policy.rs`:412-430).
- **The vocabulary:** six keys, `ed25519`, `p256`, `p384`, `p521`, `rsa`,
  `rsa2048` (`POLICY_KEYS`, :92-99), three states, `allowed`, `flagged`,
  `refused` (`ALGORITHM_STATES`, :150; `blocked` is an unknown state,
  :166-167).
- **Online:** nothing. The one online policy write is the `PATCH` of
  `/admin/v1/instance-security-policy`, which writes only
  `widening_second_approver` and rejects any other field (public-api
  :450, API-156 :597); the algorithm policy is deployment configuration,
  read-only online (IR-053). The router that would serve the `PATCH` is
  served nowhere yet (tasks §13, "S4 write router"; D5). W2 and W3 (an
  online policy write) were not taken (U3).

Its limits:

| Limit | Source |
| --- | --- |
| A restart is needed; nothing is live | U3 (W1); IR-053 |
| `refused` stops new use only: enabled keyset versions keep verifying, credentials and checkers keep authenticating, tokens verified by a live key stay valid | U2; policy proposal :469-489 |
| Only the six keys can be named; an algorithm outside them cannot be named, but no surface accepts one either (the policy only narrows) | policy proposal section 2 |
| The recovery key is exempt | U1; `algorithm_policy.rs`:389-391 |
| TLS (audit sink, database, admin listener, fetchers) is not covered | U4 |
| No per-tenant policy (the trust source `algorithms` allowlist narrows per source) | U5; policy proposal section 3 |
| A policy that leaves no identity or keyset algorithm refuses the start | `check_usable`, :375-386 |
| A wider stale replica fails closed at its restart instead of widening | W1; policy proposal section 3 |

## 2. The gap: existing objects, and promoting slice 4

U2 settles that a broken algorithm cannot be cut off for **existing**
credentials, checkers, keyset keys or fetched keys by configuration: the
user's "disable" is "an operator disabling the objects the listing
names" (policy proposal :488-489), and neither the listing (slice 3) nor
the online writers are served yet. Cutting them off without the
operators' writes needs code today.

### What slice 4 is (the policy proposal, kept for this case)

| Part | What it does | Needs | Policy proposal |
| --- | --- | --- | --- |
| The state | `blocked`: `refused`, and existing objects on it stop verifying; a move out of it is a widening, `refused` included | the parse, the `0002` `CHECK`, W1 | :383-388, :584-592 |
| mTLS handshake | a new handshake by an operator credential or checker on a blocked algorithm ends with a TLS alert | S6 (not built) | :476, :781 |
| Established connections | each request checks the peer's stored `key_algorithm` at the lookup it already makes; refused with 403 (pick there) | S6, the S4 router | :813-825, L7 |
| Verifier | the T11.7 verifier drops blocked keys from `live_keys` | T11.7 (not built) | :443-446, :473 |
| Fetcher | an `oidc_discovery` cache drops blocked keys at once | T11.2, T11.8 (not built) | :446 |
| Audit and logs | WARN `signature_algorithm.blocked` with the credential's or checker's ID | — | :781 |
| Size | 200 code, 400 tests (that proposal's estimate) | — | :983 |

### What `blocked` would mean

- **mTLS peers.** An operator whose credential is on a blocked algorithm
  is locked out until a restore enrols an allowed replacement, a checker
  until it is rotated (policy proposal :476). If every enabled
  `security_admin` credential is on blocked algorithms, the instance
  needs break-glass recovery. The start already counts enabled
  credentials per key (`count_identities_by_policy_key`,
  `service/src/persistence/registry/trust.rs`:516); a start WARN, or a
  refusal unless acknowledged, when a block leaves no enabled
  `security_admin` credential on an unblocked algorithm is proposed
  (pick; refusing would extend the nothing-usable rule, a lead decision).
- **Tokens in flight.** Upstream tokens presented for exchange (M2) are
  refused at verification once their key leaves `live_keys` (policy
  proposal :479). SkyOAuth issues no token today; its issuer key
  algorithm is OQ-TP-3. Once it does, blocking its algorithm means
  signing stops at once, the key leaves the served JWKS, and tokens
  already issued stay verifiable by receivers that cached the JWKS until
  they expire: access tokens at most 300 seconds, internal evidence at
  most 30 seconds (ADR-010, tasks §11) (inferred). A live check (design
  §6.1) could deny them sooner (inferred; not specified).
- **The recovery key** stays exempt (U1). After T13.11, a hybrid
  recovery key stays secure while either half holds, so blocking
  `ed25519` should not block a hybrid (pick; section 3).

### An emergency path at restart, with no migration

| Option | How | Migration after the first release | Against |
| --- | --- | --- | --- |
| **E1** (pick) | `blocked` becomes a fourth state of `SKYOAUTH_SIGNATURE_ALGORITHMS`, mirrored like the others; moving into it is a narrowing (no acknowledgement), out of it a widening (W1) | none, if the `0002` `CHECK` admits `blocked` before the first release (amended in place, pre-beta) | the enforcement parts wait for S6 and T11.7; until they land, `blocked` acts as `refused` and the start says so |
| E2 | a separate variable, `SKYOAUTH_SIGNATURE_ALGORITHMS_FLOOR`, read by the process only, never mirrored; each process enforces the stricter of the row and its floor | none, ever (no column) | departs from L3 (the row, not the process's variable); replicas differ until each restarts; no event records it (the closed action list) unless one is added |
| E3 | a narrowing-only online write (W3's floor without the online widening) | the endpoint and a contract change | reverses U3 for the online half; needs S6 |

Recommendation (pick): **E1**, and land the state's text in the
vocabulary and the `0002` `CHECK` before the first release even if its
enforcement lands later, so a future emergency needs a restart, not a
migration. Promoting slice 4 from deferred to release scope reverses its
deferral under U2: **the user decides**.

## 3. Adding a new algorithm

### What it takes today

| Step | Where |
| --- | --- |
| A policy key: the enum, `POLICY_KEYS` (a fixed array of 6), `name`, `index`, the policy's `states: [AlgorithmState; 6]`, `DEFAULT_CANONICAL` | `service/src/algorithm_policy.rs`:71-84, :92-99, :103-128, :183-184, :194-196 |
| The mirrored column's `DEFAULT` and its `CHECK`, a regular expression naming each of the six keys | `0002_foundation.sql`:159-164 |
| An identity algorithm: `KeyAlgorithm` and its policy key, the SPKI check, the three `key_algorithm` `CHECK`s | `service/src/persistence/registry/model.rs`:90-117; `service/src/identity.rs`:591-606; `0003_resource_servers.sql`:157-159; `0005_operator.sql`:138-140, :324-328 |
| A keyset algorithm: `Algorithm`, `KNOWN_ALGORITHMS`, `DEFAULT_ALLOWED_ALGORITHMS`, `parse_jwk`, `PublicKey::policy_key` | `service/src/jwk/key.rs`:54-90, :235-256, :683-781 |
| The recovery key: its own format | [recovery-key signature format](recovery-key-signature-format.md) |
| The identity ruling's text, for an identity algorithm | identity-registry §7.3; tasks §13 "Canonical public identity" (a user ruling) |

So a new algorithm needs code, a `CHECK` migration on each column that
names it, and keyset parsing. That is expected: no configuration can
make a binary verify an algorithm it has no code for. What can be
localised is where the name lives.

### Proposal: one registry in code (pick)

A single table in one module, each row an algorithm: its policy name,
the surfaces it may appear on (identity, keyset, recovery), its SPKI
form, its JWS names, its key and signature sizes, and, for a hybrid, its
components. `PolicyKey`, `KeyAlgorithm`, the keyset mapping and the
recovery algorithms derive from it, and a unit test compares each
migration's `CHECK` text with the text the registry derives (a drift
test), so adding a row fails the build until the migration follows. It
widens nothing: the registry holds today's algorithms, and the identity
ruling still admits only Ed25519 and P-256.

### `CHECK` constraint or lookup table

| Option | Adding an algorithm | Fail closed | Note |
| --- | --- | --- | --- |
| **C1** (pick) `CHECK` constraints, as today, generated from the registry and pinned by the drift test | a migration that replaces each `CHECK` | yes, in the database | the slice 1b shape; no join |
| C2 a lookup table `signature_algorithm(name)` with foreign keys from every `key_algorithm` column | a migration that inserts a row | yes | one more table and its runtime grants; the policy column is not a row per key, so its `CHECK` stays |
| C3 a generic `CHECK` (a name syntax only) and the exact set in code | no migration | only in code | loses the database-side check the policy proposal chose ("Fail closed on a bad value") |

### The policy text when the vocabulary grows

The row holds every key, and `parse_canonical` requires exactly the six
(`algorithm_policy.rs`:344-353); the `0002` `CHECK` admits only that
form. After the first release, a seventh key means:

- a migration that rewrites the row and replaces the `CHECK`;
- **a rolling upgrade breaks**: once a new binary's mirror writes a
  seven-key row, an older replica reading it finds a text it cannot
  parse, and from slice 2 a request that cannot read the policy is
  refused (`PolicyUnavailable`, policy proposal section 3) (inferred);
- the W1 acknowledgement's `<from>` is the row's text, so an
  acknowledgement written for six keys never matches after the change
  (inferred).

Proposed (pick): readers ignore a key they do not know (a binary with no
code for an algorithm accepts nothing on it, so ignoring its state
cannot widen); the mirror keeps an unknown key's state when it writes,
so an older replica's restart does not erase a newer key's narrowing;
and a known key missing from the row reads as that key's introduction
state. Which introduction state is a question: `allowed` matches U1's
defaults; `refused` makes a binary that brings a new algorithm accept
nothing on it until a W1-acknowledged widening, which matches D3 ("a
write is widening if it can make some request succeed that failed
before"), but sets a new key's default, which U1 did not rule.

### Hybrids, JWKS and the recovery format

- **Hybrids** (pick): a hybrid is a registry row of its own with its
  components, and a policy key of its own. Refusing a component does not
  refuse the hybrid, since a hybrid holds while either half holds;
  refusing the hybrid's own key does.
- **The served JWKS** (M2; OQ-TP-3 open): each key's `alg` comes from the
  registry; a blocked issuer algorithm stops signing at once and leaves
  the JWKS after the longest token lifetime plus clock skew (inferred).
  JOSE names for ML-DSA are in an IETF draft **(to verify)**; uploaded
  keysets would need parser code for them (`parse_jwk` takes `RSA`, `EC`
  and `OKP` only, `key.rs`:683-781).
- **The recovery challenge and signature** carry a version and the
  algorithms ([format note](recovery-key-signature-format.md) section 4),
  so a later scheme adds a version, not a new shape.

## 4. What grows with the vocabulary

Found by searching for `rsa2048`, the canonical text and the policy
types; files read at the cited lines, the tests not read in full.

| Place | What names the six keys | Citation |
| --- | --- | --- |
| Parse and canonical text | `PolicyKey`, `POLICY_KEYS`, `name`, `index`, `states: [_; 6]`, `DEFAULT_CANONICAL`, `parse_setting`, `parse_canonical`, `widened_keys`, `check_usable`, `recovery_key_exempt`, `acknowledgement` | `service/src/algorithm_policy.rs`:71-128, :183-196, :307-430 |
| The variable | `SIGNATURE_ALGORITHMS_VAR`, `ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR`, their readers | `service/src/persistence/config.rs`:40-52, :749-801 |
| The mirror column | `DEFAULT`, the regular-expression `CHECK`, the trigger's mirrored arguments | `0002_foundation.sql`:152-164, :256-260 |
| The runtime role | the `UPDATE` list of `instance_security_policy` | `service/src/persistence/runtime_privileges.sql`:49 |
| Start validation | the start's checks and WARNs, the recovery-key exemption WARN | `service/src/main.rs`:146-160, :585-660 |
| W1 digest and acknowledgement | `check_widening`, the latest-event query, the refusal text | `service/src/persistence/registry/mirror.rs`:52-66, :182, :389-415, :636 |
| Identity algorithms | `KeyAlgorithm` and `policy_key`; three `CHECK`s; the immutability triggers | `model.rs`:90-117; `0003`:157-159; `0005`:138-140, :324-328, :441, :461 |
| Keyset derivation | `PublicKey::policy_key`, `RSA2048_MODULUS_BITS` | `service/src/jwk/key.rs`:235-256; `algorithm_policy.rs`:89 |
| Start counts | `PolicyKeyCounts`, `count_keyset_versions_by_policy_key`, `count_identities_by_policy_key` | `service/src/persistence/registry/trust.rs`:343-356, :417, :516 |
| Audit events | `instance_security_policy.change_algorithms` (no detail member, so its shape does not grow); the four planned `use_flagged_algorithm` actions | `event_actions.rs`:107; policy proposal section 4 |
| Status listing | `GET /admin/v1/signature-algorithms`, per key (slice 3, not built) | policy proposal section 4 |
| Contracts and docs | IR-053's column list; the README variable table and start rules; the migrations README | identity-registry :520-521, :560-566; `README.md`:306-307, :334-340; `service/migrations/README.md`:172 |
| Tests | the unit tests of the parse; the mirror, served-start and schema tests with the literal six-key text; the JWK size test; A65 | `algorithm_policy.rs`:438-772; `service/tests/policy_mirror.rs`; `service/tests/serve_policy_mirror.rs`; `service/tests/schema_foundation.rs`:779-803, :1006-1009; `service/tests/jwk.rs`:574; `tests/security/a65.rs` |
| Conformance | A65's scenario text ("each of the six keys") and its layout row | `tests/conformance/scenarios.toml`:1788; `docs/testing/conformance-layout.md`:200 |

`tests/security/`, `service/tests/` and `docs/testing/` are the test
session's; this spike edits none of them.

## 5. Options and recommendation

| # | Option | Disallow without recompile | Existing objects | Rulings touched | Recommendation |
| --- | --- | --- | --- | --- | --- |
| O1 | Ship the policy as ruled (slices 2 and 3) | yes, at a restart, new use only | operators disable what the listing names | none | do, as planned |
| O2 | O1, and promote slice 4 (`blocked`) to release scope with E1 | yes, at a restart, new and existing | cut off: handshakes, requests, verifier, fetcher | U2 (reverses the deferral) | **recommended**, if the user accepts reversing U2's deferral |
| O3 | O1, and only the `blocked` text in the vocabulary and the `0002` `CHECK` before the first release, its enforcement left deferred | restart only; existing objects keep working until slice 4 | as O1 | U2's deferral kept; adds an unknown state's text | fallback if O2 is declined: it removes the later migration |
| O4 | The algorithm registry, `CHECK`s generated with a drift test (C1), forward-compatible policy text | — (adding an algorithm still needs code) | — | none, if the introduction state is `allowed` | **recommended**, lead scope |
| O5 | An online narrowing write (E3) | yes, live | per O2 | U3 | not recommended now: needs S6 and a contract change |
| O6 | A process-only floor (E2) | yes, at a restart | per O2 | departs from L3 (lead pick) | not recommended: replicas differ, no event |
| O7 | Bring TLS or the recovery key under the policy | — | — | U4, U1 | not proposed; the recovery key is T13.11's |

## Questions

For the user (through the lead):

1. **Promote slice 4** (`blocked`, refuse existing) from deferred to
   release scope (O2), reversing U2's deferral? Or O3, the state's text
   only?
2. **The introduction state of a key added after the first release:**
   `allowed` (as U1's defaults) or `refused` until a W1-acknowledged
   widening?
3. **Hybrids:** does refusing or blocking a component (`ed25519`) leave
   a hybrid that contains it usable (proposed), or refuse it too?
4. **The recovery key** after T13.11: stay exempt, or gain a policy key?
   (Also [format note](recovery-key-signature-format.md), decision 3.)

For the lead:

5. The registry and C1 with its drift test (O4), against C2.
6. The forward-compatible policy text: readers ignore unknown keys, the
   mirror keeps them.
7. Under E1 or slice 4: a start WARN, or a refusal unless acknowledged,
   when a block leaves no enabled `security_admin` credential on an
   unblocked algorithm (an extension of the nothing-usable rule).
8. Whether tokens SkyOAuth issues under a blocked issuer algorithm are
   denied at the live check (design §6.1) before they expire.

## Changes other documents would need (not made here)

- The policy proposal (being edited in another slice): section 7's slice
  4 row and U2's text if the user promotes slice 4; section 3's "Fail
  closed on a bad value" if the policy text becomes forward-compatible;
  U7, now partly decided (2026-12-11: the schemes allowed, the release
  gate, the migration path).
- identity-registry §7.3 (being edited in another slice): nothing from
  this spike unless an identity algorithm is added.

## Not verified

- Nothing was built or run but the docs check.
- The rolling-upgrade failure of section 3 is read from the code and the
  policy proposal's slice 2 text; slice 2 is not built.
- The test files of section 4 were found by search, not read in full.
- The JOSE names for ML-DSA and the token lifetimes' effect on cached
  JWKS at receivers.
