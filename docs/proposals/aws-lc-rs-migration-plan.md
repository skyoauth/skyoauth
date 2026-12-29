# Proposal (plan): one crypto provider, aws-lc-rs

Status: plan for the lead, 2026-12-11; updated 2026-12-12 for the
owner's ruling on randomized signing (accepted) and the audit sink's
key-exchange order; updated 2026-12-13: **PR 1 is merged** (#356,
`8a26088`), and its key-exchange lines (section 4, PR 1; section 5)
now state the order each TLS client offers as merged. PR 1 also added
to CI the `ring` build-graph guard that D4 proposes (a step in the
`rust` job) and `AWS_LC_SYS_USE_SYSTEM: "0"` (D6, CI only). Of the
checks of section 3, **completed with PR 1**: 3(i), the MSRV check
(the `msrv` job, `cargo check` on 1.98.1, passed on PR #356's head
`0beba6e`, merged as `8a26088`), and the native aarch64 build of 3(c)
(the `rust` job's aarch64 leg passed on the same head); and of 3(j), the RustSec reading for the
pinned versions (as reported on #356: the five `aws-lc-sys` advisories,
RUSTSEC-2026-0044 to RUSTSEC-2026-0048, patched before 0.47.0, none for
the other new crates). **Outstanding**, tracked in
[tasks §13](../skyoauth-tasks.md#13-m1a-lead-decisions-2026-11-24),
"TLS provider follow-ups after #356": 3(g), the licence review and a
cargo-deny or cargo-audit gate; 3(h), build time and binary size; 3(j),
the publisher and repository tag of the six new crates. Everything else
(the S9a line, PR 3, PR 4, the open decisions) is unchanged and still
open. Docs only: no code, no manifest,
no lock file, no `deny.toml`, no CI, no test and no contract change.
Nothing in it is approved: no code or dependency change starts until the
lead approves this plan, and the dependency change itself is its own PR
with a review and a check by the owner (ruling 3). (Written before the
approval: the owner approved the plan on 2026-12-12, tasks §13 "TLS
dependency".) Line numbers refer to `main` at `5b13da9`. Labels, as in
[the crypto-agility spike](crypto-agility.md): **(pick)** a choice made
here that no source fixes; **(inferred)** a reading of the sources
that no text states; **(to verify)** a claim not checked in this
repository; **(to measure)** a number nobody has measured.
Where a call is needed it is marked **Decision for the lead** (or for the
owner) and collected in [Decisions needed](#decisions-needed).

Crate facts below were read in the local Cargo registry cache
(`~/.cargo/registry/src/index.crates.io-*/`: `aws-lc-rs` 1.18.1 and
1.19.0, `aws-lc-sys` 0.45.0 and 0.47.0, `rustls` 0.23.46, `rustls-webpki`
0.103.17, `tokio-rustls` 0.26.6, `sqlx` and `sqlx-core` 0.9.1, `ring`
0.17.14), not on crates.io, docs.rs or the projects' repositories; no web
access was used. A newer release may exist **(to verify)**.

## Who decided what

- **Ruling 1** (the owner, 2026-12-11, relayed by the lead): "Option A,
  one crypto provider": `aws-lc-rs` for TLS, replacing `ring` in
  `rustls`, `tokio-rustls` and `sqlx`, and for the recovery key pair,
  ML-DSA-87 + ECDSA P-384. The owner's reason: "the most tested
  implementation for the latest releases".
- **The recovery scheme** (ruled separately; recorded in the lead's
  brief for this plan): a
  hybrid of ML-DSA-87 and ECDSA P-384, CNSA 2.0 aligned. It replaces the
  hybrid Ed25519 + ML-DSA-65 that
  [the recovery-key signature format note](recovery-key-signature-format.md)
  recommended. Revising that note is a separate docs PR; this plan does
  not edit it and only names the points where the two meet.
- **Ruling 2** (the owner, 2026-12-11, relayed by the lead): the servers
  are Linux only. The workstation operator client was to need Linux,
  macOS and Windows; macOS and Windows support are deferred for the first
  release ("skip macOS and Windows support altogether for the first
  release"). That deferral is written up in
  `docs/proposals/linux-only-first-release.md` (PR #316, not merged at the
  time of writing; not linked here, since `main` does not have it). So
  the first release needs the `aws-lc-rs` build prerequisites on Linux
  only; what macOS and Windows will need when their support returns is
  recorded in section 3(c).
- **Ruling 3** (the owner, 2026-12-11, relayed by the lead): no code or
  Cargo change until the lead approves the plan; the dependency change is
  its own PR, with a review and a check by the owner.
- **Earlier rulings this plan touches** (each stays as it is unless the
  decision named says otherwise):
  - tasks §13, "TLS dependency" (`docs/skyoauth-tasks.md`:1045):
    `tokio-rustls` 0.26.6 "with `default-features = false` and the
    features `ring` and `tls12`". It sits under "Other rulings of the
    user, 2026-11-27", whose header says a change to any of them goes back
    to the user (:1040). Ruling 1 changes its provider (section 8.2).
  - The `rustls` edge of `operator/` for S9a, approved by the user on
    2026-12-04 (relayed by the lead) as the exact line with the `ring`
    feature ([operator-cli-remote](operator-cli-remote.md#open-questions),
    open question 1). Section 5 says what changes in it.
  - The `ed25519-dalek` 3.0.0 choice for the recovery check (the user,
    2026-11-24; ADR-013 item 7) and the hand-written point arithmetic of
    `service/src/jwk/point.rs` with "no elliptic-curve crate" added (the
    user, 2026-11-22, `point.rs`:1-4). Neither uses `ring`; section 2.4.
  - U1 (the recovery key exempt from the algorithm policy) and U4 (TLS
    out of the policy's scope), the user, 2026-12-04
    ([policy](signature-algorithm-policy.md#questions)).

### What this plan does not decide

- The recovery format: the encoding of the hybrid, the challenge `v2`,
  the seed file, the storage column, the migration from Ed25519. Those
  are the recovery note's revision (separate docs PR).
- Whether the project wants FIPS 140-3 (the owner has not asked; 3(f)).
- Whether "one provider" also covers the RustCrypto crates the tree keeps
  (`ed25519-dalek`, `sha2`, and the hashes `sqlx-postgres` needs); 3(e).
- Exact crate versions: PR 1 pins them after it resolves online.
- macOS and Windows support (deferred by ruling 2).

## 1. A correction: `aws-lc-rs` is not a dependency today

`aws-lc-rs` is in neither the manifests nor `Cargo.lock` at `5b13da9`
(checked: no package of that name in the lock). The only crypto provider
of the TLS stack is `ring` 0.17.14:

- `service/Cargo.toml`:34: `tokio-rustls = { version = "0.26.6",
  default-features = false, features = ["ring", "tls12"] }`. The comment
  above it (:30-33) says "In-process rustls only, the `ring` provider".
- `service/Cargo.toml`:29: `sqlx` with `default-features = false` and
  the feature `tls-rustls`. In `sqlx` 0.9.1 that feature is an alias:
  `tls-rustls = ["tls-rustls-ring"]` and `tls-rustls-ring =
  ["tls-rustls-ring-webpki"]` (`sqlx-0.9.1/Cargo.toml`:221, :230), which
  turns on `sqlx-core`'s `_tls-rustls-ring-webpki`, that is `rustls/ring`
  and `webpki-roots` (`sqlx-core-0.9.1/Cargo.toml`:79-83). So the
  database TLS uses `ring` too (checked; the policy proposal had left it
  "not examined", item 15).
- [operator-cli-remote](operator-cli-remote.md#tls-stack-and-the-new-dependency)
  (:134, :154) pins the planned operator line to `features = ["ring",
  "std", "tls12"]`, "no `logging`, no `aws-lc-rs`". `operator/` has no
  `rustls` line yet (`operator/Cargo.toml`:19-34): S9a is not built.
- `rustls` 0.23's **default** provider is `aws-lc-rs`: its `default`
  features are `aws_lc_rs`, `logging`, `prefer-post-quantum`, `std` and
  `tls12` (`rustls-0.23.46/Cargo.toml`:70-76), and `tokio-rustls`
  0.26.6's default includes `aws_lc_rs` (its `Cargo.toml`:56-60). This
  repository opts out of those defaults (`default-features = false`
  everywhere) and names `ring`.

## 2. Inventory of the current provider surface

### 2.1 Where `ring` comes from

`cargo tree -i ring --workspace --all-features --offline` (with
`CARGO_TARGET_DIR=/dev/shm/wt95-target`) works offline here. Result at
`5b13da9`: `ring` 0.17.14 is reached only through `rustls` 0.23.46 and
`rustls-webpki` 0.103.17, and `rustls` only through:

| Path to `rustls` | Feature that turns on `rustls/ring` |
| --- | --- |
| `skyoauth-service` → `tokio-rustls` 0.26.6 | `tokio-rustls/ring` (`service/Cargo.toml`:34) |
| `skyoauth-service` → `sqlx` 0.9.1 → `sqlx-core` (and `sqlx-postgres`, `sqlx-macros-core`) | `sqlx/tls-rustls` → `tls-rustls-ring` → `tls-rustls-ring-webpki` (:29) |
| `skyoauth-scenarios` (`tests/`) → `sqlx`, `skyoauth-service` | the same, through the service |

In `Cargo.lock`, only `rustls` and `rustls-webpki` list `"ring"` in their
dependencies (checked). There is no `reqwest`, `hyper-rustls`,
`jsonwebtoken`, `webpki` (the old crate), `openssl` or `native-tls`
package in the lock (checked by name). `skyoauth-operator` has no path to
`ring` today. The `sqlx-macros` proc macro brings `rustls` into the host
build as well (the tree above).

### 2.2 What asserts or names the provider

| Where | What it says or does | Kind |
| --- | --- | --- |
| `service/Cargo.toml`:29, :30-34 | `tls-rustls`; the `tokio-rustls` line with `ring`; "the `ring` provider" | manifest |
| `service/src/audit_sink/config.rs`:96-97 | doc: "the `ring` provider" | code doc |
| `service/src/audit_sink/config.rs`:333-335 | `ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))`, `.expect("the ring provider supports the default protocol versions")` | code |
| `service/src/audit_sink/test_acceptor.rs`:285 | `rustls::crypto::ring::default_provider()` (the test acceptor) | test-only code |
| `service/tests/serve_audit_sink.rs`:111 | `rustls::crypto::ring::default_provider()` | test |
| `service/tests/ungated_writes_private.rs`:1854-1888 | `the_tls_acceptor_dependency_is_pinned_in_the_service_manifest_only`: the exact `tokio-rustls` line with `["ring", "tls12"]`, one locked `tokio-rustls`, none for the operator | pin test (protected) |
| `README.md`:443-447, :476-480 | client keys are "the kinds the `ring` provider signs with", P-521 refused; the sink certificate "must use a key the `ring` provider verifies", no P-521 | docs |
| `docs/skyoauth-tasks.md`:1045 | "TLS dependency": `ring` and `tls12` | tasks (a user ruling) |
| `docs/proposals/operator-cli-remote.md`:134, :144-147, :152-155, :167, :173-174, :180, :240, :255, :257, :808 | the S9a line with `ring`, its closure, "no `aws-lc-rs`", the `ring` legs, "The `ring` provider", `rustls::crypto::ring::sign::any_eddsa_type`, `ring`'s key pair residual | proposal |
| `docs/proposals/audit-sink-forwarder.md`:54, :471-475 | "the `ring` provider"; the key kinds it accepts; P-521 refused | proposal |
| `docs/proposals/signature-algorithm-policy.md`:111, :217, :227, :1241, :1260 | what "`rustls`' `ring` provider" verifies, "not verified" | proposal (a survey) |
| `docs/proposals/recovery-key-signature-format.md`:295, :297 | `aws-lc-rs` "a second C crypto library beside `ring`"; `ring` "no ML-DSA" | proposal (separate PR) |
| `docs/proposals/recovery-verified-response.md`:210-231, :426-429 | the review's `ring` 0.17.14 probe; the `ring` option "kept for the record" | history; no change |

Not found (checked by search for `ring`, `aws-lc`, `CryptoProvider` and
`crypto::`): no `deny.toml` (the repository has none, as the recovery note
said at `9cf82ea`; still true at `5b13da9`), no `cargo-vet`
configuration or `supply-chain/`, no `cargo audit` or `cargo deny` step
in `.github/workflows/ci.yml` or `demo.yml`, no ADR that names `ring` or
"no aws-lc-rs" (ADR-017 :100 and :162 say "rustls" only), and nothing in
`tests/security/*`, `tests/src/*`, `tests/harness/*`, `docs/testing/*`,
`service/tests/common/mod.rs` or `service/tests/runtime_privileges.rs`
that names the provider (`tests/security/a22_wire.rs`:28 and
`docs/testing/conformance-layout.md`:106, :114 say "rustls" or "rustls
(webpki)", which stays true). `scripts/ci/gen-tls-fixtures.mjs`:74 and
the `_tls` fixture say "rustls (webpki) checks SANs only", which stays
true **(inferred: the same `rustls-webpki` does the check under either
provider)**.

### 2.3 The operator's `rustls` edge for S9a

Approved by the user for S9a (2026-12-04, relayed by the lead), not
built: the line `rustls = { version = "0.23.46", default-features =
false, features = ["ring", "std", "tls12"] }` in `operator/Cargo.toml`,
a synchronous `rustls::ClientConnection` over `std::net::TcpStream`, the
`ring` provider with TLS 1.3 and 1.2, trust only in the `--ca` file (no
system roots, no `webpki-roots`), no resumption, no early data, ALPN
`http/1.1`, key loading through `rustls::crypto::ring::sign::any_eddsa_type`
then `any_ecdsa_type` and a byte comparison against the two canonical
public key forms, and a pin test of the line and its lock entry
([operator-cli-remote](operator-cli-remote.md#tls-configuration), :176-272).
Section 5 says what changes.

### 2.4 Signature code and the crypto it uses

No code in `service/src`, `operator/src` or `tests/` calls a `ring` API
directly (checked: the only `ring` paths are the three
`rustls::crypto::ring::default_provider()` calls of 2.2). No crate for
P-256, P-384, RSA or JWT verification is in the lock (checked: no `p256`,
`p384`, `ecdsa`, `rsa` or `jsonwebtoken` package). The JWT verifier
(T11.7) is not built.

| File | Primitive | Implemented by | `aws-lc-rs` offers the same call |
| --- | --- | --- | --- |
| `service/src/persistence/registry/recovery.rs`:574 (import), :1528 (`verify_signature`) | Ed25519 `verify_strict` of the recovery response | `ed25519-dalek` 3.0.0 | an Ed25519 verify (`signature::ED25519`); whether it matches `verify_strict` (canonical `S`, small-order keys) **to verify** |
| `recovery.rs`:1510 (`recovery_key`), used by `service/src/identity.rs`:591-596 | Ed25519 key checks: decode, canonical re-encoding, `is_weak` | `ed25519-dalek` | no `is_weak` or decode-and-compare call seen in `aws-lc-rs` 1.19.0's `ed25519.rs` **(to verify)** |
| `operator/src/recovery/key.rs`, `operator/src/recovery/sign.rs` | Ed25519 key checks and deterministic signing from a 32-byte seed | `ed25519-dalek` | `Ed25519KeyPair::from_seed_unchecked`, `sign` exist (read, `ed25519.rs`:354, :443); not exercised |
| `service/src/jwk/point.rs` (used by `identity.rs` for P-256) | point validation of P-256, P-384, P-521 and Ed25519 public keys | hand-written arithmetic (the user, 2026-11-22) | public key parsing validates points **(to verify)**; not proposed |
| `service/src/identity.rs`, `operation/digest.rs`, `registry/events.rs`, `jwk/thumbprint.rs`, `audit_sink/config.rs`; `operator/src/identity.rs` | SHA-256 | `sha2` 0.11 | `digest::SHA256` (read); not proposed |
| `service/src/audit_sink/` | the TLS client's signatures and key exchange | `rustls` with `ring` | yes: `rustls::crypto::aws_lc_rs` (PR 1) |

So **`ring` leaves the build graph with the TLS switch alone** (checked
in a scratch copy, 3(e)); no signature code has to move for it. Moving
`ed25519-dalek`, `sha2` or the hand-written checks to `aws-lc-rs` is not
what ruling 1 names, and the first two are bound by earlier user rulings.

## 3. Preconditions to verify before any code

Each item: what must hold, how to verify it, and what this plan found.
"Scratch copy" means `git archive HEAD` of the manifests, the lock and
the three packages, unpacked under the session's scratch directory with
the manifest lines of PR 1 (and, for section 5, the S9a line) changed
there, then `cargo tree --offline`; the repository was not modified.

**(a) A stable ML-DSA-87 API.**
- How: read `aws-lc-rs`'s `src/signature.rs`, `src/pqdsa/`,
  `src/unstable.rs` and its CHANGELOG or release notes for the version
  PR 3 pins; compile a probe without the `unstable` feature.
- Found: in 1.19.0 (and 1.18.1), `aws_lc_rs::signature` exports
  `PqdsaKeyPair`, `PqdsaSigningAlgorithm`, `PqdsaVerificationAlgorithm`,
  `ML_DSA_87` and `ML_DSA_87_SIGNING` with no feature gate
  (`signature.rs`:309-311); the old `aws_lc_rs::unstable::signature`
  names are `#[deprecated(since = "1.18.0", note = "use
  aws_lc_rs::signature::ML_DSA_87")]` (`unstable/signature.rs`:52-53), and
  a doc comment speaks of "the stabilization of the ML-DSA API"
  (`pqdsa/key_pair.rs`:218-221). A scratch probe built with
  `aws-lc-rs = { version = "=1.19.0", default-features = false, features
  = ["aws-lc-sys"] }` (no `unstable`) on this Linux host: a key from a
  32-byte seed (`PqdsaKeyPair::from_seed`; the same seed gave the same
  public key), public key 2592 bytes, signature 4627 bytes, verify with
  `UnparsedPublicKey::new(&ML_DSA_87, …)`, a flipped byte refused. The
  docs say pure ML-DSA with an empty context, no HashML-DSA, no external
  mu (`signature.rs`:108-119).
- **Found, and it matters for the recovery note:** two signatures of the
  same message by the same key **differed**, so `PqdsaKeyPair::sign` is
  not deterministic in 1.19.0, and no deterministic variant was found in
  its sources. The recovery note picked deterministic signing to keep the
  operator crate's "no I/O, clock or random source"
  (`operator/src/recovery/mod.rs`:70). That pick cannot hold with this
  API as read; the recovery note's revision says so. **Decided** (the
  owner, 2026-12-12, relayed by the lead): randomized signing with the
  OS random source is accepted for the recovery pair's signer; see
  [Decisions needed](#randomized-signing-of-the-recovery-pair-decided-2026-12-12).
- Still to verify: the stability promise in the crate's own words
  (semver policy, CHANGELOG), the version PR 3 pins once resolved
  online, known-answer tests against the FIPS 204 vectors, and whether a
  later release adds a deterministic sign.

**(b) ECDSA P-384 with SHA-384, fixed `r || s`, raw point input.**
- How: read `signature.rs` and `ec/`; the probe above.
- Found: `ECDSA_P384_SHA384_FIXED` and `ECDSA_P384_SHA384_FIXED_SIGNING`
  exist (`signature.rs`:887, :1073); `digest::SHA384` exists
  (`digest.rs`:55). Probe: `EcdsaKeyPair::generate`, public key 97 bytes
  starting `04` (the uncompressed point; `ec/signature.rs`:162-169),
  signature 96 bytes (`r || s`), verify through
  `UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)` with the raw
  point, a flipped byte refused. Two signatures differed (a random
  nonce; no RFC 6979 deterministic call found). Keys from given bytes:
  `from_private_key_and_public_key` and `from_private_key_der` exist
  (`ec/key_pair.rs`:157, :185), not exercised; deriving a P-384 key from
  a seed is the recovery note's question.
- Still to verify: rejection of a point not on the curve and of the
  point at infinity at `UnparsedPublicKey` (a test in PR 3), and
  `r`, `s` range checks.

**(c) Builds: Linux CI now, macOS and Windows later.**
- How it builds (read in `aws-lc-sys` 0.47.0, `builder/main.rs`:709-796):
  a system AWS-LC if one is detected (below); else the CMake builder for
  a FIPS build, `AWS_LC_SYS_NO_ASM`, sanitizers, or when bindgen is
  needed; else the `cc` ("CC") builder, which needs only a C compiler.
  Bindgen is needed when the target has no pre-generated bindings; the
  crate ships them for `x86_64` and `aarch64` `unknown-linux-gnu` and
  `-musl`, `x86_64` and `aarch64` `apple-darwin`, `x86_64`, `i686` and
  `aarch64` `pc-windows-msvc`, and others (`src/`). The assembly is
  pre-generated (`aws-lc/generated-src/`), so Go and Perl are not needed
  outside the CMake builder's "no pregenerated source" mode
  (`cmake_builder.rs`:185-195).
- Found on this host (Ubuntu 24.04, gcc 13.3.0, 4 CPUs; cmake, nasm, go,
  perl and clang happen to be installed): the probe's release build used
  "Building with: CC", prebuilt bindings (`cfg universal`), and took
  22 seconds for `aws-lc-sys` and the probe together, offline
  (to measure on CI).
- **The repository's CI** has no build container: the Rust jobs run on
  GitHub-hosted `ubuntu-24.04` (`rust` x86_64, `msrv`, `rust-coverage`,
  `service-nextest`, `scenarios-pg`, `operator/ubuntu`) and
  `ubuntu-24.04-arm` (`rust` aarch64) runners (`.github/workflows/ci.yml`
  :262-274, :714-726, :738-752); the PostgreSQL service container is not
  a build image. `ring` already compiles C and assembly with `cc` on
  those runners, so a C compiler is there **(inferred: CI is green
  today)**. So PR 1 needs **no CI prerequisite step on Linux** (inferred;
  PR 1's own CI run verifies it on both architectures).
- **System detection** (`builder/system_detect.rs`:1-31): unless
  `AWS_LC_SYS_USE_SYSTEM=0`, the build script looks for an installed
  AWS-LC through `OPENSSL_DIR`, `OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR`
  and pkg-config (`openssl`, `aws-lc`, `libcrypto`, `libcrypto-awslc`),
  probes each, and links a usable one instead of the vendored source. A
  build host with an AWS-LC install would silently link it.
  **Decision for the lead (D6):** set `AWS_LC_SYS_USE_SYSTEM: "0"` in
  CI (exact text in the last section) and in the release build (T50,
  not built), or leave detection on.
- **Deferred macOS and Windows** (ruling 2; for when support returns, to
  verify on those legs then): macOS needs the Xcode command line tools'
  C compiler (prebuilt bindings exist for both Darwin targets, so the CC
  builder applies; inferred). Windows x86_64 (MSVC) needs NASM for the
  assembly, or the crate's prebuilt NASM objects: `rustls`'s `aws_lc_rs`
  feature turns on `aws-lc-rs/prebuilt-nasm` (`rustls` `Cargo.toml`
  :58-63), so they are used when NASM is missing (`aws-lc-sys`
  `README.md`:64-78); CMake is needed whenever the CMake builder is
  chosen (`cmake_builder.rs`:684-718); Windows aarch64 needs `clang-cl`
  (`cc_builder.rs`:1137-1149). The prebuilt `.obj` files are binary
  objects shipped in the crate (`builder/prebuilt-nasm/`), a supply-chain
  point for that review. **One provider per platform is not
  recommended** (pick): `ring` on one OS and `aws-lc-rs` on another
  would mean two TLS stacks to test, two sets of accepted key kinds and
  key-exchange groups (section 4, PR 1), and per-OS pin tests; the
  operator should keep one provider on every leg when macOS and Windows
  return.

**(d) `sqlx` 0.9.1 provider selection.**
- Found (manifests read, scratch copy resolved): `sqlx` 0.9.1 has
  `tls-rustls-aws-lc-rs`, `tls-rustls-aws-lc-rs-native-roots`,
  `tls-rustls-ring` (= `tls-rustls-ring-webpki`),
  `tls-rustls-ring-native-roots` and `tls-rustls` (=
  `tls-rustls-ring`) (`sqlx-0.9.1/Cargo.toml`:216-237).
  `tls-rustls-aws-lc-rs` turns on `rustls/aws-lc-rs` and `webpki-roots`
  (`sqlx-core-0.9.1/Cargo.toml`:64-68), the same roots as today. The
  provider is chosen at compile time (`sqlx-core`
  `src/net/tls/tls_rustls.rs`:110-123): `aws_lc_rs::default_provider()`
  only when no `ring` variant is on; **if both are on, `ring` wins**. In
  the scratch copy, `tls-rustls-aws-lc-rs` in place of `tls-rustls` (with
  `default-features = false` kept) leaves no `ring` in the tree.
- So the manifest must name `tls-rustls-aws-lc-rs` and never `tls-rustls`
  (which means `ring`); the pin test should pin the `sqlx` line too
  (section 7).

**(e) `tokio-rustls`, `rustls`, and `ring` elsewhere.**
- Found: `tokio-rustls` 0.26.6 has `aws-lc-rs` (= `aws_lc_rs` =
  `rustls/aws_lc_rs`) (`Cargo.toml`:52-66); `rustls` 0.23.46 has
  `aws-lc-rs` (= `aws_lc_rs`: `dep:aws-lc-rs`, `webpki/aws-lc-rs`,
  `aws-lc-rs/aws-lc-sys`, `aws-lc-rs/prebuilt-nasm`), `fips` and
  `prefer-post-quantum` (`Cargo.toml`:56-83). No other locked crate
  pulls `ring` (2.1).
- **Scratch copy with PR 1's two lines** (`tokio-rustls` `["aws-lc-rs",
  "tls12"]`, `sqlx` `tls-rustls-aws-lc-rs`), offline:
  - `cargo tree -i ring --workspace --all-features` and the same with
    `--target all`: "nothing to print". `ring` is out of the build graph.
  - Lock: six packages added, `aws-lc-rs` 1.19.0, `aws-lc-sys` 0.47.0,
    `cmake` 0.1.58, `dunce` 1.0.5, `fs_extra` 1.3.0, `jobserver` 0.1.35
    (the highest in the local cache; online resolution may pick newer,
    to verify). Built closure on x86_64 Linux (normal, build and dev
    edges): those six and `pkg-config` 0.3.34 added; `ring` 0.17.14 and
    `getrandom` 0.2.17 gone. Over every target also ten Windows crates
    gone (`windows-sys` 0.52.0, `windows-targets` 0.52.6 and its eight
    `windows_*` crates).
  - **`ring` stays in `Cargo.lock`**: its package entry, and `"ring"` in
    `rustls-webpki`'s dependency list, remain although nothing builds it.
    **(inferred)** cause: `rustls-webpki`'s `alloc = ["ring?/alloc", …]`
    is a weak dependency feature, and Cargo locks such optional
    dependencies; `sqlx-mysql` and `sqlx-sqlite` are locked but not built
    today for a similar reason (checked: `cargo tree -i sqlx-mysql`
    prints nothing). So **a test of "no `ring`" must read the resolved
    graph (`cargo tree` or `cargo metadata`), never the lock's text**;
    PR 4.
- **What "one provider" can mean.** After PR 1 the TLS stack and (after
  PR 3) the recovery pair use `aws-lc-rs` only. The tree still holds
  RustCrypto code: `ed25519-dalek`/`curve25519-dalek` and `sha2`
  (direct), and `sha2`, `hmac`, `hkdf` and `md-5` through
  `sqlx-postgres` (checked with `cargo tree -i`; that they serve the
  PostgreSQL client's SCRAM and MD5 password methods is inferred).
  **D2, decided by the lead (provisional):** "one crypto provider" means
  one TLS and signature provider in the rulings' scope, the TLS stack
  and the recovery pair, not "move every primitive we call to
  `aws-lc-rs`", which would reopen the user's 2026-11-22 and 2026-11-24
  rulings and could not remove `sqlx-postgres`'s hashes anyway.

**(f) FIPS.**
- Found: `aws-lc-rs` 1.19.0's `fips` feature is `dep:aws-lc-fips-sys`
  0.14.2 (`Cargo.toml`:85, :106-108), a separate crate not in the local
  cache; `rustls` has `fips` (`aws_lc_rs`, `aws-lc-rs?/fips`,
  `webpki/aws-lc-rs-fips`; `Cargo.toml`:77-81) and then offers only the
  FIPS key-exchange groups (`crypto/aws_lc_rs/mod.rs`:53-66).
  `aws-lc-sys`'s FIPS mode always uses the CMake builder
  (`builder/main.rs`:762-764). The ML-DSA sign carries the source comment
  "FIPS: Approved for all supported algorithms: ML-DSA-44, ML-DSA-65,
  ML-DSA-87" (`pqdsa/key_pair.rs`:237-239): that is the library's
  approved-service indicator, not a certificate.
- To verify before any FIPS claim: which `aws-lc-fips-sys` version
  matches a CMVP FIPS 140-3 certificate, whether ML-DSA and ECDSA P-384
  are inside that certificate's boundary, and the build conditions of
  its security policy (CMake, Go, a specified compiler and platform;
  all **to verify**), and whether the runtime self-test and
  `aws_lc_rs::fips` status checks are needed.
- **Question for the lead (D7), not decided here:** the owner has not
  asked for FIPS. Ruling 1's reason is test maturity, not validation.
  CNSA 2.0 alignment (the recovery scheme) does not by itself require a
  FIPS-validated module **(to verify against the CNSA 2.0 guidance)**;
  CNSA 2.0 for TLS key exchange would point at ML-KEM-1024, which the
  `aws-lc-rs` provider has (`kx_group::MLKEM1024`) but does not offer by
  default (`crypto/aws_lc_rs/mod.rs`:245-279). Neither is in this plan's
  scope.

**(g) Licensing and cargo-deny.**
- Found: no `deny.toml` exists, so no `licenses`, `bans` or `skip` list
  needs an edit (checked). Licenses as the manifests declare them:
  `aws-lc-rs` "ISC AND (Apache-2.0 OR ISC)"; `aws-lc-sys` "ISC AND
  (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND
  (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)"; `ring`
  "Apache-2.0 AND ISC"; `cmake` and `jobserver` "MIT OR Apache-2.0";
  `dunce` "CC0-1.0 OR MIT-0 OR Apache-2.0"; `fs_extra` "MIT". The
  vendored AWS-LC `LICENSE` says "Some OpenSSL-derived files also carry
  the original SSLeay copyright" (:53); whether the declared expression
  covers those terms: **to verify** (a licence review, not done here).
  The project's own licence is FSL-1.1-ALv2 (`LICENSE`); whether the
  shipped binaries' notices need to change: **to verify** with whoever
  owns licensing.
- If cargo-deny is adopted later, its allow-list must include the
  expressions above (a later PR; not proposed here).

**(h) Binary size and build time: to measure.** How: `cargo build
--release --locked -p skyoauth-service -p skyoauth-operator` before and
after PR 1 on a clean target directory, the size of the two binaries
(stripped and not), and the CI job durations of `rust`, `msrv`,
`rust-coverage`, `service-nextest` and `scenarios-pg` over a few runs.
The only number here is the probe's 22-second release build on this
host. **(inferred)** `aws-lc-sys` is compiled for the target and again
for the `sqlx-macros` host build in a release profile (build scripts and
proc macros use their own profile), as `ring` is today: to measure.

**(i) MSRV.** Found: `aws-lc-rs` 1.19.0 and `aws-lc-sys` 0.47.0 declare
`rust-version = "1.71.0"`; the workspace declares 1.98.1
(`Cargo.toml`). The offline resolution reported "Locking 6 packages to
highest Rust 1.98.1 compatible versions". The `msrv` job runs `cargo
check --locked --workspace --all-targets --all-features` on 1.98.1
(`ci.yml`:714-729), which also runs the C build script; it verifies this
in PR 1.

**(j) Supply chain.** Found: no `cargo-vet`, `supply-chain/`, `cargo
audit` or `cargo deny`; Dependabot updates Cargo weekly
(`.github/dependabot.yml`). `aws-lc-sys` ships pre-generated bindings,
pre-generated assembly and (for Windows) prebuilt NASM objects, and a
build script that may link a system library (3(c)). To verify for the
pinned versions: RustSec advisories for `aws-lc-rs`, `aws-lc-sys` and
the four build crates; the crates' provenance (publisher, repository
tag). A Dependabot bump of `aws-lc-rs` or `aws-lc-sys` changes C code
and must get the same review as PR 1 **(pick)**.

## 4. The PR sequence

Order: this plan (docs) → **PR 1** → the S9a code with the `aws-lc-rs`
line (section 5) → the recovery note's revision (docs, separate) →
**PR 3** → **PR 4**. PR 2 is proposed as not needed. PR 4 can follow PR
1 directly, since `ring` leaves the graph in PR 1. Every code PR keeps
`#![forbid(unsafe_code)]` (`service/src/lib.rs`:1,
`operator/src/lib.rs`:45, `operator/src/bin/skyoauth-operator/main.rs`
:57) and adds no `unsafe` block: the check is `git diff origin/main --
'*.rs' | grep -n '^+.*unsafe'` printing nothing, and the build passing
under the `forbid`. The C and FFI inside `aws-lc-rs` and `aws-lc-sys` are
the dependency's, as `ring`'s are today.

### PR 1: the TLS provider switch only

**Merged** (#356, `8a26088`, 2026-12-13). The bullets below are the
plan as written, except the audit sink's configuration and key-exchange
lines, which state what PR 1 did.

- **Before it:** the lead approves this plan, the exact manifest lines
  below, and D5 and D6; then the owner checks the dependency PR
  (ruling 3), and it is shown to the user before merge (D1). The tasks
  §13 "TLS dependency" bullet is a user ruling of 2026-11-27 (2.2); the
  lead has decided provisionally (D1) that the owner's option A ruling
  explicitly covers moving TLS from `ring` to `aws-lc-rs`, so PR 1
  amends that bullet and the S9a edge text, citing the ruling.
- **Scope:** the provider of every TLS surface, nothing else.
  - `service/Cargo.toml`:34: `tokio-rustls = { version = "0.26.6",
    default-features = false, features = ["aws-lc-rs", "tls12"] }` (pick:
    the hyphenated alias, as `tokio-rustls` and `rustls` both define
    it), and its comment (:30-33): "the `aws-lc-rs` provider".
  - `service/Cargo.toml`:29: `tls-rustls` → `tls-rustls-aws-lc-rs`.
  - `service/src/audit_sink/config.rs`:96-97 (doc) and :333-335,
    `test_acceptor.rs`:285, `service/tests/serve_audit_sink.rs`:111: the
    `aws-lc-rs` provider. As merged, the audit sink's client does not
    take `rustls::crypto::aws_lc_rs::default_provider()` as it is: its
    `tls_provider()` (`service/src/audit_sink/config.rs`, at `8a26088`
    :629-636) starts from it and moves `kx_group::X25519MLKEM768` to the
    front of `kx_groups`, without the `prefer-post-quantum` feature. The
    explicit `builder_with_provider` stays (:334): no process-wide
    default provider is installed.
  - `Cargo.lock`: the six packages and edges of 3(e), nothing else.
  - If the S9a code has landed before PR 1, its `operator/Cargo.toml`
    line and pin test change here too (section 5); otherwise S9a lands
    with the `aws-lc-rs` line. **D3, decided by the lead
    (provisional):** PR 1 before the S9a code, so S9a never ships
    `ring`.
- **Behaviour that changes** (read in `rustls` 0.23.46's
  `crypto/aws_lc_rs/`; each needs a test or a doc line in PR 1):
  - The audit sink's client key: `any_supported_type` and
    `any_ecdsa_type` also load **P-521** keys (`sign.rs`:51-71), so a
    P-521 client key, refused today (`README.md`:443-447), is accepted.
  - The sink's certificate: **ECDSA P-521** signatures are verified
    (`mod.rs`:167-169, :191-205), so a P-521 sink certificate, which
    fails today (`README.md`:476-480), validates.
  - **Key exchange:** the provider's default groups are X25519,
    SECP256R1, SECP384R1 and then X25519MLKEM768 without
    `prefer-post-quantum` (`mod.rs`:254-262), against `ring`'s X25519,
    SECP256R1, SECP384R1. As merged (#356), per TLS client:
    - the **audit sink's client** offers X25519MLKEM768 **first**, then
      X25519, SECP256R1, SECP384R1: its explicit `tls_provider()` reorders
      the default groups (above; pinned by
      `the_client_offers_the_hybrid_post_quantum_group_first` in
      `config.rs`, and `a_tls_1_3_sink_negotiates_the_hybrid_post_quantum_group`
      in `validate.rs` shows a TLS 1.3 handshake with a `rustls` sink
      negotiating it; TLS 1.2 uses the classical groups only);
    - the **database client** offered it **last** at `8a26088`, the
      provider's own order; since the O13 PR (#383) it offers it first,
      then X25519, through a direct `rustls` line with
      `prefer-post-quantum` (the owner's default, 2026-12-13). `sqlx` builds its `rustls` configuration itself, from
      `rustls::crypto::aws_lc_rs::default_provider()` (`sqlx-core` 0.9.1
      `src/net/tls/tls_rustls.rs`:118-128), and no crate in the build
      enabled `rustls`'s `prefer-post-quantum` at that commit. Offering it
      first there needs a direct `rustls` line with `prefer-post-quantum`
      in `service/Cargo.toml`, which this plan did not list (tasks §13,
      "Database TLS offers X25519MLKEM768 first");
    - the **operator's** TLS client does not exist yet: `operator/` has
      no `rustls` edge at `8a26088`, so PR 1 changed nothing there; its
      order is S9a's (section 5).
  - RSA client key sizes: `aws-lc-rs` knows RSA keys up to 8192 bits
    (`rsa/key.rs`:44-78); whether the README's "2048 to 4096 bits" still
    holds for the client key: **to verify** with a 8192-bit test key.
  - **Decision for the lead (D5):** accept the P-521 widening of the
    audit sink (TLS is outside the algorithm policy, U4) and document it,
    or keep today's refusal with an explicit key-kind check in
    `config.rs`. Either way the README lines change.
- **Tests:** the pin test (protected; exact text in the last section);
  a pin of the `sqlx` line (new, the test session's; pick); the audit
  sink's key-kind cases (`config.rs`:866-880) plus a P-521 key case and
  a P-521 sink certificate case per D5 (the `_tls` fixture has no P-521
  material: the generator `scripts/ci/gen-tls-fixtures.mjs` would add
  it, TEST); the existing `serve_audit_sink.rs` and `validate.rs` suites
  unchanged otherwise. CI: `rust` (x86_64, aarch64), `msrv`,
  `rust-coverage`, `service-nextest`, `scenarios-pg`, `operator` and
  `release-features` as they are. If PR #316's CI change has not
  landed, the `operator` job still has macOS and Windows legs; PR 1
  touches them only if S9a has landed (D3).
- **The Windows compile-only step:** PR 1 must also revisit the #323
  Windows compile-only step (the operator job's Windows-target check/lint
  step and its REVISIT note in ci.yml, tied to ring/aws-lc-rs).
- **Docs in PR 1:** tasks §13 "TLS dependency"; `README.md` (the two
  bullets); `operator-cli-remote.md` (section 5); `audit-sink-forwarder.md`
  :54, :471-475; the service manifest comment. Section 7 lists each.
- **Risks:** a CI runner without a C compiler (inferred not: `ring`
  needs one too); a host with a system AWS-LC (D6); the P-521 and
  key-exchange changes above; the lock picking newer versions online
  than the scratch copy (to verify in the PR); release build time (to
  measure).
- **Rollback:** revert the PR. No migration, wire format, contract or
  stored data depends on the provider; only the TLS offers above change.
- **Reviews:** the lead (code), the owner's check (ruling 3), the test
  session for `service/tests/ungated_writes_private.rs` (protected).

### PR 2: the existing signature primitives (not needed)

No code calls `ring` directly (2.4): Ed25519 is `ed25519-dalek`, the
P-256, P-384, P-521 and Ed25519 point checks are hand-written, SHA-256
is `sha2`, and no RSA verification exists. `ring` leaves the graph with
PR 1. **No PR 2** (D2, decided by the lead, provisional). Moving those
primitives would be a separate scope decision that would reopen the
user's rulings of 2026-11-22 and 2026-11-24. If the lead wants it
anyway, it is its own PR after PR 3, one primitive at a time, each
with today's tests kept green as the oracle (the small-order and
non-canonical Ed25519 cases of `recovery.rs` and `identity.rs`, the
point cases of `jwk/point.rs`).

### PR 3: the recovery pair, ML-DSA-87 + ECDSA P-384

- **Before it:** the recovery note's revision is merged (the format, the
  encoding, the seed file, the `v2` challenge, storage, the migration);
  the lead approves `aws-lc-rs` as a **direct** dependency of
  `skyoauth-service` and `skyoauth-operator` with the exact lines; the
  owner checks it; the user decides the ADR-013 item 7 revisit
  ("Ed25519 via `ed25519-dalek`") as the recovery note proposes.
- **Scope (indicative; the revised note fixes it):** `aws-lc-rs = {
  version = "=<pinned>", default-features = false, features =
  ["aws-lc-sys"] }` in both manifests (pick: the default features add
  `ring-io` and `ring-sig-verify`, which bring `untrusted` 0.7.1;
  `alloc` may be needed, to verify). Files:
  `service/src/persistence/registry/recovery.rs` and `bootstrap.rs`,
  `service/src/identity.rs` (the split of `recovery_key`),
  `service/src/local_transport/`, the `0005` amendment or a forward
  migration, `service/src/algorithm_policy.rs` and `main.rs` (the
  exemption WARN), `operator/src/recovery/`,
  `operator/src/bin/skyoauth-operator/` (`seed_file.rs`, `artifact.rs`,
  `cmd_preview.rs`, `cmd_restore.rs`), the `_recovery` fixtures
  (`*.v2.json`).
- **Tests:** known answers for ML-DSA-87 (FIPS 204 vectors, which ones
  to verify) and ECDSA P-384; a hybrid with either half flipped, cut,
  swapped or zeroed refused as one `BadSignature`; wrong lengths; points
  off the curve; the migration journey from an Ed25519 key (an operator
  restoration on a database upgraded from a tagged release by a forward
  migration: the owner, 2026-12-12, relayed by the lead, and the owner's
  standing rule that upgrades are supported only across tagged public
  releases; an untagged alpha database is recreated, with no guarantee;
  the recovery note's sections 5 and 8); A32 and A64 (the test
  session's).
- **Risks:** randomized ML-DSA and ECDSA signing (3(a), 3(b)), accepted
  (the owner, 2026-12-12, relayed by the lead): the operator's "no random
  source" property gains its exception for the recovery signer in this
  PR, and the pair's fixtures are verify-only; ML-DSA API movement between
  versions (pin exactly); the seed form of a P-384 key; FIPS
  expectations (D7); the policy interplay (section 6).
- **Rollback:** a binary-only rollback (the previous binary on the same
  database) is possible only until the release's forward migration (the
  `recovery_state.recovery_key_algorithm` column, the recovery note's
  section 5) is applied, **not** until the first hybrid key is enrolled.
  Once a tagged installation has applied it, the previous binary's
  start check refuses the database even while its recovery key is still
  Ed25519: `check_schema` reports an applied migration the binary does
  not embed as `SchemaProblem::Unknown`
  (`service/src/persistence/start_checks.rs`:141-189, :174), and the
  server does not start. From that point the rollback is a restore of
  the database from a backup taken before the migration, with the
  previous binary (the old-backup residual of TM-15 then applies), or a
  forward fix. Once a hybrid key is enrolled, a restore from such a
  backup also brings back the retired Ed25519 key, so a forward fix is
  the rollback (inferred; the recovery note's section 8 says the same).
  Before the migration is applied, reverting the code is enough.
- **Reviews:** the lead, the owner's check, the user (ADR-013 item 7,
  ruling-level format changes), the test session (fixtures, A32, A64).
  May be split into a library PR and a CLI PR (pick).

### PR 4: `ring` out, and the final policy

- **Before it:** the lead approves the policy text (D4).
- **Scope:** a test that `ring` is not in the resolved graph of the
  workspace (normal, build and dev edges, `--all-features`, every
  target), and that every `rustls`, `tokio-rustls` and `sqlx` line names
  the `aws-lc-rs` variant; the README, tasks and proposal texts that
  still say `ring`. Not the lock: `ring` stays locked through the weak
  `ring?/alloc` feature (3(e)); no manifest change removes it, and an
  edit of the lock by hand would be undone by the next resolution
  (inferred).
- **How the test reads the graph** (D4): a Rust test that runs `cargo
  metadata --offline --locked` and walks the resolve (needs `cargo` in
  the test's environment), or a CI step running `cargo tree -i ring
  --workspace --all-features --target all -e normal,build,dev` and
  failing on any output (protected `.github/`; CI's).
- **Risks:** a future dependency bringing `ring` back (the test is the
  guard); a false green if the test reads the lock text.
- **Rollback:** revert. **Reviews:** the lead; the test session or CI
  for the guard.

## 5. What changes in the S9a operator `rustls` edge

- **The line** (pick): `rustls = { version = "0.23.46", default-features
  = false, features = ["aws-lc-rs", "std", "tls12"] }`, still without
  `logging` and without `prefer-post-quantum`.
- **Closure growth** of `skyoauth-operator`, normal and build edges,
  scratch copy with PR 1 and this line, offline: on x86_64 Linux 16
  packages, `rustls`, `rustls-pki-types`, `rustls-webpki`, `aws-lc-rs`,
  `aws-lc-sys`, `untrusted` 0.9.0, `once_cell`, `libc`, and build-time
  `cc`, `cmake`, `dunce`, `find-msvc-tools`, `fs_extra`, `jobserver`,
  `pkg-config`, `shlex` (the proposal counted 11 with `ring`). Over
  every target: those less `libc` (already in the all-target closure)
  plus `getrandom` 0.4.3 and `r-efi` (through `jobserver`), 17, and none
  of `ring`'s ten Windows crates. No `webpki-roots` (checked). With PR 1
  first, no package is added to the lock (inferred from the scratch
  lock).
- **Features:** `zeroize`'s `alloc` is on in an operator-only build
  (`aws-lc-rs` depends on `zeroize` with its defaults; checked with
  `cargo tree -e features`), so the manifest comment's "Without `alloc`"
  must still be amended with the edge, as the proposal said for `ring`.
- **TLS configuration:** `rustls::crypto::aws_lc_rs::default_provider()`
  in place of the `ring` one; the protocol versions stay TLS 1.3 and 1.2
  for the clients that have them. **The remote operator client's step
  is TLS 1.3 only** (ruled, lead, 2026-12-12: it talks only to the admin
  listener, which is TLS 1.3 only; [the client note](operator-cli-remote.md),
  "TLS configuration"; its S9a acceptance test refuses a TLS 1.2-only
  server), so its provider step sets the protocol versions to TLS 1.3
  alone. This plan compares the clients on the protocol versions only:
  every client keeps its other existing connection settings (trust roots,
  resumption, early data, ALPN: the syslog sink's defaults, PostgreSQL's
  `webpki-roots`), and the remote operator client's own (the `--ca` trust
  only, `Resumption::disabled()`, no early data, ALPN `http/1.1`) are
  S9a's, in the client note.
  With this line (no `prefer-post-quantum`) and the provider's default
  groups, the client's order depends on the build, as for any
  `default_provider()` caller: a build of the operator alone keeps the
  provider's order, X25519MLKEM768 last (the database client's order
  from PR 1 until the O13 PR, #383); a `--workspace` build gets
  `prefer-post-quantum` from the service's direct `rustls` line through
  feature unification, and offers it first, then X25519 (the database
  client's order since #383; [the client note](operator-cli-remote.md),
  "Features"). The audit sink's order does not depend on the build: its
  `tls_provider()` puts the hybrid group first (section 4). Either way
  the client verifies P-521 server signatures. The S7 listener decides
  which groups and signatures are available, but not which of the
  client's groups wins: a `rustls` server takes the first group in the
  client's order that it supports (read in `rustls` 0.23.46
  `server/hs.rs`), so a client offering the hybrid group last (the
  operator-only build) negotiates X25519 with a listener that enables both
  ([the S7 note](s7-admin-listener.md), 7.1 item 3 and question 16,
  O13). The S9a
  code has not landed (no `rustls` edge in `operator/` at `8a26088`),
  so this order is the plan's, not a merged fact; the operator client's
  order is S9a's.
- **Key loading step 4:** `rustls::crypto::aws_lc_rs::sign::any_eddsa_type`,
  else `any_ecdsa_type` (both exist with the same signatures, `sign.rs`
  :51, :87). `any_ecdsa_type` also loads **P-521** keys (:69-71), so the
  byte comparison against the two accepted forms now refuses P-384 and
  P-521; a P-521 key case joins the P-384 case (fixture material from
  the generator, TEST).
- **Residuals:** "`ring`'s key pair … not wiped" becomes the `aws-lc-rs`
  key pair; whether AWS-LC clears key memory when the key is freed:
  **to verify** (if it does, the residual narrows; the text must not
  claim it until verified).
- **The `ring` legs line** (:173-174) becomes: whether `aws-lc-rs`
  builds on the operator's legs; on Linux only for the first release
  (ruling 2), macOS and Windows with the needs of 3(c) when they return.
  PR #316 edits the same lines; whichever lands second rebases.
- **Pin test:** as proposed (one `rustls` line, exactly the line above;
  no `tokio-rustls`, `tokio`, `hyper` or `ureq` line; one `name =
  "rustls"` package; the operator's lock entry lists `"rustls"`), with
  the new line.
- **The user's approval** of 2026-12-04 was for the `ring` line and an
  11-package closure. **D1, decided by the lead (provisional):** the
  owner's option A ruling covers the provider change of the approved
  edge; PR 1 amends the S9a edge text citing the ruling, and the
  dependency PR, with the new line's 16-package closure (a C library,
  AWS-LC), is shown to the user before merge.

## 6. Risks and open questions

- **Two providers during the transition.** None in the build graph at
  any point if PR 1 switches every TLS line at once (3(e)); a split PR
  (service first, `sqlx` later) would link both, and `sqlx` would
  silently prefer `ring` if both features were on (3(d)). PR 1 is one
  PR for that reason (pick).
- **`ring` still listed through another crate.** Not built, but locked
  (3(e)). Tools that read the lock (Dependabot, an advisory scanner)
  will keep reporting `ring` **(inferred)**; PR 4's test reads the
  graph instead.
- **`aws-lc-sys` on minimal images.** The GitHub runners have a C
  compiler (inferred); a minimal container (a release build image, T50,
  not built) needs `cc` or `gcc` and, for a FIPS build, CMake and more
  (3(f)). A musl target has prebuilt bindings (3(c)).
- **Reproducible builds.** System detection can change what is linked
  (D6). `aws-lc-sys` passes `-ffile-prefix-map` and
  `--debug-prefix-map` for its sources (seen in the probe's build log),
  which helps; bit-for-bit reproducibility of the release binaries: to
  verify (none is claimed for `ring` today either).
- **Larger binaries and slower builds:** to measure (3(h)).
- **FIPS expectations.** "aws-lc-rs" is often read as "FIPS"; this plan
  builds the non-FIPS `aws-lc-sys`, and no FIPS claim may be made from
  it (D7).
- **ML-DSA API instability.** Stable since 1.18.0 by the crate's own
  deprecation notes (3(a)); still young. Pin exactly; review every bump.
- **Randomized signing** of ML-DSA and ECDSA (3(a), 3(b)): the recovery
  note's deterministic pick and the operator's "no random source" no
  longer hold with the API as read. **Decided** (the owner, 2026-12-12,
  relayed by the lead): accepted, with the OS random source, for the
  recovery pair's signer; the options as weighed are in
  [Decisions needed](#randomized-signing-of-the-recovery-pair-decided-2026-12-12).
- **The policy vocabulary and the recovery key.** The policy keys
  include `p384` (`service/src/algorithm_policy.rs`:78-99); the recovery
  key is exempt (U1, :385-391), and its WARN says it "stays Ed25519".
  The P-384 half of the hybrid shares the curve but not the surface: if
  the recovery key ever comes under the policy, flagging `p384` must not
  silently govern it (recovery note, decision 3; the user's). TLS stays
  outside the policy (U4), so P-521 in the audit sink (D5) is not a
  policy matter.
- **The "no elliptic-curve crate" ruling** (the user, 2026-11-22) was
  about JWK point validation; `aws-lc-rs` brings elliptic-curve code for
  TLS and the recovery pair, not for that check. **Decision for the
  lead (D8):** confirm that reading, or take it to the user.
- **Sequencing with PR #316** (Linux-only first release): both edit
  `operator-cli-remote.md` :173-174 and the operator's legs.

## 7. Files PR 1 must change (listed, not edited here)

| Path | Line | Current text (abridged) | Change | Owner |
| --- | --- | --- | --- | --- |
| `service/Cargo.toml` | :29 | `…"runtime-tokio", "tls-rustls"] }` | `tls-rustls-aws-lc-rs` | code |
| `service/Cargo.toml` | :30-34 | "the `ring` provider"; `features = ["ring", "tls12"]` | `aws-lc-rs` | code |
| `Cargo.lock` | new entries; `rustls` and `rustls-webpki` edges | — | six packages, `"aws-lc-rs"` edges | code (cargo) |
| `service/src/audit_sink/config.rs` | :96-97, :333-335 | "the `ring` provider"; `rustls::crypto::ring::default_provider()`; "the ring provider supports…" | `aws_lc_rs` | code |
| `service/src/audit_sink/test_acceptor.rs` | :285 | `rustls::crypto::ring::default_provider()` | `aws_lc_rs` | code |
| `service/tests/serve_audit_sink.rs` | :111 | `rustls::crypto::ring::default_provider()` | `aws_lc_rs` | code |
| `service/tests/ungated_writes_private.rs` | :1854-1857, :1873 | the pin test's doc and expected line with `["ring", "tls12"]` | last section | TEST (protected) |
| `README.md` | :443-447, :476-480 | "the kinds the `ring` provider signs with", P-521 refused; "a key the `ring` provider verifies" | per D5 | docs |
| `docs/skyoauth-tasks.md` | :1045 | "the features `ring` and `tls12`" | `aws-lc-rs` and `tls12`, with ruling 1 | docs (a user ruling: D1) |
| `docs/proposals/operator-cli-remote.md` | :134, :144-147, :152-155, :167, :173-174, :180, :240, :255, :257, :808 | the `ring` line, closure, legs, provider, signer path, residual | section 5 | docs |
| `docs/proposals/audit-sink-forwarder.md` | :54, :471-475 | "the `ring` provider"; key kinds; P-521 | `aws-lc-rs`; per D5 | docs |
| `docs/proposals/signature-algorithm-policy.md` | :111, :217, :227, :1241, :1260 | "`ring` provider", "not verified" | none proposed (a dated survey); a pointer at most (pick) | docs |
| `.github/workflows/ci.yml` | :16-17 | `env: CARGO_TERM_COLOR: always` | only if D6: add `AWS_LC_SYS_USE_SYSTEM` | CI (protected) |

No change in PR 1 to `tests/security/*`, `tests/src/*`,
`tests/harness/*`, `docs/testing/*`, `service/tests/common/mod.rs` or
`service/tests/runtime_privileges.rs` (2.2: none names the provider).

## 8. Other records (listed, not edited)

### 8.1 Docs that claim a non-Linux server

None found. Searched `docs/`, `README.md` and the service manifest and
crate roots for macOS, Windows and Darwin. The nearest texts describe the
operator client (tasks :87, :535, :797, :820; design :723, :746; ADR-017
:104; PR #316 covers them), or say the service is Linux only
(`docs/proposals/local-socket-binding.md`:423-429: other Unix and Windows
refuse to start). Code comments about macOS and BSD socket path lengths
in `service/src/local_transport/` and the `getrandom` comment at
`service/Cargo.toml`:20-22 ("needs none on Linux, macOS or Windows")
state crate facts, not support.

### 8.2 Task and ADR references that conflict with ruling 1

- `docs/skyoauth-tasks.md`:1045, tasks §13 "TLS dependency": `ring` and
  `tls12`. Conflicts; PR 1 changes it (D1).
- `docs/adr/ADR-013-operator-trust-provisioning.md`:72-76, item 7:
  "Ed25519 via `ed25519-dalek`". Conflicts with the recovery scheme
  ruling and ruling 1's recovery part; the recovery note's revision and
  PR 3 (a user decision).
- `docs/skyoauth-tasks.md`:536 (T13.11) and :825 (§8, "Release gates
  outside the matrix"): "a hybrid of Ed25519 and ML-DSA". Conflicts with
  the separate scheme ruling, not with ruling 1; the recovery note's
  revision PR.
- ADR-017 :100, :162 ("rustls as the default TLS"): no conflict.
- No ADR names `ring`. No "Superseded" pointer is added anywhere (pick:
  the list above is enough until the lead approves this plan).

There is no list of proposals in `docs/skyoauth-tasks.md` to add this
plan to (checked: proposals are linked inline only), so it is not linked
from there.

## Edits for files the plan's PRs may not touch

For the owners of protected paths, to apply in PR 1. Exact old and new
text.

**`service/tests/ungated_writes_private.rs`** (TEST), :1854-1856, old:

```rust
/// The manifest line of the admin listener's TLS acceptor dependency
/// (`docs/skyoauth-tasks.md`, "TLS dependency"): `tokio-rustls` 0.26.6 with
/// no default features and exactly `ring` and `tls12`, in this crate only.
```

new:

```rust
/// The manifest line of the admin listener's TLS acceptor dependency
/// (`docs/skyoauth-tasks.md`, "TLS dependency"): `tokio-rustls` 0.26.6 with
/// no default features and exactly `aws-lc-rs` and `tls12`, in this crate
/// only (docs/proposals/aws-lc-rs-migration-plan.md, PR 1).
```

:1873, old:

```rust
            r#"tokio-rustls = { version = "0.26.6", default-features = false, features = ["ring", "tls12"] }"#
```

new:

```rust
            r#"tokio-rustls = { version = "0.26.6", default-features = false, features = ["aws-lc-rs", "tls12"] }"#
```

(The test joins the manifest line's whitespace, :1866, so the manifest
line must be exactly the new text after that normalization. Its next
line, "Nothing uses it yet", is stale since the audit sink uses the
crate; not part of this change.)

**`.github/workflows/ci.yml`** (CI), :16-17, **only if the lead decides
D6 for it**. Old:

```yaml
env:
  CARGO_TERM_COLOR: always
```

new:

```yaml
env:
  CARGO_TERM_COLOR: always
  # aws-lc-sys builds the AWS-LC it vendors, never a system install it
  # would otherwise detect (docs/proposals/aws-lc-rs-migration-plan.md).
  AWS_LC_SYS_USE_SYSTEM: "0"
```

No other protected path changes in PR 1 (section 7). PR 4's guard, if
D4 picks a CI step, is written out with PR 4.

## Decisions needed

### Decided by the lead (provisional)

The lead's provisional answers, relayed 2026-12-11; each kept with the
recommendation this plan made.

1. **D1, decided by the lead (provisional).** The owner's option A
   ruling explicitly covers moving TLS from `ring` to `aws-lc-rs`, so
   PR 1 is in scope. The dependency PR is still shown to the user before
   merge, and tasks §13 "TLS dependency" (the user, 2026-11-27) and the
   S9a edge text of [operator-cli-remote](operator-cli-remote.md) are
   amended in PR 1, citing the ruling. Recommendation (as made): read
   ruling 1 as covering both, because it names the TLS move from `ring`
   explicitly; the user still sees the new closure (16 packages instead
   of 11, a C library) before merge.
2. **D2, decided by the lead (provisional).** One provider means the TLS
   stack and the recovery pair; so no PR 2. Recommendation (as made): the
   same, because it is what ruling 1 names, it leaves the user's
   2026-11-22 and 2026-11-24 rulings untouched, and `sqlx-postgres`'s
   hashes stay in the tree whatever is decided.
3. **D3, decided by the lead (provisional).** PR 1 lands before the S9a
   code. Recommendation (as made): the same, because S9a then never ships
   `ring` and its pin test is written once, with the `aws-lc-rs` line.

### Randomized signing of the recovery pair (decided 2026-12-12)

**Decided** (the owner, 2026-12-12, relayed by the lead): option (i),
randomized signing with the OS random source, is accepted for the
recovery pair's signer, as recommended below; verification stays
deterministic. Recorded in
[the recovery-key signature format note](recovery-key-signature-format.md#randomized-signing-decided-2026-12-12).
`aws-lc-rs` 1.19.0 signed the same message twice with different
ML-DSA-87 signatures and different ECDSA P-384 signatures (3(a), 3(b));
no deterministic call was found in its sources. The options as weighed:

- **(i) Accept randomized or hedged signing with the OS RNG** (chosen)
  for both halves (AWS-LC draws its randomness itself; that it seeds from the OS
  is to verify). What it changes: the operator crate's rule "no I/O,
  clock or random source" (`operator/src/recovery/mod.rs`:70) gains an
  exception for the recovery signer, and its manifest comment that
  leaves out `rand_core` "since Ed25519 signing is deterministic" no
  longer describes the hybrid; tests can no longer pin signature bytes:
  the `_recovery` fixtures hold verify-only vectors (a fixed key,
  message and signature that must verify) and sign tests check
  sign-then-verify, not equality, and the FIPS 204 signing known answers
  need the deterministic mode the crate does not expose (to verify);
  the recovery note's pick of deterministic signing (its section 3) is
  reversed (done in its 2026-12-12 revision). Signing on the same input never repeats a
  signature, which the service does not rely on (inferred: it verifies,
  never compares signatures).
- **(ii) A deterministic variant** (not chosen), if the crate exposes one: none found
  in 1.19.0's safe API for ML-DSA or ECDSA (no RFC 6979 call); a newer
  release, or the `unstable` feature, may add one (**to verify** in the
  version PR 3 pins). It would keep the operator's rule, byte-exact
  fixtures and the recovery note's pick.
- **(iii) Other** (not chosen): for example, a second crate for a deterministic half
  (contradicts ruling 1's one provider), or deriving the ECDSA nonce in
  our own code (needs primitives the crate does not offer, and
  hand-written signing code; not advisable).

Recommendation (as made; the owner's ruling took (i)): **(i)**, hedged
signing with the OS RNG, unless (ii) is found in the pinned version
before PR 3. Reason: ruling 1
puts both halves on `aws-lc-rs`, whose API as read is randomized; FIPS
204 treats the hedged variant as the default and the deterministic one
as optional (to verify), and hedged signing is less exposed to fault
attacks (to verify); the cost is the operator rule's exception and
verify-only fixtures, both bounded to the recovery signer.

### Decisions for the lead (open)

4. **D4. Decision for the lead:** PR 4's guard, a Rust test over `cargo
   metadata`, or a CI step over `cargo tree -i ring --workspace
   --all-features --target all -e normal,build,dev`; and whether PR 4
   folds into PR 1. Recommendation: a CI step in the `rust` job, folded
   into PR 1. Reason: it reads the real resolution with the command the
   inventory used, needs no `cargo` inside a test binary, fails any PR
   that brings `ring` back whatever tests it runs, and landing it with
   PR 1 leaves no window between the removal and the guard; its text goes
   to CI as a protected-file edit.
5. **D5. Decision for the lead:** P-521 in the audit sink (client keys
   and sink certificates) under `aws-lc-rs`: accept and document, or
   refuse explicitly in `config.rs`. Recommendation: accept and document,
   with a test for each case. Reason: TLS is outside the algorithm
   policy (U4), the sink's CA and keys are the operator's choice, P-521
   is a NIST curve the provider implements, and a refusal would be a
   hand-written key-kind check duplicating what `rustls` already decides;
   the README and the forwarder proposal state the widening.
6. **D6. Decision for the lead:** `AWS_LC_SYS_USE_SYSTEM=0` in CI and
   the release build, or leave system detection on. Recommendation: set
   it to `0` in both. Reason: the linked AWS-LC is then always the
   vendored source pinned in `Cargo.lock` and reviewed in PR 1, a build
   host's installed library can never be linked silently, and it costs
   nothing on hosts without one (3(c)).
7. **D7. Decision for the lead:** FIPS: out of scope, or a question to
   the owner. Recommendation: out of scope for PRs 1 to 4, recorded as a
   question for the owner only if a deployment needs a FIPS 140-3 claim.
   Reason: the owner has not asked and gave test maturity as the reason
   for ruling 1; a claim needs `aws-lc-fips-sys`, a CMake build with
   more tools, a certificate whose boundary covers ML-DSA and P-384 (all
   to verify) and changes the TLS key-exchange groups (3(f)).
8. **D8. Decision for the lead:** the 2026-11-22 "no elliptic-curve
   crate" ruling (`service/src/jwk/point.rs`:1-4) read as limited to JWK
   point validation, or taken to the user. Recommendation: read it as
   limited to point validation (no change to `jwk/point.rs`), and name it
   in what the user is shown for the dependency PR (D1), so the user can
   say otherwise. Reason: the ruling sits in the point-validation module
   and decided its arithmetic; `aws-lc-rs` enters for TLS and the
   recovery pair, which the owner's ruling 1 names.

For the owner or the user (through the lead):

9. The dependency PRs (PR 1, PR 3): the owner's check that ruling 3
   requires, and the user shown PR 1 before merge (D1).
10. ADR-013 item 7 and the recovery format (the recovery note's
    revision). Randomized signing (above) and the v2 format are decided
    (the owner, 2026-12-12, relayed by the lead).
11. If D8 sends it back: the scope of the 2026-11-22 elliptic-curve
    ruling.
12. Licensing of the shipped binaries with AWS-LC's notices (3(g)), if
    the lead routes it there.

## Not verified

- Nothing was built or run in the repository but `cargo tree --offline`
  (which changed nothing) and the docs check. Outside it: an offline
  `cargo tree` in a scratch copy of the workspace with PR 1's lines and
  the S9a line, and a scratch probe crate on `aws-lc-rs` 1.19.0 (build
  and run, this host only).
- Every crate fact is from the local registry cache's sources at the
  versions named, not from crates.io, docs.rs, release notes or the
  projects' repositories; newer versions, advisories and the crates'
  stability promises: to verify.
- The CI runners' C toolchains (inferred from `ring` building there), the
  macOS and Windows build needs (read, not tried), FIPS build and
  certificate facts, licence compatibility, AWS-LC's key wiping, RSA size
  limits, `aws-lc-rs`'s Ed25519 strictness, and every size and time not
  given as measured here.
