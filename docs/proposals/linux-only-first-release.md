# Proposal (assessment): a Linux-only first release, macOS and Windows deferred

Status: assessment for the lead, 2026-12-11. Docs only: no code, no
manifest, no lock file, no CI, no test registry and no contract change.
The docs edits it lists are made in the same change; the edits to files
this change may not touch are written out for their owners (section 3).
Line numbers refer to `main` at `5b13da9`. Labels, as in
[the crypto-agility spike](crypto-agility.md): **(pick)** a choice made
here that no source fixes; **(inferred)** a reading of the sources that no
text states; **(to verify)** a claim not checked in this repository;
**(to measure)** a number nobody has measured. The lead's open points are
marked **Decision for the lead** in the text; the lead's decisions on them
are recorded in the last section ("Decisions").

## Who decided what

- **The ruling** (the user, 2026-12-11, relayed by the lead): "Skip macOS
  and Windows support altogether for the first release." The servers were
  already Linux only. It covers the workstation operator client
  `skyoauth-operator` too. It is a deferral for the first release, not a
  removal: the macOS and Windows requirements are kept, marked deferred,
  and return when that support returns. No other reason is recorded for
  it, and this note gives none.
- **What it reverses, for now:** the three-platform requirement of ADR-013
  item 6 (the portable workstation operator), T13.7 (the rehearsal on
  Linux, macOS and Windows), T13.10 (package, build and test on the three),
  A64 (macOS, Windows and Linux workstation operator), and the `operator`
  CI matrix's macOS and Windows legs (`.github/workflows/ci.yml`:744-751).
- **What it makes moot:** the user's Windows key-file ruling, option (b)
  of open question 2 of [the remote client proposal](operator-cli-remote.md#open-questions)
  ("the file key source on Windows with no protection checked until
  S9c", the user, 2026-12-04, confirmed 2026-12-11, relayed by the lead).
  It is recorded as not applicable until macOS and Windows support
  returns, not withdrawn.
- **Read from "altogether" (inferred):** the native Rust client of M4
  (ADR-017 item 14, T40.10, A41) is Linux only in the first release too.
  "The first release" is read as in T13.11's release gate (tasks §8,
  "Release gates outside the matrix": the first release that is not an
  alpha, ruled there by the owner, 2026-12-12, relayed by the lead), and
  alpha releases before it as Linux
  only as well (inferred). See Decision for the lead D7.
- **Where it is recorded:** once, in tasks §8, "Platforms of the first
  release"; every other place points there.

## 1. What changed in this change

The edits mark the macOS and Windows requirements deferred and keep their
text. Where a requirement is kept, it is said once (tasks §8) and pointed
to; ADRs get a dated amendment line in the form their earlier amendments
use (an inline "Amended (the user, date, relayed by the lead)", as
ADR-002's and ADR-006's).

- `docs/skyoauth-tasks.md`: §1 layout line and the M1a `operator/`
  paragraph; T13.7, T13.10, T40.10; matrix rows A41 and A64; the new §8
  paragraph "Platforms of the first release". No checkbox is ticked.
- `docs/skyoauth-design.md`: §7.2 (the operator binary), the §10.1
  deliverables table, §10.3 (native tests).
- `docs/adr/ADR-013-operator-trust-provisioning.md`: item 6 amended; the
  A64 test line. `docs/adr/ADR-017-clients-layout.md`: items 14 and 15
  amended; the A41 test line. `docs/adr/ADR-004-native-oauth.md`: the A41
  test line.
- Proposals: `operator-cli-remote.md` (Who decided what, What is fixed,
  the `ring` legs, exit code 2's Windows sentence, Platforms, Tests "Per
  platform", open question 2), `operator-cli-online.md` (Platforms, the
  Windows leg), `local-socket-binding.md` (the operator's macOS leg),
  `operator-cli-artifacts.md` (Residuals), `recovery-key-signature-format.md`
  (two table cells), `demo-walkthroughs.md` (A64's legs, M4-4).
- `README.md`: the Operator section.
- This note. The repository keeps no proposal index (`docs/proposals/` has
  no README); tasks §8 links this note.

**The tasks §8 rows A41 and A64 are hashed.** `tests/conformance/scenarios.toml`
stores the SHA-256 of each §8 row (`matrix_sha256`), so editing the two
rows makes `node scripts/ci/gen-conformance-registry.mjs --check`, and so
the `conformance-registry` job that `CI passed` requires, fail on this
change alone until TEST writes the two new hashes (section 3, A1 and A2).
See Decision for the lead D1.

## 2. Inventory

Every hit of `grep -rniE "macos|windows|darwin|cfg\(windows|target_os|nasm"`
over the tree (without `node_modules`, `package-lock.json`, `.git` and
`target`): 476 lines in 77 files at `5b13da9`. About 318 lines, in 45
files, name the platform; about 158 do not: "validity windows" of keyset
versions and TLS certificates, the text "windows" of the demo redaction
checker, and the slice method `.windows(n)`. Of the 318: about 81 are in
docs this change may edit (79 covered by an edit or a pointer, 2 in
`scripts/demo/README.md` left as they are), about 51 in files of TEST or
CI (section 3), and about 186 in code, tests, scripts and manifests,
which a docs change does not touch (55 of them are the cfg evaluator's
test inputs in `scripts/ci/root-transport-run.test.mjs`, 25 the
`windows-*` packages of `Cargo.lock`). Owners: **docs** (this change), **TEST** (the test
session: `tests/conformance/*`, `tests/security/*`, `tests/harness/*`,
`tests/src/*`, `docs/testing/*`), **CI** (`.github/*`), **code** (the coding
session: Rust, scripts, manifests).

### 2.1 Docs this change edits

| File | Line or section | What it says | Edit | Owner |
| --- | --- | --- | --- | --- |
| `docs/skyoauth-tasks.md` | :56 §1 layout | operator client "Linux/macOS/Windows" | "Linux (macOS/Windows deferred, §8)" | docs, made |
| `docs/skyoauth-tasks.md` | :87 §1 | "portable Linux/macOS/Windows private mTLS client" | Linux in the first release, deferred, not dropped | docs, made |
| `docs/skyoauth-tasks.md` | :532 T13.7 | rehearsal on Linux/macOS/Windows | Linux; macOS and Windows rehearsals deferred, kept | docs, made |
| `docs/skyoauth-tasks.md` | :535 T13.10 | build and test on Linux/macOS/Windows in M1a | Linux in M1a; macOS and Windows deferred, kept | docs, made |
| `docs/skyoauth-tasks.md` | :696 T40.10 | Linux/macOS/Windows native support | Linux; macOS and Windows deferred, kept | docs, made |
| `docs/skyoauth-tasks.md` | :797 A41 | "independent Linux/macOS/Windows CLI" | "independent Linux CLI (macOS/Windows deferred, kept ...)"; hash changes (A1) | docs, made |
| `docs/skyoauth-tasks.md` | :820 A64 | "macOS/Windows/Linux workstation operator" | "Linux workstation operator (macOS/Windows deferred, kept ...)"; hash changes (A2) | docs, made |
| `docs/skyoauth-tasks.md` | §8 (new paragraph) | — | "Platforms of the first release": the ruling, what is deferred, O2 not applicable, the readings | docs, made |
| `docs/skyoauth-tasks.md` | :602 T24.2, :760 A04 | "validity windows" | none (not the platform) | — |
| `docs/skyoauth-design.md` | :666 §7.2 | operator "tested on Linux, macOS and Windows" | Linux only in the first release; deferred | docs, made |
| `docs/skyoauth-design.md` | :723 §10.1 | deliverable "Linux/macOS/Windows" | "Linux (macOS/Windows deferred)" | docs, made |
| `docs/skyoauth-design.md` | :746 §10.3 | native crate tested on the three | first release Linux only; deferred | docs, made |
| `docs/adr/ADR-013-operator-trust-provisioning.md` | :65 item 6 | Linux, macOS and Windows client | dated amendment line; text kept | docs, made |
| `docs/adr/ADR-013-operator-trust-provisioning.md` | :285 Tests A64 | macOS, Windows and Linux | Linux only in the first release (item 6, amended) | docs, made |
| `docs/adr/ADR-017-clients-layout.md` | :97-98 item 14, :103-104 item 15 | native and operator tested on the three | dated amendment line for items 14 and 15 | docs, made |
| `docs/adr/ADR-017-clients-layout.md` | :177 Tests A41 | the three | Linux only in the first release | docs, made |
| `docs/adr/ADR-004-native-oauth.md` | :269 Tests A41 | the three | Linux only in the first release; deferred | docs, made |
| `docs/proposals/operator-cli-remote.md` | :25-33, :42-48 | the Windows key-file decision; ADR-013 item 6 | new "Platforms deferred" bullet; item 6 amended | docs, made |
| `docs/proposals/operator-cli-remote.md` | :149-150 | 10 Windows crates in the all-target closure | none (a fact of the lock; section 4) | — |
| `docs/proposals/operator-cli-remote.md` | :173-174 | `ring` in the three legs | only the Linux leg until support returns | docs, made |
| `docs/proposals/operator-cli-remote.md` | :261-263, :270, :600-612 | macOS ACL residual; Keychain, CNG; adapter names | none: covered by the new bullet (deferred, kept); D6 | docs |
| `docs/proposals/operator-cli-remote.md` | :484 exit 2 | Windows accepted, option (b) | "not applicable while Windows is deferred" | docs, made |
| `docs/proposals/operator-cli-remote.md` | :614-627 Platforms | Linux and macOS; Windows (b) | lead-in: first release Linux only, the rest deferred | docs, made |
| `docs/proposals/operator-cli-remote.md` | :709-714 Tests | the three legs | the `operator` job runs on ubuntu only until support returns | docs, made |
| `docs/proposals/operator-cli-remote.md` | :733-748 open question 2 | option (b) decided | "Not applicable until macOS and Windows support returns" | docs, made |
| `docs/proposals/operator-cli-remote.md` | :646, :808 | "validity windows"; `ring` not tried on macOS and Windows | none | — |
| `docs/proposals/operator-cli-online.md` | :133, :423-451, :549 | 103 bytes on macOS; Platforms; Windows leg; ruling 7 | Platforms note; Windows leg deferred; :133 and ruling 7 kept (code facts) | docs, made |
| `docs/proposals/local-socket-binding.md` | :212, :423-428, :508, :806 | Windows not supported; the operator's macOS leg | the macOS and Windows legs deferred; the code's refusals stay | docs, made |
| `docs/proposals/operator-cli-artifacts.md` | :19, :27, :173, :203, :217, :308-310, :351-359, :387 | Windows seed-file residual, macOS ACLs, `CREATE_NEW` | one lead-in under Residuals: they apply again when support returns | docs, made |
| `docs/proposals/recovery-key-signature-format.md` | :295-296 | `operator/` builds on Windows; C toolchain on three legs | both cells marked deferred | docs, made |
| `docs/proposals/demo-walkthroughs.md` | :111, :527-531 | A64's macOS and Windows legs; M4-4 on the three | marked deferred | docs, made |
| `docs/proposals/demo-walkthroughs.md` | :533, :547, :562, :613-615 | the checker's text "windows"; Node's `O_NOFOLLOW` on Windows | none (the demo tool, not the product) | — |
| `docs/proposals/audit-sink-forwarder.md` | :398 | "validity windows" | none | — |
| `README.md` | :504, :509 | seed file on Windows; online commands "(not on Windows)" | one sentence: first release Linux only, the notes describe the binary as built | docs, made |
| `scripts/demo/README.md` | :516-522 (and :103-118, :531 not the platform) | the demo checker's `O_NOFOLLOW` on Windows | none: describes the demo tool on a developer's host, not product support (pick) | — |
| `service/migrations/README.md` | :887, :892, :896, :4025, :4056 | "validity windows" | none | — |

### 2.2 Files this change may not edit

| File | Line or section | What it says | Edit proposed (section 3) | Owner |
| --- | --- | --- | --- | --- |
| `tests/conformance/scenarios.toml` | :1112, :1773 | `matrix_sha256` of A41 and A64 | new hashes (A1, A2); **blocking** for this change | TEST |
| `tests/conformance/scenarios.toml` | :1108, :1768 | harness "RN on 3 OSes", "OP on 3 OSes" | "RN on Linux", "OP on Linux" (B1) | TEST |
| `tests/conformance/scenarios.toml` | :326-327, :519, :526, :738-739, :1117, :1145-1146, :1443-1444, :1585-1586, :1646-1647, :1681-1682, :1783-1787 | macOS and Windows legs of A12, A20, A27, A41, A42, A52, A57, A59, A60, A64 | legs removed (B2-B5) | TEST |
| `tests/conformance/scenarios.toml` | :117 | test name with "windows" (validity) | none | — |
| `tests/conformance/subcases.toml` | :57-58 | A27.90's macOS and Windows legs | removed (B6) | TEST |
| `tests/conformance/README.md` | :221, :312 | `clients-rust-native` and `operator` on the three | deferred wording (B8) | TEST |
| `tests/conformance/fixtures/_wire/socket_path.v1.json` | :5, :22, `max_socket_path_bytes.other_unix` | macOS ACLs, macOS temp dir, the 103-byte limit | none while the code stays (section 5) | code and TEST |
| `tests/conformance/fixtures/_tls/tls.test-key.json` | :4 | "windows" of validity | none | — |
| `docs/testing/conformance-layout.md` | :26, :129, :291, :295, :304-309, :345-347, :362-363, :384, :452, :456, :473, :510, :531 | the `native-3os` env, its legs and the three-OS text | deferred wording, legs removed (B7); :176 and :199 regenerated | TEST |
| `docs/testing/conformance-layout.md` | :96, :107, :116, :210 | "validity windows" | none | — |
| `.github/workflows/ci.yml` | :731-736, :744-751 | the `operator` job on ubuntu, macos-15, windows-2025 | one-entry matrix, comment (B9) | CI |
| `.github/workflows/ci.yml` | :772 | the CR check's "Git for Windows" | none proposed; D4 | CI |
| `tests/security/a04.rs`, `tests/security/a49.rs` | many | validity windows; `.windows(2)` | none | — |
| `tests/harness/socket_path_fixture.rs` | :126, :591 | `target_os = "linux"` selections | none | — |
| `tests/harness/local_client_round_trip.rs` | :895 | `.windows(...)` | none | — |
| `service/tests/ungated_writes_private.rs` | :1356 | `.windows(...)` | none | — |
| `scripts/ci/report-conformance.test.mjs` | :515-550, :580, :892 | A64 and native-client cases fed macOS and Windows legs | must change with B2-B7 (C1) | TEST and code |
| `scripts/ci/root-transport-run.test.mjs` | 60 lines | the cfg evaluator's own test inputs (`target_os`, `windows` false) | none | — |
| `scripts/ci/gen-tls-fixtures.mjs` | :18, :263 | "windows" of validity | none | — |
| `scripts/demo/transcript.mjs`, `scripts/demo/transcript.test.mjs` | :577-1085; :406, :458 | the checker's windows; `O_NOFOLLOW` not on Windows | none (the demo tool) | — |
| `operator/Cargo.toml` | :15, :50 | builds and tests on the three; legs ubuntu, macos, windows | comment text (C2) | code |
| `service/Cargo.toml` | :22 | `getrandom`'s `fill` needs no feature on the three | none (a crate fact) | — |
| `Cargo.lock` | 30 lines | `windows-sys`, `windows-targets`, `windows_*` | none: the lock covers every target | — |
| `operator/src/lib.rs` | :34 | the crate builds and tests on the three | crate docs (C3) | code |
| `operator/src/local/{mod,path,exchange}.rs` | mod :176-177; path :55-60, :340, :396-398, :625; exchange :88-134, :258-276 | client Unix only, codec everywhere; 107/103-byte limit; macOS ACLs; macOS socket errors | none while the code stays (section 5) | code |
| `operator/src/bin/skyoauth-operator/{seed_file,out_file,args}.rs` | seed_file :13-18, :200-260; out_file :10, :25, :60, :92; args :77-80, :405-410 | Windows seed file unchecked; `CREATE_NEW`; macOS ACL help; help "On Windows its protection is NOT checked" | none while the code stays (section 5) | code |
| `operator/tests/cli/{mod,sign}.rs`, `operator/tests/cli/online/parse/mod.rs`, `operator/tests/operator.rs` | mod :973-985; sign :174-181, :582; parse :13; operator :52 | `cfg(windows)` non-UTF-8 case; help assertion; portability notes | operator.rs :52 comment (C4); the rest none while the code stays | code |
| `operator/tests/local_exchange/mod.rs`, `operator/tests/local_path/mod.rs` | 11 and 9 lines | macOS socket behaviour; `other_unix` limits | none while the code stays | code |
| `operator/tests/local_wire/mod.rs` | :1459 | `.windows(4)` | none | — |
| `service/src/local_transport/{socket,mod}.rs` | socket 22 lines; mod :85, :649 | `O_NOFOLLOW` per Linux architecture, none elsewhere; 103 bytes on macOS | none (the server is Linux only already) | code |
| `service/tests/local_transport.rs`, `service/tests/tls_entry.rs` | :1222-1297 and others; :14 | non-Linux path-too-long test; loopback on Linux and macOS | none | code |
| `service/src/{jwk,trust,persistence,operation,audit_sink,admin_http}/…`, `service/src/{ids,algorithm_policy}.rs`, `service/tests/{jwk,keyset_approval,trust_keyset_version,source_approval,local_transport_private,admin_http_private}.rs` | 1 to 11 lines each | validity windows; `.windows(n)` | none | — |
| `tests/demo/redaction.rs`, `tests/demo/m1a_5.rs`, `tests/pg.rs` | redaction (text windows); m1a_5 :129-130; pg :165, :202 | not the platform; "Not shown: the macOS and Windows legs of A64"; `target_os = "linux"` | none (m1a_5 stays true) | — |

## 3. Edits for files this change may not touch

The exact old and new text of every block is in the plan file handed to
the lead with this change (one block per hit: path, line, old, new). In
summary:

- **A1, A2** (`tests/conformance/scenarios.toml`, TEST): the two
  `matrix_sha256` values the generator writes for the edited rows, A41
  `db89f396881f71d7e3d6f39ed644f231c3d95add071d7689fd94a7b45538a90d` and
  A64 `147b7741442d35b778535e29e4db4e3160d2560d85cfdc41500f295b02c27c35`.
  Without them this change's `conformance-registry` job fails.
- **B1-B6** (registry, TEST): harness strings and the macOS and Windows
  legs removed from every stage that lists them.
- **B7, B8** (`docs/testing/conformance-layout.md`, `tests/conformance/README.md`,
  TEST): the `native-3os` row's catalogue down to the ubuntu legs, the
  three-OS wording marked deferred, the §3 examples.
- **B9** (`.github/workflows/ci.yml`, CI): the `operator` job a one-entry
  matrix (`ubuntu-24.04`), its comment.
- **C1-C4** (code): the reporter self-test's macOS and Windows leg cases,
  the operator manifest's and crate docs' comments.

Checked (inferred safe, not run in the real tree): A and B applied to a
scratch copy of `docs/` and `tests/conformance/` on top of this change;
the generator rewrote the layout §2 rows of A41 and A64 and reported
"conformance registry: up to date" with `--check`, and
`check-conformance-registry.mjs` reported "OK (65 scenarios, 10 contracts,
4 subcases, 0 fixtures, 0 waivers)". The reporter self-test needs C1 with
them (to verify in the real tree).

## 4. CI: what the macOS and Windows legs cost and what removing them saves

**What runs today** (`.github/workflows/ci.yml`:738-806, read only). One
job, `operator` ("Operator (${{ matrix.os }})"), `needs: changes`, runs
when `needs.changes.outputs.code == 'true'` (every code change on a pull
request and every code push to `main`; skipped for docs-only changes),
`fail-fast: false`, no `timeout-minutes` (the platform default applies),
no Rust cache (the file caches only npm). Three legs:

| Leg | Runner | Steps |
| --- | --- | --- |
| `operator/ubuntu` | `ubuntu-24.04` | checkout; `rustup` stable (minimal); `taiki-e/install-action` for `cargo-nextest@0.9.151`; the CR check of `tests/conformance/fixtures`; `cargo nextest run --locked -p skyoauth-operator --all-features --profile ci` |
| `operator/macos` | `macos-15` | the same |
| `operator/windows` | `windows-2025` | the same (the CR check under `bash`, with its self-probe for Git for Windows' `grep`) |

`ci-passed` (:1405-1460) needs `operator`, so a red or cancelled macOS or
Windows leg fails the one required check. No other workflow names a macOS
or Windows runner; the `rust`, `rust-coverage`, `service-nextest` and
`msrv` jobs run on Linux (x86_64, and aarch64 for `rust`). The
`recovery-offline` chain and `clients-rust-native` are planned
(conformance layout §1.1), not in the workflow.

**What removing the two legs saves.**

- **Runner time:** two of three legs of the job, each a cold build of
  `skyoauth-operator` and its dependencies (no cache) plus the test run.
  Minutes per leg: **to measure** (the run history of the `operator` job).
  Queue time for `macos-15` runners, often longer than for Linux
  (to verify on this repository's runs): **to measure**.
- **Cost:** GitHub bills macOS and Windows hosted minutes at a higher rate
  than Linux minutes for private repositories, and standard hosted runners
  are free for public ones (to verify against current GitHub pricing and
  this repository's visibility). The money saved: **to measure**.
- **Planned legs not built:** the `recovery-offline` chain's macOS and
  Windows legs and the M4 `clients-rust-native` macOS and Windows legs
  (with their keychain setup: macOS Keychain, Windows Credential Manager,
  layout §5's M4 row) never need building for the first release.
- **Flaky surface removed (qualitative):** the macOS socket behaviour the
  client tolerates and its tests branch on (`ENOTCONN` and `EINVAL` after
  the peer closes, `operator/src/local/exchange.rs`:88-134, :258-276;
  `operator/tests/local_exchange/mod.rs`, `cfg!(target_os = "linux")`
  branches); macOS's long temporary directory against the 103-byte socket
  path limit (`operator/tests/local_path/mod.rs`:104-107, :1003); the
  32-link lookup limit on macOS (`socket_path.v1.json`, `case_root`); line
  endings on Windows checkouts (the CR check and its self-probe); runner
  image changes of `macos-15` and `windows-2025`; and a third and fourth
  `rustup` and `cargo-nextest` install per run.
- **What is lost:** the only place `cfg(not(unix))` code is compiled and
  its tests run (the Windows leg), and the only run of the client's Unix
  code on a non-Linux kernel (the macOS leg). Section 5.
- **The remaining ubuntu leg duplicates Linux runs** (inferred from the
  steps): `rust` (`cargo test --workspace`, x86_64 and aarch64),
  `rust-coverage` and `service-nextest` (`--workspace`) already run the
  operator's tests on Linux; `operator/ubuntu` adds the leg string the
  registry names (`operator/ubuntu`) once its conformance wiring lands.
  Decision for the lead D4.

## 5. The code question: keep the macOS and Windows code, or delete it

**What exists** (read at `5b13da9`; no `cfg(windows)` in product code,
the split is `cfg(unix)` against `cfg(not(unix))`, and `target_os` for
Linux against other Unix):

- **Operator binary, non-Unix paths:** the five online commands are
  compiled on Unix only and, elsewhere, parsed then refused with exit 2
  and a fixed text (`main.rs`:61-75, :225-240, :272-279; D2's Q7, ruling
  7); the seed file's owner, mode and same-file checks are Unix only, with
  no-check stubs elsewhere: the Windows seed-file residual
  (`seed_file.rs`:200-260); `--out` gets mode 0600 on Unix only and
  `empty` is Unix only (`out_file.rs`:60-64, :92); the help says "On
  Windows its protection is NOT checked" and warns of macOS ACLs
  (`args.rs`:77-80), which `operator/tests/cli/sign.rs`:582 asserts.
- **Operator library:** the local client (`exchange`, `path`) is Unix
  only, the codec builds everywhere (`local/mod.rs`:170-205, with a
  non-Unix `rustdoc` allowance); the socket path limit is 107 bytes on
  Linux and Android and 103 elsewhere (`local/path.rs`:55-61); the macOS
  error tolerance sits in Unix code that Linux compiles too
  (`exchange.rs`:88-134, :258-276).
- **Operator tests:** a `cfg(windows)` non-UTF-8 argument
  (`cli/mod.rs`:973-985), a non-Unix exit-2 test of the online commands
  (`cli/online.rs`:499), a non-Unix `set_mode` stub (`cli/sign.rs`:180),
  `cfg!(target_os = "linux")` branches for macOS (`local_exchange`,
  `local_path`).
- **Service:** `local_transport` is `cfg(unix)` (`lib.rs`:15, pinned by
  `service/tests/local_transport_private.rs`:199); off Unix the server
  refuses to start, and its signal handling falls back to Ctrl-C
  (`main.rs`:40-58, :478-486); `O_NOFOLLOW` and `O_DIRECTORY` are known
  for Linux on x86_64, riscv64 and aarch64 only, so other Unix refuses at
  the lock file (`local_transport/socket.rs`:105-128); 103 bytes on macOS
  and the BSDs (`local_transport/mod.rs`:649). The servers were already
  Linux only, so the ruling changes nothing here.
- **The shared fixture:** `tests/conformance/fixtures/_wire/socket_path.v1.json`
  pins `max_socket_path_bytes` as `{"linux": 107, "other_unix": 103}`,
  checked as a set by the operator's `local_path` tests (:508-512, :590)
  and by the `pg` harness (`tests/harness/socket_path_fixture.rs`:591-594).
- **Planned, not built:** S9a's Windows file key with no protection check
  (option (b)); S9c's `macos-keychain` and `windows-cng` names, parsed and
  refused in M1a ([the remote client proposal](operator-cli-remote.md),
  "S9c, the signer seam").

**The options.**

- **K1, keep it, compiling but untested.** Nothing changes in code. Once
  the Windows leg is gone, no CI job compiles `cfg(not(unix))` code (the
  `rust` job's clippy and tests run on Linux only, so that code is not
  even linted today), and no job runs the client's Unix code on macOS. It
  rots: a refactor of a shared signature breaks the Windows build
  unnoticed, and the help's and residuals' claims about Windows and macOS
  go unverified. Cost now: none.
- **K2, keep it, with a compile-only check on Linux.** K1 plus a
  Linux-hosted `cargo check` (or `clippy`) of `skyoauth-operator` for a
  Windows target (`x86_64-pc-windows-gnu`, `rustup target add`), which
  keeps the non-Unix code compiling without a Windows runner. The
  operator's dependencies are pure Rust today (`ed25519-dalek`, `sha2`,
  `zeroize`), so this needs no C cross toolchain (to verify by running);
  once S9a adds `rustls` with `ring`, `ring`'s build script compiles C and
  assembly for the target and needs a cross C compiler (to verify). A
  macOS target check of pure Rust may work the same way (to verify); with
  `ring` it would need an Apple SDK (to verify). Behaviour stays untested.
  Cost: one Linux step (to measure) and a CI change.
- **K3, delete it.** Remove the non-Unix stubs, the exit-2 refusal, the
  Windows tests and help text, the 103-byte branch, and refuse to build
  off Linux (a `compile_error!`, pick). Less code and no unverified claim,
  but:
  - re-adding is not free: the seed-file residual design (D1b), the Q7
    exit-2 behaviour (D2 ruling 7) and the macOS socket quirks in
    `exchange.rs` were found by running on those platforms, and their
    proposals would need rewriting twice;
  - the hidden coupling: the macOS tolerance is in Unix code Linux
    compiles too, so deleting it changes Linux paths, not only platform
    stubs; the `other_unix` fixture member is checked as a set by the
    operator tests and the `pg` harness (TEST's), so removing the 103
    branch is a fixture change on both sides; `local_transport_private.rs`
    pins the `#[cfg(unix)] pub mod local_transport;` text, so a move to
    `cfg(target_os = "linux")` breaks that pin; `scripts/ci/root-transport-run.sh`
    evaluates `cfg` attributes statically to list the root-run tests
    (its self-test treats `windows` as false and `target_os = "linux"` as
    true), so changing the attributes of tests in that selection needs a
    check there (to verify); the `sign` help assertion;
  - it touches the seed file's security checks in a refactor with no
    behaviour to gain on Linux;
  - ADR-013 item 6 keeps "portable" as a deferred requirement, which
    deleting the portability works against.

**Recommendation (pick), for the lead to decide (D5):** K1 for the
service (nothing to do), and K1 with K2's compile-only check for
`skyoauth-operator` while its dependencies stay pure Rust, revisited when
S9a adds `ring`. Do not delete (K3): the code is small, it is defensive
(refuse, do not pretend), and the requirement is deferred, not dropped.
Add no new macOS- or Windows-only code for the first release (D6), and
keep the residual texts, which describe the binary as built (README's
new sentence says so).

## 6. Effects on other plans

- **The aws-lc-rs option for the recovery key (T13.11).** No aws-lc-rs
  migration plan is on `main`: the crate appears only as a candidate in
  [the recovery-key signature format note](recovery-key-signature-format.md)
  (its candidate table, now marked) and as a `rustls` feature the operator
  does not enable ([the remote client proposal](operator-cli-remote.md),
  "TLS stack"). The lead's brief names its build prerequisites on the
  other platforms, NASM and cmake on Windows and a C toolchain on macOS
  (to verify against the crate's documentation and version). With the
  ruling, the first release needs only the Linux prerequisites on the
  ubuntu runners (x86_64 and aarch64; what aws-lc-sys needs there, a C
  compiler and possibly cmake, to verify). The Windows and macOS
  prerequisites, and the same question for `pqcrypto-mldsa` or `oqs` (a C
  toolchain on each leg), move to when that support returns. Since both
  the service and the operator would build the chosen crate, choosing a
  C-backed crate now still carries that cost into the later release
  (inferred).
- **The Windows key-file residual, option (b).** Not applicable until
  macOS and Windows support returns (tasks §8; open question 2 of the
  remote client proposal). The seed file's non-Unix no-check stub and the
  help's warning stay in the code (section 5). For S9a's `--key`, whether
  a non-Unix branch is written at all is D6.
- **S9c adapters.** The macOS Keychain and Windows CNG adapters (named
  `macos-keychain`, `windows-cng`) have no platform to run on in the first
  release; PKCS#11 (`pkcs11`, tested with SoftHSM on Linux) is unaffected.
- **Demos.** M4-4 (the CLI) is shown on Linux already; nothing changes in
  `scripts/demo/` or the golden transcripts.
- **Browsers.** ADR-017 item 13 lists Safari (desktop and iOS) and Edge,
  tested on Chromium, Firefox and WebKit, which the layout runs on Linux.
  Whether the ruling touches the browsers an SPA's users run on macOS or
  Windows is not said; read as out of scope (inferred), D9.

## Decisions

Decided by the lead (2026-12-11), on this note's points. D7 is decided as
an inferred reading and awaits the user.

- **D1. The hashed rows.** Decided by the lead: keep the A41 and A64 row
  edits; TEST lands the two `matrix_sha256` lines (A1, A2) as one commit
  on this branch (the `conformance-registry` job fails until then).
- **D2. The deferred legs.** Decided by the lead: remove the macOS and
  Windows legs from the stages and the layout's leg catalogue (B1-B8);
  "deferred" is recorded in tasks §8 and in this note, to be restored when
  the platforms return. These edits go in a second change after this one
  merges.
- **D3. The env name.** Decided by the lead: keep `native-3os` (no rename
  churn), with a one-line note that it runs one OS for now.
- **D4. The `operator` job.** Decided by the lead: keep a one-leg
  `operator` job on ubuntu (B9). The CR check's Windows self-probe stays
  unless removing it is trivial and safe, a call made in the second
  change; this change makes no CI edit.
- **D5. The code.** Decided by the lead: K1 with K2. The `cfg(not(unix))`
  code is kept, nothing is deleted. The compile-only Windows-target check
  on Linux is a separate, later item for TEST to verify the feasibility
  of, not part of this change.
- **D6. New platform code in S9a and S9c.** Decided by the lead: none.
  S9a writes no non-Unix `--key` branch, and S9c does not parse
  `macos-keychain` or `windows-cng` in the first release.
- **D7. The readings.** Decided by the lead as inferred readings, awaiting
  the user: "the first release" as in T13.11 and alpha releases Linux only
  too; "altogether" covering the M4 native Rust client (ADR-017 item 14,
  T40.10, A41). Kept labelled (inferred) in the text. T13.11's own
  reading is since ruled: its "first release" is the first release that
  is not an alpha (the owner, 2026-12-12, relayed by the lead); reading
  the platforms' "first release" as T13.11's stays inferred.
- **D8. The crate choice for T13.11.** No change from the deferral: the
  user already ruled one provider, `aws-lc-rs`, for TLS and for the
  recovery pair (the migration is planned in its own note).
- **D9. Browsers.** Decided by the lead: unaffected; the ruling does not
  touch the SPA library's supported browsers.

## Not verified

- No build, test or CI run: the docs check, the registry generator and
  check on a scratch copy (section 3), and `git diff`.
- The CI minutes, queue times and cost (section 4): to measure.
- That a Linux-hosted `cargo check` for a Windows or macOS target works
  for the operator today and after S9a (section 5, K2): to verify.
- aws-lc-rs's build prerequisites per platform (section 6): to verify.
- The exact set of reporter self-test cases that change with B2-B7 (C1):
  seen only in a scratch copy without `.github/` or git history.
