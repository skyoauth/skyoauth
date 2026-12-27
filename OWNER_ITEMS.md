# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-27.

## Blocking nothing yet, but needed to start M2 code

Reply "agree with defaults" or name the ones to change. Full plan: `docs/aip-0001-phase2-notes.md`.

| # | Question | Default |
|---|---|---|
| U1 | How far do the M2 proofs go? | Prove five decisions: the last check before signing, the token exchange, single-use consumption, the final issuance step and the live permission check. Inbound key and claim checks only if total time stays at or below 2x. |
| U2 | Which signature algorithm do our issued tokens use? | ES256 only for now. Post-quantum waits for the crypto-agility work. |
| U3 | Where does the token signing key live? | A file mounted into the deployment, read by the service. The standby key is not mounted on serving replicas. Hardware or cloud key stores come later. |
| U4 | Where does the replay-protection hash key live? | Versioned keys in deployment config files, rotated at restart. Never in the database or exports. |
| U5 | How are tenant secrets referenced? | Files under a per-tenant directory, so the service needs no Kubernetes Secret read rights. |
| U6 | New Rust dependencies (needs your approval) | hyper client features and hyper-util for outbound fetches; tonic and prost for the Envoy gRPC check. No reqwest and no JWT library. |
| U7 | Test-only reference backend (new dependencies) | A small TypeScript server using connect-node and jose, under `tests/`. |
| U8 | Live end-to-end tests | A throwaway k3s cluster inside the CI runner, no standing environment or secrets. New tools come from pinned release downloads, not new third-party Actions. |
| U9 | Publish the Rust client crate in M2? | No. Test it from a packaged tarball; choose the public name at release. |
| U10 | Staffing for M1b (human login), needed before M3 | Keep one coding and one test session on M2, with M1b as filler; revisit partway through M2. |
| U11 | New dependencies for the hardware signer (needed before first release, not for M2) | Approve the `cryptoki` 0.12 crate (Apache-2.0, loads the PKCS#11 module at run time) and the distro package `softhsm2` in CI for tests. |

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## Housekeeping

1. **CI is red on `main`: the badge publish is blocked.** The repository ruleset `release-branches` also covers the `badges` branch, so the `Publish badges` job's push is rejected. Default: remove `refs/heads/badges` from that ruleset's branch list (repository Settings, Rules, Rulesets). Not a code problem; merging is unaffected.
