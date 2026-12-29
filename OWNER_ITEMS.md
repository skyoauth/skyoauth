# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-29.

## Needed before the first release (not for M2)

| # | Question | Default |
|---|---|---|
| U11 | New dependencies for the hardware signer | Approve the `cryptoki` 0.12 crate (Apache-2.0, loads the PKCS#11 module at run time) and the distro package `softhsm2` in CI for tests. |

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## Housekeeping

1. **CI is red on `main`: the badge publish is blocked.** The repository ruleset `release-branches` also covers the `badges` branch, so the `Publish badges` job's push is rejected. Default: remove `refs/heads/badges` from that ruleset's branch list (repository Settings, Rules, Rulesets). Not a code problem; merging is unaffected.
