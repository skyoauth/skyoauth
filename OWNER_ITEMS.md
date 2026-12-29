# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-29.

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## Housekeeping

1. **CI is red on `main`: the badge publish is blocked.** The repository ruleset `release-branches` also covers the `badges` branch, so the `Publish badges` job's push is rejected. Default: remove `refs/heads/badges` from that ruleset's branch list (repository Settings, Rules, Rulesets). Not a code problem; merging is unaffected.
