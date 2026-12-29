# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-29.

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## From the audit issue triage (12-29)

- **A. Upstream logout and CLI logins (#596).** Store the upstream `sub`/`sid` with a CLI login so an upstream logout also ends it. Default: yes; existing rows cannot be backfilled.
- **B. First gateway for M3 route control (#611).** Default: Envoy Gateway first, as specified; minkgw needs a configuration digest and a way to read what each replica applied.
- **C. Private vulnerability reporting (#584).** Turn it on (Settings, Code security). Default: yes.
- **D. Protect release tags (#607).** Add a tag ruleset for `v*` before the first alpha tag. Default: yes.

## Housekeeping

1. **CI is red on `main`: the badge publish is blocked.** The repository ruleset `release-branches` also covers the `badges` branch, so the `Publish badges` job's push is rejected. Default: remove `refs/heads/badges` from that ruleset's branch list (repository Settings, Rules, Rulesets). Not a code problem; merging is unaffected.
