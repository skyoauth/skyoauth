# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-27.

One open item.

1. **CI is red on `main`: the badge publish is blocked.** The repository ruleset `release-branches` also covers the `badges` branch, so the `Publish badges` job's push is rejected (it needs a pull request and status checks). Default: remove `refs/heads/badges` from that ruleset's branch list (repository Settings, Rules, Rulesets). Not a code problem; merging is unaffected.

Earlier:

Decisions of 2026-12-27 are recorded in `docs/aip-0001-phase1-notes.md`.
