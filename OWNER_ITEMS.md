# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-18.

Resolved on 2026-12-18 by the owner (defaults accepted): the operator crate's `rustls` edge from #406 stays; NIST-only key-exchange clients stay refused on the admin listener; the lead's admin-listener defaults stand (/64 grouping, in-flight cap `max(1, pool max - 2)`, refuse the listener when pool max < 3, early admin task end exits 1); A37/A43 routes stay with the T12/T14 slices.

## O-D. Approval in the test session, still needed from the owner

These two have to be given by the owner in the TEST session itself. A relayed approval from the lead does not count.

1. Approve `npm install --save-exact --ignore-scripts yaml@2.9.1` in `scripts/ci` (default: approve). PR #354 stays parked until then.
2. Approve the TEST session's push of `claude/real-binary-decisions` (commits f58e80e and 0351fd3, 7 test and doc files, no production code). The auto-mode classifier denied it because the lead's sign-off is not the owner's approval. PR 3 of the real-binary decision tests waits for this.

## O-E. Repository settings that only the owner can change

- Make `cargo-deny (licenses bans sources)` a required check in the `release-branches` ruleset, if not done already.
- Trigger one manual "Supply chain" `workflow_dispatch` run (it exercises both jobs).
- The aws-lc-sys legal question stays with the lead.
