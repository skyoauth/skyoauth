# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-18.

## O-A. Confirm the operator crate's `rustls` edge (S9a, merged in #406)

The edge was merged on a relayed approval dated 2026-12-04, not given by you in this session. It is one edge line in `operator/Cargo.toml` and one `Cargo.lock` line, and no new locked package.
**Default: keep.** Please confirm or ask for it to be reverted.

## O-B. NIST-only key-exchange clients on the admin listener

The admin listener is TLS 1.3 only and prefers X25519MLKEM768. A client that offers only NIST curves is refused.
**Default: keep refusing.** Say if you want NIST-only clients accepted.

## O-C. The lead's defaults for the admin listener (please confirm)

- Per-source grouping of connection limits by /64 for IPv6.
- In-flight request cap `max(1, pool max - 2)`.
- Refuse to start the admin listener when the pool max is below 3.
- An early end of the admin task exits 1.

**Default: all four as stated.**

## O-D. Approve the yaml install for PR #354 (TEST's session)

Allow `npm install --save-exact --ignore-scripts yaml@2.9.1` in `scripts/ci`. The approval has to be given in TEST's own session; a relayed approval does not count. #354 stays parked until then.
**Default: approve.**

## O-E. Supply-chain check

- Make `cargo-deny (licenses bans sources)` a required check in the `release-branches` ruleset.
- Trigger one manual "Supply chain" `workflow_dispatch` run (it exercises both jobs).
- The aws-lc-sys legal question stays with the lead.

## O-F. Scheduling of the predicate and audience-assignment routes (new)

No admin route takes a predicate (A37) or assigns audiences (A43) today. Both belong to the T12 and T14 slices, which are not in S9. Until a slice serves them, A37 and A43 stay library-level tests.
**Default: leave as is, no S9 work.** Say if you want either pulled forward.
