# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-29.

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## From the audit issue triage (12-29)

- **A. Upstream logout and CLI logins (#596).** Store the upstream `sub`/`sid` with a CLI login so an upstream logout also ends it. Default: yes; existing rows cannot be backfilled.
- **B. First gateway for M3 route control (#611).** Default: Envoy Gateway first, as specified; minkgw needs a configuration digest and a way to read what each replica applied.
- **C. Private vulnerability reporting (#584).** Turn it on (Settings, Code security). Default: yes.
- **D. Protect release tags (#607).** Add a tag ruleset for `v*` before the first alpha tag. Default: yes.
- **E. minkgw release with `tlsPolicy` enforce (#628 follow-up).** 0.8.2, the version CI pins, rejects GatewayClass `tlsPolicy` `enforce:`, so the P-256 block cannot be tested yet (checked against its source and changelog by the test session). Default: leave that test out until a minkgw release has it; no pin to an unreleased commit.
