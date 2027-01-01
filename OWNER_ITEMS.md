# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2027-01-01.

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## From the audit issue triage (12-29)

- **A. Upstream logout and CLI logins (#596).** Store the upstream `sub`/`sid` with a CLI login so an upstream logout also ends it. Default: yes; existing rows cannot be backfilled.
- **B. First gateway for M3 route control (#611).** Default: Envoy Gateway first, as specified; minkgw needs a configuration digest and a way to read what each replica applied.
- **C. Private vulnerability reporting (#584).** Turn it on (Settings, Code security). Default: yes.
- **D. Protect release tags (#607).** Add a tag ruleset for `v*` before the first alpha tag, limiting who may create or move such tags. The new release workflow (#640) fails on any tag that no ruleset protects. Default: yes.
- **E. minkgw release with `tlsPolicy` enforce (#628 follow-up).** 0.8.2, the version CI pins, rejects GatewayClass `tlsPolicy` `enforce:`, so the P-256 block cannot be tested yet (checked against its source and changelog by the test session). Default: leave that test out until a minkgw release has it; no pin to an unreleased commit.
- **F. Pin the last CI action (#584).** The test session needs the commit behind `taiki-e/install-action` tag `v2` to pin it (11 uses); its permission check denied reading that public repository. Default: you allow that read in the test session, or give it the commit SHA yourself. The other actions are pinned locally; the pinning PR waits for this.
- **G. Delete a throwaway branch.** `claude/check-job-workflow-ref` held a one-off check of GitHub token claims (draft #647, closed, never merged); the sessions cannot delete remote branches. Default: delete it.
