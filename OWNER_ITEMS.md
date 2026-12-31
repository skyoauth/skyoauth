# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-31.

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## From the audit issue triage (12-29)

- **A. Upstream logout and CLI logins (#596).** Store the upstream `sub`/`sid` with a CLI login so an upstream logout also ends it. Default: yes; existing rows cannot be backfilled.
- **B. First gateway for M3 route control (#611).** Default: Envoy Gateway first, as specified; minkgw needs a configuration digest and a way to read what each replica applied.
- **C. Private vulnerability reporting (#584).** Turn it on (Settings, Code security). Default: yes.
- **D. Protect release tags (#607).** Add a tag ruleset for `v*` before the first alpha tag, limiting who may create or move such tags. The new release workflow (#640) fails on any tag that no ruleset protects. Default: yes.
- **E. minkgw release with `tlsPolicy` enforce (#628 follow-up).** 0.8.2, the version CI pins, rejects GatewayClass `tlsPolicy` `enforce:`, so the P-256 block cannot be tested yet (checked against its source and changelog by the test session). Default: leave that test out until a minkgw release has it; no pin to an unreleased commit.
- **F. Pin the last CI action (#584).** The test session needs the commit behind `taiki-e/install-action` tag `v2` to pin it (11 uses); its permission check denied reading that public repository. Default: you allow that read in the test session, or give it the commit SHA yourself. The other actions are pinned locally; the pinning PR waits for this.
- **G. Delete a throwaway branch.** `claude/check-job-workflow-ref` held a one-off check of GitHub token claims (draft #647, closed, never merged); the sessions cannot delete remote branches. Default: delete it.

## Signature log design (#656)

Every issued token has to be logged to an external log server (the "sink"). Details: `docs/proposals/issuance-log.md`. Nothing is built from these until the signing work (WP6).

- **H. Sink outage.** Default: keep issuing tokens and send their records later, until 1,000,000 records or 24 hours of records are waiting; then refuse new tokens until the sink catches up. Operator actions are never blocked.
- **I. What "every signature is logged" means.** Default: each token is recorded in the database before it is handed out and sent to the sink shortly afterwards, not confirmed by the sink first. This amends task T20.2 and threat-model item OQ-TM-16.
- **J. Retention.** Default: delete delivered records from the database after 30 days; never delete undelivered ones. At 100 tokens a second, plan storage for about 259 million rows.
- **K. One log chain or two.** Default: seal records into the existing audit chain in batches of up to 100 (at most 8,640 extra audit events a day per replica when traffic is light). The alternative, a second chain, would change your earlier D6 ruling.
- **L. No sink configured.** Default: issue no tokens. A sink that is configured but not yet validated counts as an outage (item H).
- **M. Live check.** Default: in v0.1 the live check does not look up a token's record. The option is to deny and alert on any validly signed token that has no record.
- **N. Compromised token server.** Default: accept that a compromised token-issuing server could get tokens signed with no record. The alternative is a separately deployed signer that writes the record itself.

## Exchange database role (PR 4b)

- **O. Row locks for the token-issuing login.** You ruled (2026-11-27, Q-roles) that this login gets no lock-only grant. Issuing a token now has to lock the registry rows it read, so that an admin change cannot slip in mid-issue, and PostgreSQL requires some `UPDATE` privilege for that. Default: grant `UPDATE (id)` on the 10 locked tables and `policy_revision`, and amend the ruling. The login still cannot change any registry value, but a compromised token server could hold the locks and stall admin writes. The alternative keeps your ruling: database functions that lock on the login's behalf (more SQL to write and review, and the first functions in the schema that run with their owner's rights).
