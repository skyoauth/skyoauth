# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2027-01-02.

The proof check (`verus-proof`) is being added to `CI passed`, which you already require, so no ruleset change is needed from you.

## GitHub logins (M2)

- **R. Public certificate authorities.** Approve `webpki-roots` as a direct dependency of the server (recommended; already in the lock file, updated only by rebuilding). The alternative is `rustls-native-certs` (reads the system's list; a new package). Until you answer, the server trusts only a CA file you configure.

## Actions only you can do (you agreed to all three on 2027-01-01)

- **C. Private vulnerability reporting (#584).** Turn it on under Settings, Code security. Still off. The security policy PR (#639) waits for it.
- **D. Protect release tags (#607).** Add a tag ruleset for `v*` limiting who may create or move such tags, before the first alpha tag. Not there yet.
- **G. Delete the branch `claude/check-job-workflow-ref`.** The sessions are refused this.

## Signature log follow-up (#676)

- **P. A record too large to send.** Only direct database tampering can create one. Default (built in #676): the log sink gets its hash and an alert is raised; the record counts as delivered, so it cannot block token issuing forever, and it is deleted after 30 days like any other. The alternative is to keep such records forever, which needs one more column.

## Token endpoint (M2)

- **Q. Re-exchange limit.** No number was specified. Default being built: the same proof may be exchanged 30 times in 60 seconds per server; after that it gets 429.

## Stop-rule report (proofs), WP6

- The token endpoint is merged (#684). From the signing wiring to the endpoint (#678 to #684, seven PRs besides the proof-check CI change): no proof or core edit. Open to merge ran 49 minutes to 3.5 hours; CI 21 to 25 minutes. Review findings were about timeouts, database behaviour and error answers, not about what the proofs cover.
- No time estimate without verification was recorded, so no ratio against your 2x warning or 3x stop can be given. Earlier M2 PRs did change the core (#668: 4 files, #669: 1; #669 was open 21.6 hours). The list from #664 is in docs/aip-0001-phase2-notes.md; these are wall-clock times including review, not working time. Nothing to decide unless you want a baseline set.
