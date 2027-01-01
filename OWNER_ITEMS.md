# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2027-01-01.

Later in M2 you will also need to make `verus-proof` a required check in the branch ruleset.

## Actions only you can do (you agreed to all three on 2027-01-01)

- **C. Private vulnerability reporting (#584).** Turn it on under Settings, Code security. Still off. The security policy PR (#639) waits for it.
- **D. Protect release tags (#607).** Add a tag ruleset for `v*` limiting who may create or move such tags, before the first alpha tag. Not there yet.
- **G. Delete the branch `claude/check-job-workflow-ref`.** The sessions are refused this.

## Signature log follow-up (#676)

- **P. A record too large to send.** Only direct database tampering can create one. Default (built in #676): the log sink gets its hash and an alert is raised; the record counts as delivered, so it cannot block token issuing forever, and it is deleted after 30 days like any other. The alternative is to keep such records forever, which needs one more column.
