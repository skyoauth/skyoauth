# AIP-0001 step 5: should the Verus core be expanded?

2026-12-23. Recommendation: **not yet. Do not switch production callers
(step 6).** Keep the merged core, pilot and gate, and look again when the M2
workload-exchange policy is written.

## The same rule change, made twice

A new refusal at grant approval (every scope must be allowed by one of the
plan's assignments), on two branches that are never merged:
`claude/step5-scope-change-service` (f8fb131) and
`claude/step5-scope-change-core` (4e189f6). Lines are nonblank, non-comment.

| | Service only | Verified core + pilot |
|---|---|---|
| Time to write | 11 min | 26 min |
| Implementation lines | 20 | 100 |
| Proof lines | 0 | 214 |
| Test lines | 156 | 215 |
| CI, one run | 14 min 47 s | 16 min 05 s |
| Review time | 33 min | 27 min |
| Review findings | 1 P2, 4 P3 | 6 P3 |

## Against the expansion criteria

The criteria are from the review of #471.

| Criterion | Result | Met? |
|---|---|---|
| At least 20% less active review time | 18% less | No |
| Proof upkeep within the time saved | 14 min more to write, 6 min saved in review | No |
| CI growth below the smaller of 10% and 2 min | +78 s (+9%) | Yes, narrowly |

## How far to trust this

- One run of each. The 18% and the 9% are within what noise could produce.
- Review time is an AI review agent's run time, standing in for a person's.
- The verified version was written second, with the rule settled. That favours
  it.
- The verified change is only in the test-only pilot. Production would still
  need step 6.
- The service review's P2 was that the rule is safe only because of a row lock
  that no service test checks. The core review did not rate that as a problem,
  so the two reviews did not look equally hard at the same things.

## What the pilot did give

- Exact statements of what grant approval checks and refuses, machine-checked.
- A latent overflow in the service at the largest revision (fixed, #484).

It also cost two follow-ups to make the core's own list checks fast enough
(#483, #486), and a proof gate larger than the pilot code.

## Cost of keeping it

The proof job stays optional (about 8 min, in parallel). The pilot compares
itself with the service only on its own test cases, so a new service rule can
pass CI without reaching the core, as the service-only branch did. To keep the
core accurate, a change to grant approval has to be made in it too.
