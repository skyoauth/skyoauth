# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-23.

| Item | Question | Default recommendation |
| --- | --- | --- |
| Alpha tagging (T13.11) | How to treat alpha builds before the hybrid recovery key | Tag no alpha before a hybrid-aware build |
| OQ-WR-10 | Do open-group writes need a second approver? | No second approver |
| OQ-WR-11 | Exit code for a pending write | Exit 0 for now |
| `verus-proof` | Make the Verus proof gate a required check? (#471; about 6 min per code change) | Not yet; require it before production callers switch to the verified core |
| A04 M1a stage | "Each key outside its window" needs a token verifier that is not built (T11.2) | Move that part to M2; until then A04 stays partial in M1a |
| AIP-0001 step 5 | Expand the Verus core beyond the pilot? (`docs/aip-0001-step5-report.md`) | Not yet: no production switch; keep core and gate, look again at M2 |

Resolved on 2026-12-22 by the owner: O-D (yaml install for #354; push of `claude/real-binary-decisions`, done) and O-E (`cargo-deny (licenses bans sources)` added as a required check; aws-lc-sys legal stays with the lead).
