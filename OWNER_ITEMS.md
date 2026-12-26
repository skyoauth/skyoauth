# Owner items (open only)

Kept by the lead session. Resolved items are not listed here. Last updated 2026-12-26.

| Item | Question | Default recommendation |
| --- | --- | --- |
| Alpha tagging (T13.11) | How to treat alpha builds before the hybrid recovery key | Tag no alpha before a hybrid-aware build |
| OQ-WR-10 | Do open-group writes need a second approver? | No second approver |
| OQ-WR-11 | Exit code for a pending write | Exit 0 for now |
| `verus-proof` | Make the Verus proof gate a required check? (#471; about 6 min per code change) | Not yet; require it before production callers switch to the verified core |
| M1a: token verifier and fetcher (T11.2, T11.5, T11.7, T11.8) | Gate M1a needs A03, parts of A05 and A04's window check, which need a verifier that is not built (large job). Build in M1a or move? | Move those parts to M2 (includes the earlier A04 item) |
| M1a: export and import (T10.5) | It blocks the M1a parts of A49, A53 and A54 (large job; field names undecided). Build in M1a or move? | Move the export/import parts to M2 |
| M1a: hardware signer adapters (S9c) | The A64 recovery test names SoftHSM2. Signer interface only, or real PKCS#11 in M1a? | Interface only in M1a; PKCS#11 and the SoftHSM2 leg before the first release |
| AIP-0001 step 5 | Expand the Verus core beyond the pilot? (`docs/aip-0001-step5-report.md`) | Not yet: no production switch; keep core and gate, look again at M2 |

Resolved on 2026-12-22 by the owner: O-D (yaml install for #354; push of `claude/real-binary-decisions`, done) and O-E (`cargo-deny (licenses bans sources)` added as a required check; aws-lc-sys legal stays with the lead).
