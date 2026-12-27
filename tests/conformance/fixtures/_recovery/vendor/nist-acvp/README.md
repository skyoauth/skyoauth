# NIST ACVP FIPS 204 vectors (vendored, filtered)

Source: the National Institute of Standards and Technology,
<https://github.com/usnistgov/ACVP-Server>, revision
`3adf0837732eab0f801b387692b2db2166687208`. `LICENSE.md` is the "License" section of
that revision's `README.md`, the notice NIST asks to be kept.

**Changed from the source** (2026-12-27): each file is that mode's
`gen-val/json-files/ML-DSA-<mode>-FIPS204/internalProjection.json` with
`testGroups` cut to the groups below and re-serialised (two-space
indent). No test case is edited.

| File | Mode | Groups kept |
| --- | --- | --- |
| `mldsa87_keygen.json` | `keyGen` | `parameterSet` ML-DSA-87 (25 cases) |
| `mldsa87_sigver.json` | `sigVer` | ML-DSA-87, `signatureInterface` external, `preHash` pure (15 cases) |

Of the 15 signature cases one has an empty context; the other 14 are out
of scope (empty context only, ruled), and the internal-interface groups
take `mu` or `M'`, which the public API does not. Signature verification
rests on the Wycheproof set; these vectors are mainly for key generation
from a seed.
