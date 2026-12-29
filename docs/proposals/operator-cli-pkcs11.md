# Proposal: the PKCS#11 key source of the remote client (S9c adapter)

The [remote client proposal](operator-cli-remote.md#s9c-the-signer-seam)
built the signer seam and left the adapter, due before the first release
(tasks T13.7). This note fixes the adapter's interface before its code. The
owner approved the `cryptoki` 0.12 crate and `softhsm2` in CI for tests
(U11, 2026-12-29, relayed by the lead), and nothing beyond those two. Each
**(pick)** is proposed here and open to the lead's review.

## Command line

`--key-source pkcs11` on every remote command then takes, instead of `--key`:

| Flag | Meaning |
| --- | --- |
| `--pkcs11-module PATH` | The vendor's module, an absolute path, never searched for **(pick)** |
| `--pkcs11-token LABEL` | The token's label; exactly one present token has it **(pick: labels, not an RFC 7512 URI)** |
| `--pkcs11-object LABEL` | The label of the private and public key objects; exactly one of each **(pick)** |
| `--pkcs11-pin-file PATH` | The user PIN, read as `--key` is, with the same owner and mode check **(pick: no environment variable and no prompt)** |

`--key` with `pkcs11`, or a `--pkcs11-*` flag without it, is a usage error.
`--cert` and `--ca` are unchanged. There is no fallback to a file and no
export of a key (ADR-013 item 6).

## Behaviour

- The module is loaded into the client and runs with its privileges. It must
  be a regular file that its group and others cannot write **(pick)**; the
  help says so.
- The keys are Ed25519 (`CKM_EDDSA`) and ECDSA P-256 (`CKM_ECDSA` over a
  SHA-256 the client computes), the enrolled identity kinds. The public
  object gives the canonical SPKI, which must match the certificate, as for a
  file key.
- One session and one login per process; each handshake signs once.
- A module, token, object, PIN or signing failure ends the command before or
  during the handshake with fixed text that names the flag. A wrong PIN is
  tried once: a retry could lock the token.
- The recovery key is not affected: it has no PKCS#11 source in the release
  (the 2026-12-19 ruling).

## Dependency

`cryptoki` 0.12.1 adds four locked packages: `cryptoki` and `cryptoki-sys`
0.5.0 (Apache-2.0), `libloading` 0.8.9 (ISC) and `secrecy` 0.10.3 (Apache-2.0
or MIT). The licences are on the `deny.toml` list, so that file does not
change. The `unsafe` foreign calls are inside `cryptoki` and `cryptoki-sys`;
the workspace's code adds none. A service build gains nothing: the dependency
is the operator crate's.

## Tests

The tests create a SoftHSM2 token in a temporary directory and run the client
against the in-process acceptor, both key kinds and each refusal. They are a
target of their own with `test = false` **(pick)**, so that a run without
SoftHSM2 neither fails nor passes them silently. The `operator` job installs
`softhsm2` and names the target: a protected change under `.github/`, sent to
the lead for sign-off before it is made.
