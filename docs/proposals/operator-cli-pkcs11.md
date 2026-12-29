# Proposal: the PKCS#11 key source of the remote client (S9c adapter)

The [remote client proposal](operator-cli-remote.md#s9c-the-signer-seam)
built the signer seam and left the adapter, due before the first release
(tasks T13.7). This note fixes the adapter's interface. The owner approved
the `cryptoki` 0.12 crate and `softhsm2` in CI for tests (U11, 2026-12-29,
relayed by the lead), and nothing beyond those two. Each **(pick)** was
proposed here; the lead accepted them on 2026-12-29 and added two
requirements, the module's owner and the PIN's handling ([Behaviour](#behaviour)).

**Built** (2026-12-29): `operator/src/remote/pkcs11.rs` (the adapter),
the module and PIN file checks in `operator/src/remote/credential.rs`, the
flags in the binary, and the SoftHSM2 tests ([Tests](#tests)).

## Command line

`--key-source pkcs11` on every remote command then takes, instead of `--key`:

| Flag | Meaning |
| --- | --- |
| `--pkcs11-module PATH` | The vendor's module, an absolute path, never searched for **(pick)** |
| `--pkcs11-token LABEL` | The token's label, at most 32 bytes (the field's size); exactly one present token has it **(pick: labels, not an RFC 7512 URI)** |
| `--pkcs11-object LABEL` | The label of the private and public key objects; exactly one of each **(pick)** |
| `--pkcs11-pin-file PATH` | The user PIN, read as `--key` is, with the same owner and mode check **(pick: no environment variable and no prompt)** |

`--key` with `pkcs11`, a `--pkcs11-*` flag without it, a missing
`--pkcs11-*` flag, a relative module path or a longer token label is a usage
error (exit 2), before any file is read. `--cert` and `--ca` are unchanged.
There is no fallback to a file and no export of a key (ADR-013 item 6).

The PIN file is checked as the key file is: a regular file, not a symbolic
link, owned by the effective user, of mode 0600 exactly, at most 256 bytes,
the same file at its check and its opening (exit 3 otherwise). It holds one
line of UTF-8 text: the PIN, then at most one final LF; an empty PIN, a
second line, a CR or any other control character is refused (exit 1).

## Behaviour

- The module is loaded into the client and runs with its privileges. Before
  it is loaded, the module file must be a regular file, not a symbolic link
  (its parent directories are not checked), owned by root or by the
  effective user (the lead's addition), and not writable by its group or
  others **(pick)**; it is checked again once opened, and must be the same
  file (exit 3 otherwise). The help says so. A file that does not load as a
  module is exit 1.
- The PIN (the lead's addition) is read into a buffer wiped on drop and
  copied once, straight into a `secrecy` string (`cryptoki`'s `AuthPin`,
  zeroized on drop), which is dropped right after the one login. It is
  never logged, printed or echoed: no error, message or `Debug` output holds
  a byte of it. The client installs no `log` logger, so the few messages
  `cryptoki` sends to the `log` crate go nowhere, and none of them carries
  the PIN. Not covered: the copies the module makes, and those of the system
  (as for the key file).
- The keys are Ed25519 (`CKM_EDDSA`, pure) and ECDSA P-256 (`CKM_ECDSA` over
  a SHA-256 the client computes, the token's raw `r || s` encoded as DER),
  the enrolled identity kinds. The private and public objects must be one
  key type and curve, and the private one may sign (`CKA_SIGN`). The public
  object's `CKA_EC_PARAMS` (the curve's OID, or for Ed25519 the printable
  name `edwards25519`) and `CKA_EC_POINT` (a DER OCTET STRING, or the bare
  point) give the SPKI, which must be the canonical Ed25519 or P-256 form and
  match the first certificate's key, as for a file key **(pick: not
  `CKA_PUBLIC_KEY_INFO`, which SoftHSM2 leaves empty for generated keys)**.
- One session and one login per process; each handshake signs once.
- A module, token, object or PIN failure ends the command before any
  connection, with fixed text that names the flag (exit 1, exit 3 for the
  file checks). A wrong PIN is tried once: a retry could lock the token. A
  signing failure ends the handshake, nothing sent: exit 6, `the TLS
  handshake failed: --pkcs11-object: the token did not sign the handshake`.
- The recovery key is not affected: it has no PKCS#11 source in the release
  (the 2026-12-19 ruling).

## Dependency

`cryptoki` 0.12.1 adds four locked packages: `cryptoki` and `cryptoki-sys`
0.5.0 (Apache-2.0), `libloading` 0.8.9 (ISC) and `secrecy` 0.10.3 (Apache-2.0
or MIT). The licences are on the `deny.toml` list, so that file does not
change. The `unsafe` foreign calls are inside `cryptoki` and `cryptoki-sys`;
the workspace's code adds none. A service build gains nothing: the dependency
is the operator crate's. `operator/tests/remote` pins the manifest line and
the four locked versions, and adds `cryptoki` to the remote client's list of
direct dependencies.

## Source scan

The operator crate's source scan (`operator/tests/redaction`) bans the
signer's trait names from the remote client's modules, so that no key is
signed with outside the seam. One exemption is made, approved by the lead
(2026-12-29): `operator/src/remote/pkcs11.rs` may hold exactly one
`impl SigningKey for Pkcs11Key {` and its one import line, `use
rustls::sign::{Signer, SigningKey};`, and stays under every other remote
ban. A second impl or import there, either line in any other file, or any
other signer name in the adapter is refused, and the scan's own test shows
each of those refusals. The scan also requires the module and PIN file
checks in `remote/credential.rs`, so that dropping one fails it.

## Tests

`operator/tests/pkcs11` (target `pkcs11`) creates a SoftHSM2 token store in
a temporary directory per test, imports the TLS fixture's keys, and runs the
built binary, its environment's `SOFTHSM2_CONF` naming that store, against
an in-process `rustls` TLS 1.3 server that requires the client certificate:
an Ed25519 and a P-256 key each sign a real handshake, and each refusal
(module, token, PIN file, key objects, a key that is not the certificate's,
a token that stops signing) has its exit code and text, with no PIN printed.
SoftHSM2 2.6.1 signs both kinds. An owner other than root or the user is
covered by the library's unit test of the module check only: the target
runs unprivileged and makes no file of another owner. The target has
`test = false` **(pick)**, so that a run without SoftHSM2 neither fails nor
passes it silently; without SoftHSM2 it fails, never skips. The `operator`
job installs `softhsm2` and names the target, and the `rust` and `msrv` jobs
lint and check it by name: a protected change under `.github/`, sent to the
lead for sign-off before it is made.
