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
error (exit 2), before any file is read. The library's entry
(`Pkcs11Key::open`) refuses a relative module path itself too, before any
file is touched (exit 3, `--pkcs11-module: the path is not absolute: the
module is never searched for`), so no caller of the library can have the
loader search for the module. `--cert` and `--ca` are unchanged.
There is no fallback to a file and no export of a key (ADR-013 item 6).

The PIN file is checked as the key file is: a regular file, not a symbolic
link, owned by the effective user, of mode 0600 exactly, at most 256 bytes,
the same file at its check and its opening (exit 3 otherwise). It holds one
line of UTF-8 text: the PIN, then at most one final LF; an empty PIN, a
second line, or any control character in the PIN is refused (exit 1). A
control character is one Rust's `char::is_control` names (Unicode's `Cc`):
the C0 controls U+0000 to U+001F (CR and TAB included), DEL U+007F, and
the C1 controls U+0080 to U+009F.

## Behaviour

- The module is loaded into the client and runs with its privileges. Before
  it is loaded, the module file must be a regular file, not a symbolic link
  (its parent directories are not checked), owned by root or by the
  effective user (the lead's addition), and not writable by its group or
  others **(pick)**; it is checked again once opened, and must be the same
  file (exit 3 otherwise). The help says so. A file that does not load as a
  module is exit 1.
- Residual: the check and the load are two steps. The file is checked, then
  loaded by its path (`dlopen` through `libloading`), not from the file
  descriptor that was checked, so a module swapped in between them is
  loaded unchecked. A user who can write the module's directory can do
  that; the directories are not checked, so keep the module where only root
  can write (the vendor's install path). A load from the checked
  descriptor (`/proc/self/fd/N`) would need code outside `cryptoki`'s API
  and is not done.
- From its initialization on, the module is finalized on every path: the
  key's drop, or a refusal at any later step, closes the session
  (`C_CloseSession`) and then calls `C_Finalize`; `cryptoki`'s context does
  not finalize on its own drop. A process that exits without the drops
  (a signal) does neither; nor does one whose open or signature was given
  up on (see the deadline below).
- The PIN (the lead's addition) is read into a buffer wiped on drop and
  copied once, straight into a `secrecy` string (`cryptoki`'s `AuthPin`,
  zeroized on drop). The opening thread (see the deadline below) holds a
  shared handle to it until the one login returns; the open holds the
  other and drops it, so wipes the PIN, as it returns. It is
  never logged, printed or echoed: no error, message or `Debug` output holds
  a byte of it. The client installs no `log` logger, so the few messages
  `cryptoki` sends to the `log` crate go nowhere, and none of them carries
  the PIN. Not covered: the copies the module makes, and those of the system
  (as for the key file).
- The keys are Ed25519 (`CKM_EDDSA`, pure) and ECDSA P-256 (`CKM_ECDSA` over
  a SHA-256 the client computes, the token's raw `r || s` encoded as DER),
  the enrolled identity kinds. The private and public objects must be one
  key type and curve, and the private one may sign (`CKA_SIGN`) and must not
  need a login for each signature (`CKA_ALWAYS_AUTHENTICATE` true is exit 1,
  `--pkcs11-object: the private key object needs the PIN again for each
  signature (CKA_ALWAYS_AUTHENTICATE), which the client never gives: it
  logs in once and wipes the PIN`; a token that does not give the attribute
  has no such key). Such a key needs a context-specific login before each
  `C_Sign`, so the PIN for every handshake; the client logs in once and
  wipes the PIN when the open returns, so it could sign no handshake, and
  keeping the PIN for the process's life to allow it is refused. The public
  object's `CKA_EC_PARAMS` (the curve's OID, or for Ed25519 the printable
  name `edwards25519`) and `CKA_EC_POINT` (a DER OCTET STRING, or the bare
  point) give the SPKI, which must be the canonical Ed25519 or P-256 form and
  match the first certificate's key, as for a file key **(pick: not
  `CKA_PUBLIC_KEY_INFO`, which SoftHSM2 leaves empty for generated keys)**.
- The two objects must be one key pair, which their label alone does not
  say (the security review, 2026-12-29): when both have a `CKA_ID` that is
  not empty, the two IDs are equal; and at the open, before any
  connection, the private object signs a fixed test message and the
  signature must verify with the public object's key (`aws-lc-rs`, already
  a dependency). Otherwise a private key of one pair beside the public key
  of another would pass the open and fail only in the handshake, as the
  server's refusal. The test message cannot stand for a TLS 1.3 handshake
  signature, whose signed content begins with 64 spaces. Each refusal
  names `--pkcs11-object` (exit 1). The check costs one signature more than
  the handshakes': a token that asks for a touch for each signature asks
  once more, and one that counts its signatures counts it.
- One session and one login per process; each handshake signs once.
- The module's calls are bounded by the command's `--total-wait` (the
  security review, 2026-12-29). The deadline now starts before the
  credential files are read, for either key source, not when the
  endpoint's name is resolved, so the token's open and the connections
  share it (for a key file the difference is the files' read). The open's
  module calls (load,
  `C_Initialize`, the slot and token lists, the session, the login, the
  object lookups and attributes, the pair check's signature) run on an
  opening thread, and each handshake's `C_Sign` on a signing thread; the
  client waits for each until the deadline at most, as for the name's
  resolution. A late open is exit 6 before any connection,
  `--pkcs11-module: the module had not opened the key when --total-wait
  ran out`; a late signature ends its handshake, exit 6, nothing sent (on
  a decision's second connection, the write not sent): `the TLS handshake
  failed: --pkcs11-object: the token did not sign the handshake within
  --total-wait`. A late result is forgotten, never read or dropped on the
  thread that made it, and one taken after the deadline is late too.
  A decision's write is sent only while the time left covers
  `--idle-wait` (100 s by default), so its `--total-wait` must be above
  the idle wait, at least 101 s at the default, and the token's open, now
  counted against the total wait, comes out of the difference with the
  reads: with too little left, the write is not sent (exit 6).
- A call that never returns is left in the module, and the process exits
  with it there (exit 6 at the deadline, not later). One exception: a
  module whose load, or a `dlopen` it makes itself, never returns holds
  the dynamic loader's lock, which the process's exit needs. The refusal
  is then printed at the deadline, but the process does not end while that
  call lasts (seen with glibc). Once a wait has run
  out, no module call starts (each of the open's calls is made only while
  it is not given up on, and a given-up token signs nothing more; a call
  already started is left to end), the session is never closed and the
  module never finalized or unloaded (the drop calls nothing, so no
  finalize runs against the call in flight; before that, a call in flight
  holds the lock and a clone of the token, so the drop cannot run before
  it returns), and the PIN is never touched by the thread left behind (a
  signing thread never holds it; the open leaks its last handle rather
  than wiping it as the process ends). The module's own exit handlers may
  still run while its call is in flight: that is the vendor's.
- One narrow race remains, which does not change the command's outcome: a
  call that passed its check just before the open was given up on may start
  after the refusal is returned.
- Not bounded: the module and PIN file checks (local files, as the key
  file's), and the close and finalize when the key is dropped once the
  command is done: a module that hangs in `C_Finalize` holds the end of a
  command that otherwise finished.
- A module, token, object or PIN failure ends the command before any
  connection, with fixed text that names the flag (exit 1, exit 3 for the
  file checks; exit 6 for a late open). A wrong PIN is tried once: a retry
  could lock the token. A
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
checks in `remote/credential.rs`, so that dropping one fails it; and in the
adapter, the call of the module check and then of the PIN read, each
exactly once, before the one `Pkcs11::new(module)` (no other constructor of
the context), and exactly one `.login(` with no `login_with_raw` (the other
login of `cryptoki`'s session, which `.login(` does not match). This scan
alone refuses a second try of the PIN: the SoftHSM2 target cannot tell a
retry of the same wrong PIN from one try. Its test shows each refusal, the
module check deleted from the adapter and a raw login among them.

## Tests

`operator/tests/pkcs11` (target `pkcs11`) creates a SoftHSM2 token store in
a temporary directory per test, imports the TLS fixture's keys, and runs the
built binary, its environment's `SOFTHSM2_CONF` naming that store, against
an in-process `rustls` TLS 1.3 server that requires the client certificate:
an Ed25519 and a P-256 key each sign a real handshake, and each refusal
(module, token, PIN file, key objects, a private key object beside another
key's public key object, of one ID or of two, a key that is not the
certificate's, a token that stops signing) has its exit code and text, with
no PIN printed. A token that stops answering is made by replacing its
`generation` file, which SoftHSM2 opens for reading before it uses the
token's objects, with a FIFO that has no writer: before the run, the open
hangs (exit 6 at the 91 s total wait, no connection); once a cancel's
second connection is accepted, its handshake's `C_Sign` hangs (exit 6, no
request on that connection). Both runs must end within 15 s of the
deadline. A cancel whose two handshakes the token signs is exit 0. A key
with `CKA_ALWAYS_AUTHENTICATE`, which `softhsm2-util` cannot import, is
generated on the token by a child process of the test binary, which sees
the store's `SOFTHSM2_CONF`, and is refused beside the same pair without
the attribute. The mismatched objects are made by importing one key, then
removing its private key object's file from SoftHSM2's store (the one new
object file without the label in plain text), and importing the other key's
private key object alone.
SoftHSM2 2.6.1 signs both kinds. An owner other than root or the user is
covered by the library's unit test of the module check only: the target
runs unprivileged and makes no file of another owner. The target has
`test = false` **(pick)**, so that a run without SoftHSM2 neither fails nor
passes it silently; without SoftHSM2 it fails, never skips. The `operator`
job installs `softhsm2` and names the target, and the `rust` and `msrv` jobs
lint and check it by name: a protected change under `.github/`, sent to the
lead for sign-off before it is made.
