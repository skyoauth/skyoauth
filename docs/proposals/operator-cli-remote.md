# Proposal: the D3 provisioning client (remote mTLS), S9

Status: proposal only, for the lead's confirmation. No code, dependency,
test or contract change in this PR. It follows
[operator-cli-online.md](operator-cli-online.md), which lists "the D3
provisioning client: the remote private mTLS client (S9), TLS to the admin
listener (D5), any admin API call" as outside D2. Choices not in a ruling or
a contract are labelled **(pick)**.

## What is fixed

- ADR-013 item 6: `skyoauth-operator` is a Linux, macOS and Windows private
  mTLS client with no server, database or M4 dependency. Operator and recovery
  private keys stay on the workstation or a hardware or OS signer and are
  never copied into a pod. Supported client-key and signer adapters are
  documented and tested per platform; an unsupported combination fails
  explicitly and never exports a key as a fallback.
- Tasks section 13, D5: the admin listener is in-process rustls only, the
  peer identity is set only by the acceptor, and the certificate chain anchor
  must equal the credential's `trust_anchor_ref`. The listener is served
  nowhere between S4 and S6 and is wired at S7.
- T13.10: test remote mTLS configuration, offline challenge signing,
  instance binding and redaction; the operator key stays outside the pod.
- `operator/` must not depend on `skyoauth-service`, and (lead) not on
  `tokio-rustls`. Shared formats are reimplemented and pinned by shared
  fixtures.
- D1/D2 exit codes ([operator-cli-online.md](operator-cli-online.md), "Exit
  codes"): 0 success, 1 refused, 2 usage, 3 I/O, 4 `verify-challenge` only,
  5 the outcome of a write is unknown (reconcile by reading, never replay
  blindly), 6 nothing was changed (the request was not sent).

## Scope

A `remote` command family in the existing binary, built on a library
`remote` module, that calls the admin API (`/admin/v1/...`, tasks section 3)
over mutual TLS with the workstation operator's credential:

1. **S9a, transport**: configuration, the TLS client, a minimal HTTP/1.1
   client, redaction, and one read command (`remote status`, the instance
   security policy read) as the vertical slice.
2. **S9b, reads and writes** that the S4 write router, S5 and S6 expose, each
   a thin command over one route.
3. **S9c, the signer seam** for an OS or hardware key, per platform.

S9b depends on S4 to S6 (the routes) and S7 (the listener being served), so
only S9a and S9c can be built and tested before those land, against a
test acceptor.

## Design

**TLS stack (pick): `rustls` 0.23 directly, synchronous.** The operator has no
async runtime (its local transport is a blocking `std` socket with a
bounded wait). `rustls::ClientConnection` over a `std::net::TcpStream` in
a `StreamOwned` needs no `tokio` and no `tokio-rustls`. The `ring` provider
and TLS 1.2 and 1.3 only, as the service. `rustls` 0.23.46 and
`rustls-pki-types` are already in the lock file, so the change is one new
direct dependency edge for `operator/`, not a new locked package. This
needs the lead's (and the user's) approval; ADR-013 item 6 is satisfied
because `rustls` is not a server, database or native-OAuth dependency.
Whether `ring` builds on all three platforms in the `native-3os` CI legs
(it is C and assembly; Windows needs a C toolchain it already has in CI) is
checked in S9a.

**Trust.** Only the CA file the operator names (`--ca`), as the D6
forwarder: no system roots, no `webpki-roots`, no `rustls-pemfile` (PEM via
`rustls::pki_types::pem`). `--server-name` defaults to the endpoint host.
The chain anchor is the credential's `trust_anchor_ref`; the client does
not interpret it, the server compares it.

**Client credential.** `--cert` (a PEM chain) and `--key`. S9a supports a
PKCS#8 PEM private key **file** only, read once, zeroized after the
`rustls` signing key is built, with a refusal on Unix when the file is
readable by group or others (mode 0600 exactly, the effective user as owner), the same rule as the
seed file in the offline commands. Any other source (PKCS#11, macOS Keychain, Windows CNG)
is S9c, behind rustls's `ResolvesClientCert` and `SigningKey` seam, and an
unavailable or unsupported one exits 1 with the platform named and **never**
falls back to a file or exports the key (ADR-013 item 6).

**HTTP (pick): a hand-written minimal HTTP/1.1 client**, no `hyper`, `ureq`
or `reqwest`: `Connection: close`, one request per connection, `Host`,
`Content-Length` bodies only (no chunked request; a chunked or
over-limit response is an error), a 1 MiB response cap and a request-line,
header-count and header-size cap, no redirects, no proxy, no cookies, no
compression. It speaks only to the admin API, whose routes are JSON with
fixed fields. Rejecting every surprise is the safe default for a
credentialed client. A real HTTP crate is the alternative; it is a new
crate and the lead's call.

**Configuration (pick).** Flags only, as D2 (no environment, no
configuration file): `--endpoint host:port`, `--ca`, `--cert`, `--key`,
`--server-name`, and per command its arguments. No default endpoint.

**Instance binding.** Every command first reads the instance security
policy and compares its `instance_id` with `--instance-id` (required for a
write) before it sends the write, so a request cannot reach the wrong
installation through a reused hostname. A mismatch is a refusal before anything is sent: exit 1, nothing
written. `remote status` prints the `instance_id` for first use.

**Writes and the unknown outcome.** Every write carries the expected
`revision` the API requires (`If-Match` or the body field, as the route's
contract says) so a replay cannot apply twice. After a write is sent, any
failure to read the response exits 5 (outcome unknown, reconcile by reading
the object), as D2 does. A failure before the first byte of the request (resolve,
connect, handshake, a refused certificate) exits 6, nothing changed. A
refusal the server answers with its closed error set exits 1; a bad flag
is exit 2; an unreadable key, certificate or CA file is exit 3 (D1's I/O).
The mapping of each server error code to exit 1 or 6 follows D2's table
when the routes exist. The server's error JSON is printed only as
its stable `error` code and `request_id`, never as free text or any
identifier it echoes (redaction below).

**Redaction.** `Debug` and `Display` of every type that holds a key, a
certificate, an endpoint or a response body print none of them. The client
logs nothing by default; `--verbose` prints the step names (resolve,
connect, handshake, request, response) and the HTTP status, never a header
or body. The private key never reaches a log, an error or a `Debug`.

## Tests

- A local rustls acceptor in the test (the same certificate-fixture question
  as D6, open question 1) that requires and records the client certificate
  and checks the SNI.
- Mutual TLS required: a server that does not ask for a client certificate is
  refused by the client (**pick**: the client treats a handshake without a
  certificate request as failure for a credentialed command).
- Wrong CA, wrong name, expired certificate, TLS 1.1 offer: all exit 6 with
  no byte of the request sent (checked by the acceptor).
- Key hygiene: a key file with mode 0644 is refused before any connection;
  the key bytes appear in no output, stderr, `Debug` or panic message
  (byte-tap and the existing four-form redaction check); the key buffer is
  zeroized (a unit test over the wrapper, as for the seed).
- HTTP: every cap, a chunked response, a duplicate `Content-Length`, a
  response without one, a truncated body, a hung server (a deadline, as the
  local transport's bounded wait), a redirect.
- The unknown-outcome path: close after the request, exit 5; close before it,
  exit 6 with nothing sent.
- Per-platform: the `operator` job runs on ubuntu, macOS and Windows; the
  file-mode refusal is Unix only and Windows documents the ACL rule it
  checks instead (open question 3).

## Open questions

1. **New direct dependency `rustls`** for `operator/` (see TLS stack), and
   a hand-written HTTP client versus a crate. Both are the lead's, and the
   first may need the user.
2. **Test certificates**, as D6's open question 1: committed test-only PEM
   fixtures including a private key, or an `rcgen` dev-dependency.
3. **Windows key-file protection**: the ACL rule equivalent to mode 0600 is
   not decided; S9a could support the file source on Unix and macOS only and
   exit 1 on Windows until S9c, which would match ADR-013 item 6's "documented
   and tested per platform".
4. **The binding of credential to operator**: which identity the `remote`
   commands show (`adm_*`, credential ID) after the instance check; this
   follows the route set and waits for S4.
5. **Whether S9a may land before S7** against a test acceptor only. It
   proves nothing about the real listener, and the conformance row for M1a-1
   (demo walkthroughs) needs S7 and S9b.
