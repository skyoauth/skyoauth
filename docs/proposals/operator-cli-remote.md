# Proposal: the D3 provisioning client (remote mTLS), S9

Status: proposal, revised after the lead's review of 2026-12-03 ("not ready
as written": S9a ready with conditions, S9b blocked on contract gaps and on
S4 to S7, S9c needs a user decision). No code, dependency or test change in
this PR. Its one contract change is the instance-identity read (below,
[Instance binding](#instance-binding)), made on the lead's ruling: the
public-api §7.1 row and OQ-API-16, and the tasks matrix rows and a tasks
§13 line. It also amends the test-certificate wording of
[the D6 audit sink forwarder proposal](audit-sink-forwarder.md) to the
one fixture form both share (Tests, below). It
follows [operator-cli-online.md](operator-cli-online.md) (D2), which lists
"the D3 provisioning client: the remote private mTLS client (S9), TLS to
the admin listener (D5), any admin API call" as outside D2, and keeps the
offline rules of [operator-cli-artifacts.md](operator-cli-artifacts.md)
(D1). Choices not in a ruling or a contract are labelled **(pick)**.

## Who decided what

- **Lead rulings, 2026-12-03** (on review of this proposal, relayed): the
  fifteen findings of the review and their rulings, applied below and
  marked "(lead, 2026-12-03)", and the delta review's rulings N1 to N14
  (marked with their number where they change a rule). They are the
  lead's, not the user's.
- **User decisions on this proposal** (the user, 2026-12-04, relayed by
  the lead; see [Open questions](#open-questions)): the new `rustls` edge
  of `operator/` is approved for S9a; the file key source on Windows is
  accepted until S9c with no protection checked, the residual documented
  and the help warning of it (option (b); the reading confirmed by the
  user, 2026-12-11, relayed by the lead), so every `remote` command runs on
  Windows (deferred with macOS and Windows support: next bullet).
  Decided since (the owner, 2026-12-27, relayed by the lead): a hardware
  signer is an interface only in M1a, its PKCS#11 adapter due before the
  first release, and a pending gated write exits 0, for now.
- **Platforms deferred** (the user, 2026-12-11, relayed by the lead:
  "skip macOS and Windows support altogether for the first release"): the
  first release is Linux only, this client included (tasks §8, "Platforms
  of the first release"). What this proposal says of macOS and Windows (the
  Windows key file, the macOS ACL residual, the `macos-keychain` and
  `windows-cng` adapter names, the macOS and Windows `operator` legs) is
  deferred with that support, kept for when it returns, and option (b) of
  open question 2 is not applicable until then. The assessment is
  [the Linux-only first release proposal](linux-only-first-release.md).
  Its lead decisions (2026-12-11, [D2, D4 and D6](linux-only-first-release.md#decisions))
  apply here: the `operator` CI job has one leg, ubuntu (`Operator
  (ubuntu)`, leg `operator/ubuntu`; the legs `operator/macos` and
  `operator/windows` are deferred with that support,
  [conformance layout §1.1](../testing/conformance-layout.md#11-execution-environments));
  S9a writes no non-Unix `--key` branch; and S9c does not parse
  `macos-keychain` or `windows-cng` in the first release.
- **Earlier rulings it keeps:** ADR-013 item 6; tasks §13 D1, D5 and "TLS
  dependency"; the D2 exit codes and reconcile rulings of 2026-11-27
  ([D2, Rulings](operator-cli-online.md#rulings)); the user's D3 widening
  rule and role-grant gating (tasks §13, "Other rulings of the user,
  2026-11-27").

## What is fixed

- ADR-013 item 6: `skyoauth-operator` is a Linux, macOS and Windows private
  mTLS client with no server, database or M4 dependency. Operator and
  recovery private keys stay on the workstation or a hardware or OS signer
  and are never copied into a pod. Supported client-key and signer adapters
  are documented and tested per platform; an unsupported combination fails
  explicitly and never exports a key as a fallback. T13.7 allows an
  unsupported adapter, failing explicitly. Amended (the user, 2026-12-11):
  Linux only in the first release, macOS and Windows deferred (above).
- The operator listener class ([public-api §1](../contracts/public-api.md#1-listener-classes)):
  a registered mTLS credential plus an active local role on every call
  (API-002); the operator routes are those of
  [public-api §7.1](../contracts/public-api.md#71-endpoints) and of the
  [tasks §2 endpoint matrix](../skyoauth-tasks.md#endpoint-matrix), whose
  "Workstation command" row is this client.
- Tasks §13 D5: the admin listener is in-process rustls only, the peer
  identity is set only by the acceptor, and the certificate chain anchor
  must equal the credential's `trust_anchor_ref`. The router is served
  nowhere between S4 and S7.
- **S6 and S7.** S6 is the rustls handshake and the chain check, a
  library; S7 serves the router on the admin listener (the lead's
  reading, 2026-12-03, now in tasks §13 D5, design §14 and the
  `admin_http` module docs). Until S7 the router is served nowhere, as the
  scenario tests `tests/security/a22_wire.rs` and
  `tests/security/a49_wire.rs` also say. S6 is since folded into S7b
  (ruled by the lead, 2026-12-12; [the S7 note](s7-admin-listener.md),
  2(g)7): S7a built the serve loop, S7a-3 the anchored check at the HTTP
  edge, and S7b is the rustls acceptor, its chain check and the wiring,
  the acceptor and the wiring planned, not built. The admin listener it
  builds is TLS 1.3 only (ruled, the S7 note's item 13).
- T13.10: test remote mTLS configuration, offline challenge signing,
  instance binding and redaction; the operator key stays outside the pod.
- `operator/` must not depend on `skyoauth-service`, and (lead) not on
  `tokio-rustls`. Shared formats are reimplemented and pinned by shared
  fixtures (tasks §13, "Plan splits").
- D1/D2 exit codes ([D2, Exit codes](operator-cli-online.md#exit-codes)): 0
  success, 1 refused, 2 usage, 3 I/O, 4 `verify-challenge` only, 5 the
  outcome of a write is unknown (reconcile by reading, never replay
  blindly), 6 nothing was changed.

## Scope

A `remote` command family in the existing binary, built on a library
`remote` module, that calls the admin API (`/admin/v1/...`, public-api
§7.1) over mutual TLS with the workstation operator's credential:

1. **S9a, transport**: configuration, key loading, the TLS client, the
   HTTP/1.1 client, the instance binding, redaction, and one read command,
   `remote status` (the instance-identity read), as the vertical slice.
   Ready with the conditions of this revision (lead, 2026-12-03); the
   user approved the `rustls` edge for it (2026-12-04, relayed by the
   lead). **Built in two PRs.** PR A, with no network, no TLS code and no
   dependency change: the library `remote` module (CONN's values, the
   reading of `--ca`, `--cert` and `--key` with the key checked by its
   PKCS#8 algorithm only, redaction) and `remote status`'s flags, which
   reads and checks the credential, then exits 6 with no connection made.
   PR B: the `rustls` edge, the key steps 4 to 6 of
   [key loading](#client-credential-and-key-loading), the TLS and HTTP/1.1 clients and the
   instance binding. **PR B built:** `operator/src/remote/tls.rs`,
   `http.rs` and `client.rs`; `remote status` now reads the instance
   identity, and PR A's placeholder exit 6 ("no TLS client yet: no
   connection was made") is gone. Its decisions where this note was
   silent: no `tls12` feature (below: a narrowing of the pinned line
   under the TLS-1.3-only ruling, not a silent gap); the client offers
   X25519MLKEM768
   then X25519, exactly; the key is loaded by the kind its PKCS#8
   algorithm gave (`any_eddsa_type` for Ed25519, `any_ecdsa_type` for
   P-256), and a `keys_match` mismatch is a refused `--key` (exit 1),
   any other `keys_match` error a refused `--cert`; step 6 is met by
   never making an owned `PrivateKeyDer`: the provider reads the DER
   borrowed from the key's own buffer, wiped on drop once the
   configuration is built (the residuals below stand); the certificates
   after the first in `--cert` are not validated by the client, only sent
   as given, in order (the server's chain check decides on them); the
   header caps include each line's CRLF; a `Content-Length` with leading
   zeros is taken (digits only, as the grammar says); a 200 alone is the
   instance read's success (another 2xx, a body that is not exactly
   `{"instance_id":"<lowercase UUID>"}`, is exit 6); a refused client
   certificate, which TLS 1.3 reports after the client's last flight,
   is exit 6, nothing changed; `remote status` never exits 5, a read
   changing nothing; `--verbose` writes its step lines
   (`skyoauth-operator: step: <name>`) to standard error, so standard
   output holds the result alone, `--json`'s included; the server's
   end-entity certificate is not recorded yet: its recording, for the
   same-certificate check of a second connection, is deferred to S9b,
   which has the first command with one (`remote status` makes a single
   connection); `--total-wait` and `--idle-wait` of a read are whole
   seconds from 51 (both must exceed the read's request deadline, 50 s,
   [Timeouts](#timeouts)) to 1,000,000,000 (the client's own cap: the
   note sets none, and that one is far below what the clock can add), a
   wait out of either bound a usage error before any file is read; a
   total wait the clock still cannot add (the library's callers may pass
   `Duration::MAX`) is no deadline, as the local client's. Tested against
   in-process `rustls` servers on 127.0.0.1 at the fixture's clock; a
   TLS 1.2 and a TLS 1.1 server are canned ServerHello records (the
   `rustls` server here has no TLS 1.2), each answered by one
   `protocol_version` alert; a hung system resolver (waited for on a
   helper thread for at most the time left) is not tested.
2. **S9b, reads and writes** of the routes the S4 write router and S5 add
   (S7, with S6 folded into S7b, then puts them on the wire), each a thin command over one
   route. **The first families in two PRs** (lead ruling, 2026-12-17):
   PR 1a, the reads (`remote operations list` and `get`,
   `remote trust-sources list` and `get`, over a client that can send
   several requests on one connection); PR 1b, the writes and the
   two-connection flows, built on 1a, itself split in two: PR 1b-a, the
   client's writes and the decisions (`remote operations approve`,
   `cancel` and `reject`; built, [as built](#s9b-pr-1b-a-the-writes-as-built));
   PR 1b-b, the operation-creating writes (`remote trust-sources create`,
   `update` and `disable`, their `202 pending`, the `--body` file; built,
   [as built](#s9b-pr-1b-b-the-trust-source-writes-as-built)). Then PR
   2a, the keyset-version reads (`remote keyset-versions list` and `get`,
   and the approve's check of a keyset version; built,
   [as built](#s9b-pr-2a-the-keyset-version-reads-as-built)); PR 2b,
   the keyset-version writes (`remote keyset-versions create`, `enable`
   and `disable`; built,
   [as built](#s9b-pr-2b-the-keyset-version-writes-as-built)); PR 3, the
   instance security policy (`remote instance-security-policy get` and
   `update`, and the approve's check of the policy; built,
   [as built](#s9b-pr-3-the-instance-security-policy-commands-as-built));
   PR 4a, the egress allowlist reads (`remote egress-allowlist list` and
   `get`; built,
   [as built](#s9b-pr-4a-the-egress-allowlist-reads-as-built)); PR 4b,
   the egress allowlist writes (`remote egress-allowlist create`,
   `enable` and `disable`, and the approve's check of an entry; built,
   [as built](#s9b-pr-4b-the-egress-allowlist-writes-as-built)); PR 5,
   the operators, their credentials and the role bindings, in four: PR
   5a, their reads (`remote operators`, `remote credentials` and `remote
   operator-roles`, `list` and `get`; built,
   [as built](#s9b-pr-5a-the-operator-credential-and-role-binding-reads-as-built)),
   then the role binding writes (5b: `remote operator-roles create`,
   `enable` and `disable`, and the approve's check of a binding; built,
   [as built](#s9b-pr-5b-the-role-binding-writes-as-built)), an
   operator's disable and a credential's revoke (5c: `remote operators
   disable` and `remote credentials revoke`; built,
   [as built](#s9b-pr-5c-the-operator-and-credential-narrowings-as-built)),
   and an operator's enrolment and a credential's add (5d: `remote
   operators enroll` and `remote credentials add`; built,
   [as built](#s9b-pr-5d-enrollment-and-credential-add-as-built)).
   Every S9b family is now built: [S9b as built,
   overview](#s9b-as-built-overview).
   1a needs no write route. **Blocked** (lead, 2026-12-03) on: the
   instance-identity route being served (S4: done, on the router); the
   contract gaps listed under [Open questions](#open-questions) (item 6);
   and S7, the listener being served (done: S7b-4b, #399, serves the
   router on the admin listener). Which of its routes exist today
   and which are open: [The S9b routes today](#the-s9b-routes-today).
   **For S9b, from the review of S9a PR B** (not built in S9a; each built
   in S9b: the `Connection` token list in PR 1a, the other three in PR
   1b-a, [as built](#s9b-pr-1b-a-the-writes-as-built)):
   - "Sent" for a write begins at the first `write_tls` that returns more
     than zero for a record carrying it ([Timeouts](#timeouts), the phase
     table). S9a's read takes the conservative boundary, the hand-over to
     the TLS writer (any later failure is the read's, exit 6 either way);
     S9b must count the bytes `write_tls` returns, and hand a body over in
     turns with the flushes: `rustls` buffers at most 64 KiB, so a 64 KiB
     body and its header cannot be handed over in one call.
   - The `Connection` field is a token list: `keep-alive, close` holds
     `close`. S9a keeps the field but no command reads it yet; S9b's
     second request on a connection must parse the list, not compare the
     whole value.
   - Bytes before the request: a server that writes before the request is
     sent (an early response, a stray byte) must be checked for before
     each write's bytes are handed over, not only read after it.
   - A connect budget per address: S9a gives each address's connect the
     whole time left, so a first address that hangs takes it all; S9b
     should split the connect budget over the resolved addresses.
3. **S9c, the signer seam**, with every OS and hardware adapter
   **unsupported** in M1a unless the user decides otherwise
   ([S9c](#s9c-the-signer-seam)).

S9a and S9c can be built and tested before S4 to S7 land, against a test
acceptor; that proves nothing about the real listener (open question 9).

## Commands

```text
skyoauth-operator remote status CONN
skyoauth-operator remote operations list CONN [--tenant ID] [--after ID]
skyoauth-operator remote operations get CONN [--tenant ID] --operation ID
skyoauth-operator remote operations approve CONN [--tenant ID] --operation ID
    --request-digest B64URL --expected-revision N
skyoauth-operator remote operations cancel|reject CONN [--tenant ID]
    --operation ID
skyoauth-operator remote trust-sources list CONN --tenant ID [--after ID]
skyoauth-operator remote trust-sources get CONN --tenant ID --source ID
skyoauth-operator remote trust-sources create CONN --tenant ID --body FILE
    [--acknowledge-widening]
skyoauth-operator remote trust-sources update CONN --tenant ID --source ID
    --body FILE --expected-revision N [--acknowledge-widening]
skyoauth-operator remote trust-sources disable CONN --tenant ID --source ID
    --expected-revision N
skyoauth-operator remote keyset-versions list CONN --tenant ID --keyset ID
    [--after ID]
skyoauth-operator remote keyset-versions get CONN --tenant ID --keyset ID
    --version ID
skyoauth-operator remote keyset-versions create CONN --tenant ID --keyset ID
    --body FILE [--acknowledge-widening]
skyoauth-operator remote keyset-versions enable CONN --tenant ID --keyset ID
    --version ID --expected-revision N [--acknowledge-widening]
skyoauth-operator remote keyset-versions disable CONN --tenant ID --keyset ID
    --version ID --expected-revision N
skyoauth-operator remote instance-security-policy get CONN
skyoauth-operator remote instance-security-policy update CONN
    --widening-second-approver true|false --expected-revision N
    [--acknowledge-widening]
skyoauth-operator remote egress-allowlist list CONN [--tenant ID] [--after ID]
skyoauth-operator remote egress-allowlist get CONN --entry ID
skyoauth-operator remote egress-allowlist create CONN --purpose P
    --exact-destination URL --status S [--acknowledge-widening]
skyoauth-operator remote egress-allowlist enable CONN --entry ID
    --expected-revision N [--acknowledge-widening]
skyoauth-operator remote egress-allowlist disable CONN --entry ID
    --expected-revision N
skyoauth-operator remote operators list CONN [--after ID]
skyoauth-operator remote operators get CONN --operator ID
skyoauth-operator remote operators disable CONN --operator ID
skyoauth-operator remote operators enroll CONN --public-key FILE
    --trust-anchor-ref REF [--acknowledge-widening]
skyoauth-operator remote credentials list CONN --operator ID [--after ID]
skyoauth-operator remote credentials get CONN --operator ID --credential ID
skyoauth-operator remote credentials revoke CONN --operator ID
    --credential ID
skyoauth-operator remote credentials add CONN --operator ID
    --public-key FILE --trust-anchor-ref REF [--acknowledge-widening]
skyoauth-operator remote operator-roles list CONN [--after ID]
skyoauth-operator remote operator-roles get CONN --binding ID
skyoauth-operator remote operator-roles create CONN --operator ID
    --role ROLE [--tenant ID] [--acknowledge-widening]
skyoauth-operator remote operator-roles enable CONN --binding ID
    --expected-revision N [--acknowledge-widening]
skyoauth-operator remote operator-roles disable CONN --binding ID
    --expected-revision N

CONN is: --endpoint HOST:PORT --ca FILE --cert FILE --key FILE
    --instance-id UUID [--server-name NAME]
    [--total-wait SECONDS] [--idle-wait SECONDS] [--json] [--verbose]
    [--key-source file|pkcs11]
    with pkcs11, in place of --key: --pkcs11-module PATH
    --pkcs11-token LABEL --pkcs11-object LABEL --pkcs11-pin-file FILE
```

The first two families are fixed as above (lead ruling, 2026-12-17); a
later family follows the same pattern **(pick)**: `list`, `get`, `create`,
`update` and `disable` as its routes have them, each path value a flag of
its own. D1's rules hold: flags
only, each `--flag VALUE` (or `--flag=VALUE`, the one way to give a value
that begins with `--`, such as a request digest that does) once, no configuration file, no environment, no
default endpoint, help only where a command or a flag is expected. Every
command, `remote status` included, requires `--instance-id`.

A flag's value given in its own argument, `--flag=VALUE` (lead ruling,
2026-12-18): for every flag that takes a value, split at the first `=`,
the value kept whole (an `=` in it, a leading `--`), the argument counted
as one; refused as a value given apart is (empty, twice); a name before
the `=` that is no flag of the command is refused as before; and a value
given as the next argument still may not begin with `--`. A switch, a
flag that takes no value (`--json`, `--verbose`,
`--acknowledge-widening`, taken by the writes that can widen, and
`--dry-run`, taken by every write but the decisions: [T13.3, the
writes' dry run, as built](#t133-the-writes-dry-run-as-built)), has no
`=` form: `--json=1` is not a flag of the command (exit 2).

- **IDs are flags** (lead ruling, 2026-12-17): D1 takes no positional
  argument, so the operation and the source are `--operation ID` and
  `--source ID`, each a path value ([HTTP](#http)). `--tenant` is optional
  on `operations` (without it, the instance routes; with it, the
  tenant's) and required on `trust-sources`, whose routes exist only
  under a tenant.
- **`approve` takes no `--acknowledge-widening`** (lead ruling,
  2026-12-17): the approve body is exactly `request_digest` and
  `expected_revision` (public-api §7.1, the approve rows); only the
  request that created the operation carries the acknowledgement.
- **`disable` takes no `--body` and no `--acknowledge-widening`** (lead
  ruling, 2026-12-17): it sends exactly the short disable,
  `{"status":"disabled","expected_revision":N}` (public-api API-157),
  which any member more would make a full replace. `create` takes no
  `--expected-revision` (API-160: a create carries none). An update's, a
  disable's and a keyset version enable's or disable's
  `--expected-revision` is from 1, as a stored object starts at revision
  1 (migrations 0004 and 0007): 0 is exit 2 before any connection
  (`ExpectedRevision::is_stored`, shared with the approve's check; the
  #424 review).
- **A flag's member in the `--body` file** (lead ruling, 2026-12-17):
  `--expected-revision` and `--acknowledge-widening` are added to the
  file's object by the client ([HTTP](#http), JSON bodies); a file whose
  top-level object already names `expected_revision` (with
  `--expected-revision`) is refused, exit 2, nothing sent. A `--body`
  file of a create or an update that names `acknowledge_widening` at its
  top level is refused, exit 2, nothing sent, **whether or not
  `--acknowledge-widening` is given** (lead ruling, 2026-12-17): the body
  is forwarded verbatim and the service reads the member (the sources
  write path, `service/src/admin_http/sources.rs:321-329`), so a value in
  the file would otherwise acknowledge a widening the operator did not opt
  into; only the flag carries it, appended by the client as `true`.
- **Lists are one page per invocation** **(pick)**: the command prints the
  page and its `next` (`next: "<ID>"` or `next: null`; the member in
  `--json`), and a caller pages with `--after`. There is no `--all`.

`remote <family> get` is available for a family only once that family's
single-object `GET` exists: S9b's first PRs give `remote operations get`
and `remote trust-sources get`, and S9b PR 2a gives `remote
keyset-versions get` (and `list`; [S9b PR 2a, the keyset-version reads, as
built](#s9b-pr-2a-the-keyset-version-reads-as-built)); the operators,
credentials and role bindings have one on the admin
router (tasks §13, "S4 write router: open tasks", (f) and (l), done),
read by `remote operators`, `remote credentials` and `remote
operator-roles`, `list` and `get`, since S9b PR 5a ([S9b PR 5a, the
operator, credential and role binding reads, as
built](#s9b-pr-5a-the-operator-credential-and-role-binding-reads-as-built));
the role bindings are written by `remote operator-roles create`
(`--operator`, `--role`, `--tenant` the binding's scope), `enable` and
`disable` (`--binding`, `--expected-revision`) since S9b PR 5b ([S9b PR
5b, the role binding writes, as
built](#s9b-pr-5b-the-role-binding-writes-as-built)); an operator is
disabled by `remote operators disable` (`--operator`) and a credential
revoked by `remote credentials revoke` (`--operator`, `--credential`)
since S9b PR 5c, each body exactly `{"status":"disabled"}` ([S9b PR 5c,
the operator and credential narrowings, as
built](#s9b-pr-5c-the-operator-and-credential-narrowings-as-built)); an
operator is enrolled by `remote operators enroll` and a credential added
by `remote credentials add` (`--operator`), each with `--public-key` and
`--trust-anchor-ref`, since S9b PR 5d ([S9b PR 5d, enrollment and
credential add, as
built](#s9b-pr-5d-enrollment-and-credential-add-as-built)). The keyset versions' writes (create, enable,
disable) are `remote keyset-versions create`, `enable` and `disable`
since S9b PR 2b ([S9b PR 2b, the keyset-version writes, as
built](#s9b-pr-2b-the-keyset-version-writes-as-built)). The instance
security policy, a single row with no ID, is read by `remote
instance-security-policy get` (its `GET`, #335) and toggled by `remote
instance-security-policy update` (its `PATCH`) since S9b PR 3 ([S9b PR
3, the instance security policy commands, as
built](#s9b-pr-3-the-instance-security-policy-commands-as-built)): the
get takes no ID flag, and the update's `--widening-second-approver` is
`true` or `false` exactly. The instance egress allowlist is read by
`remote egress-allowlist list` and `get` (`--entry ID`) since S9b PR 4a
([S9b PR 4a, the egress allowlist reads, as
built](#s9b-pr-4a-the-egress-allowlist-reads-as-built)) and written by
`remote egress-allowlist create` (`--purpose`, `--exact-destination`,
`--status`), `enable` and `disable` (`--entry`, `--expected-revision`)
since S9b PR 4b ([S9b PR 4b, the egress allowlist writes, as
built](#s9b-pr-4b-the-egress-allowlist-writes-as-built)): each body is
the client's own, built from the flags, as the policy update's is. The
tenant view of the same entries, a tenant `trust_admin`'s or
`auditor`'s, is read by `remote egress-allowlist list --tenant ID` since
T11.2 ([T11.2, the tenant view of the egress allowlist, as
built](#t112-the-tenant-view-of-the-egress-allowlist-as-built)).
`remote operations reject` calls the reject route,
instance and tenant, which is in the contract (public-api §7.1) and on
the admin router ([The S9b routes today](#the-s9b-routes-today)).

### The S9b routes today

What exists on the current `main` (first written 2026-12-11, through
#333, with the instance security policy's `GET` of #335; brought current
2026-12-19, through #432; each entry names the PRs that introduced it)
for S9b's commands to call. Since then: the operations list's page budget
(#411); the listener serving the router (S7b-3, #393, and S7b-4b, #399);
and every route below has its `remote` command, S9b PR 1a to 5d (#412,
#417, #422, #424 to #432; [S9b as built,
overview](#s9b-as-built-overview)). **Built** on the admin router (`admin_router`,
`service/src/admin_http/mod.rs`, its `registered()` table and module
docs), which was **served nowhere until S7** (tasks §13 D5); the rustls
acceptor and its chain check (S6, folded into S7b) were not built either
(since S7b-4, the admin listener serves the router through them):

- **Operations** (D4 reads, S4a, #162; approve, cancel and reject, S4-1,
  #283): `GET /admin/v1/operations` and `GET /admin/v1/operations/{operation}`
  and their tenant twins under `/admin/v1/tenants/{tenant}/operations`;
  `POST .../{operation}/approve`, `.../cancel` and `.../reject`, instance
  and tenant. The single read has its public-api §7.1 rows (lead ruling,
  2026-12-17): the operation object, its `outcome` values and its errors;
  OQ-API-14 gives the digest's preimage and two vectors. The lists have
  their public-api §7.1 rows too (lead ruling, 2026-12-17; #411): the
  operations list has the trust sources list's 1 MiB page budget (and
  `limit`, default 100, clamped to 1 to 500) and its `next` only when an
  operation follows, so a full page with nothing behind it has `next`
  `null`, as for the trust sources and the keyset versions. A page may
  end early, on the server's size estimate or on its written size, with
  `next` the signal to continue; a page of one operation is listed alone
  whatever its size (`service/src/admin_http/operations.rs`, the list
  handler).
- **The instance security policy** (S4-1, #283; the read, S4 open tasks
  (a) and (b), #335): the `PATCH` of `/admin/v1/instance-security-policy` (the
  widening toggle) and its `GET`, for an instance `security_admin`, which
  answers the policy object the `PATCH` and the approve of a toggle
  answer (six members, the audit sink's digest and validation time
  included), whose `revision` the `PATCH` echoes; see the public-api row
  of `/admin/v1/instance-security-policy`. Both are `remote
  instance-security-policy get` and `update` since S9b PR 3.
- **Keyset versions** (S4-3, #288; the read, #317, bounded per page by
  #330 and #333):
  `POST` and `GET /admin/v1/tenants/{tenant}/keysets/{keyset}/versions`
  (create; the versions read, in pages) and
  `PATCH .../versions/{version}` (enable or disable). The single version
  read, `GET .../versions/{version}` (tasks §13, "S4 write router: open
  tasks", (l)), answers the object the page lists. Both reads are
  `remote keyset-versions list` and `get` since S9b PR 2a.
- **Trust sources** (S4-2, #322): `POST /admin/v1/tenants/{tenant}/trust-sources`
  and `PATCH /admin/v1/tenants/{tenant}/trust-sources/{source}`, the
  `PATCH` also taking the disable-only body
  `{"status":"disabled","expected_revision":n}`, the exception to API-157
  (S4 open task (j), #325). The reads (#331): `GET` of both paths (the
  list in pages, and one source), for the tenant's `trust_admin`; see the
  public-api trust-sources rows and tasks §13, "S4 write router: open
  tasks", (f) precondition (1).
- **Operators and role bindings** (S5d, #313; the gated writes' pending
  operations, S5c, #305): `GET` and `POST /admin/v1/operators`;
  `PATCH /admin/v1/operators/{admin}` (disable only); `GET` and `POST
  /admin/v1/operators/{admin}/credentials` (list, add);
  `PATCH .../credentials/{credential}` (revoke); `GET` and `POST
  /admin/v1/operator-roles`; `PATCH /admin/v1/operator-roles/{binding}`
  (enable or disable). The single-object `GET`s (tasks §13, "S4 write
  router: open tasks", (l)): `GET /admin/v1/operators/{admin}`,
  `GET .../credentials/{credential}` and
  `GET /admin/v1/operator-roles/{binding}`, each the object the row's
  writes answer. Every one is an instance `security_admin`'s. The six
  `GET`s are `remote operators`, `remote credentials` and `remote
  operator-roles`, `list` and `get`, since S9b PR 5a; the role bindings'
  `POST` and `PATCH` are `remote operator-roles create`, `enable` and
  `disable` since S9b PR 5b; the operator's disable and the credential's
  revoke `PATCH`es are `remote operators disable` and `remote credentials
  revoke` since S9b PR 5c; the enrolment and the credential add (the two
  `POST`s) are `remote operators enroll` and `remote credentials add`
  since S9b PR 5d.
- **The egress allowlist** (the instance's, `EGRESS_READ_ROUTES` and the
  writes of `service/src/admin_http/egress.rs`): `GET` and `POST
  /admin/v1/egress-allowlist` (the page of entries; a create) and `GET`
  and `PATCH /admin/v1/egress-allowlist/{entry}` (one entry; an enable or
  a disable), for an instance `security_admin`. The reads are `remote
  egress-allowlist list` and `get` since S9b PR 4a; the writes are
  `remote egress-allowlist create`, `enable` and `disable` since S9b PR
  4b. The tenant view (`TENANT_EGRESS_READ_ROUTES`): `GET
  /admin/v1/tenants/{tenant}/egress-allowlist` (the page of every entry
  without its `revision`), for the tenant's `trust_admin` or `auditor`,
  is `remote egress-allowlist list --tenant ID` since T11.2.
- **Instance identity** (OQ-API-16; tasks §13, "Instance identity
  read"): `GET /admin/v1/instance-identity`, exactly
  `{"instance_id":"<UUIDv7>"}`, for every authenticated operator (any
  enabled role binding, instance or on an enabled tenant); every S9b
  command needs it (open question 6).

**Open** (tasks §13, "S4 write router: open tasks"):

- S7, the listener that serves the router: S7b, its rustls acceptor and
  chain check (S6 folded in) and the wiring. **Done** since this list was
  written: S7b-3 (#393) and S7b-4b (#399, the listener served from
  `main`).
- The tenant, workload and resource server routes of public-api §7.1
  (`/admin/v1/tenants`, the tenant's principals, services, bindings and
  grants, the resource servers): served since S10a
  ([workload admin routes](workload-admin-routes.md)). The keysets' own
  routes (`/admin/v1/tenants/{tenant}/keysets` and its `{keyset}`,
  identity-registry IR-052) are served, and `remote keysets list`, `get`,
  `create` and `update` send them. The instance egress allowlist routes (`/admin/v1/egress-allowlist`
  and its `{entry}`) are served, and since T11.2 so is the tenant view
  of the entries (`/admin/v1/tenants/{tenant}/egress-allowlist`), which
  `remote egress-allowlist list --tenant` sends. The issuer key routes
  (`/admin/v1/issuer-keys` and its `{kid}`, WP5 of the
  [M2 decision record](m2-decision-record.md)) are served, and `remote
  issuer-keys list`, `get`, `enroll`, `promote`, `retire` and `disable`
  send them; none of their writes is gated.

## Design

### TLS stack and the new dependency

**(pick, lead-recommended) `rustls` directly, synchronous.** The operator
has no async runtime (its local transport is a blocking `std` socket with a
bounded wait). `rustls::ClientConnection` over a `std::net::TcpStream`
needs no `tokio` and no `tokio-rustls`. The change to `operator/Cargo.toml`
is exactly this line:

```toml
rustls = { version = "0.23.46", default-features = false, features = ["aws-lc-rs", "std"] }
```

Without `tls12` (S9a PR B): the line first proposed carried it, but the
client is TLS 1.3 only (ruled below, [TLS configuration](#tls-configuration))
and the operator builds without it, with the same one-edge lock change.
Dropping it narrows the pinned line under that TLS-1.3-only ruling: the
operator can no longer even build a TLS 1.2 handshake, which the ruling
forbids anyway, and nothing the ruling allows is lost (not a silent gap).
`tls12` stays on in a `--workspace` build all the same, through the
service's lines.

The provider is `aws-lc-rs`, not the `ring` of the line approved on
2026-12-04: the owner's ruling 1 (2026-12-11, "Option A, one crypto
provider") moved every TLS surface to `aws-lc-rs`, and
[the aws-lc-rs plan](aws-lc-rs-migration-plan.md) (section 5; D1 and D3,
decided by the lead) has S9a land with this line, after its PR 1, so S9a
never ships `ring`. Still without `logging` and without
`prefer-post-quantum`.

- **Lock file:** one edge line, ` "rustls",` in the `skyoauth-operator`
  entry's `dependencies`, and no new locked package (`rustls` 0.23.46,
  `aws-lc-rs` and `aws-lc-sys` are locked already, for the service's
  `tokio-rustls` and `sqlx`, since the plan's PR 1).
- **Closure growth** of `skyoauth-operator`, normal and build edges, from
  the plan's scratch copy (offline `cargo tree`, the plan's PR 1 and this
  line). **On x86_64 Linux:** 16 packages, `rustls`, `rustls-pki-types`,
  `rustls-webpki`, `aws-lc-rs`, `aws-lc-sys`, `untrusted` 0.9.0,
  `once_cell`, `libc`, and build-time `cc`, `cmake`, `dunce`,
  `find-msvc-tools`, `fs_extra`, `jobserver`, `pkg-config` and `shlex`
  (for AWS-LC's C and assembly). **Over every target:** those less `libc`
  (already in the all-target closure) plus `getrandom` 0.4.3 and `r-efi`
  (through `jobserver`), 17, and none of `ring`'s ten Windows crates. No
  `webpki-roots`. (With `ring`, the count was 11 on x86_64 Linux.)
- **Features:** `std` is already enabled on the locked `rustls` by the
  service's `tokio-rustls` (`cargo tree -e features`), so a `--workspace`
  build's features do not change except that the service's direct `rustls`
  line turns on `prefer-post-quantum` (the database client's key exchange
  order), which a `--workspace` build then also gives the operator; a build
  of the operator alone gets exactly `aws-lc-rs` and `std` (no `tls12`, no
  `logging`, no `prefer-post-quantum`, no `ring`; checked in S9a PR B with
  `cargo tree -p skyoauth-operator -e features`). It also turns on `zeroize`'s `alloc`
  feature in that build (through `rustls-pki-types`, and `aws-lc-rs`
  depends on `zeroize` with its defaults), so the operator manifest's
  comment that its `zeroize` is "Without `alloc`" must be amended with the
  edge.
- **Pin test**, as the service pins `tokio-rustls`
  (`service/tests/ungated_writes_private.rs`,
  `the_tls_acceptor_dependency_is_pinned_in_the_service_manifest_only`):
  the operator's manifest has exactly the line above as its only `rustls`
  line and no `tokio-rustls`, `tokio`, `hyper` or `ureq` line; the lock
  file has one `name = "rustls"` package and the `skyoauth-operator` entry
  lists `"rustls"` and not `"tokio-rustls"`. The service's own pin test
  keeps passing (the operator still has no `tokio-rustls` line). Built in
  S9a PR B as the `operator` target's
  `remote::the_tls_dependency_is_pinned_in_the_operator_manifest`
  (`operator/tests/remote/mod.rs`), which also pins the operator's lock
  entry to its five edges.
- **User decision** (lead, 2026-12-03): a new direct dependency edge of
  `operator/` widens the workstation client's trust surface (then `ring`'s
  C and assembly, a TLS stack, the PEM decoder), so it goes to the user.
  The lead recommended approval: ADR-013 item 6 allows it (`rustls` is not
  a server, database or native-OAuth dependency), it adds no locked
  package, and it is the stack the service's listener uses. **Decided**
  (the user, 2026-12-04, relayed by the lead): approved for S9a, with the
  `ring` line and an 11-package closure. The provider change to
  `aws-lc-rs` (a C library, AWS-LC, and the 16-package closure above) is
  covered by the owner's ruling 1 (the plan's D1, decided by the lead,
  provisional) and is shown to the user with the plan's PR 1 before merge.
- Whether `aws-lc-rs` builds on the operator's legs is checked in S9a: on
  Linux only for the first release (macOS and Windows deferred, Who
  decided what); macOS and Windows with the needs of
  [the aws-lc-rs plan](aws-lc-rs-migration-plan.md), 3(c), when that
  support returns. The CI's Windows-target check and lint step of the
  operator job (cross-compiles, links nothing) then needs a C toolchain
  for the Windows target, or must be dropped or adjusted (its REVISIT
  note).

### TLS configuration

(lead, 2026-12-03, item 4)

- The `aws-lc-rs` provider (`rustls::crypto::aws_lc_rs::default_provider()`)
  and TLS 1.3 only, as the service's admin listener. Against the `ring`
  provider the client also offers the hybrid post-quantum group
  X25519MLKEM768 and verifies P-521 server signatures; S7's listener
  decides which groups are available, and the client's own order decides
  which of them is used (a `rustls` server takes the first group in the
  client's order that it supports; [the S7 note](s7-admin-listener.md),
  7.1 item 3 and O13). Whether the operator offers X25519MLKEM768 first,
  as the audit sink's client does since the plan's PR 1, or last (the
  provider's own order), is S9a's to settle. Since ruled: the admin
  listener S7b builds is TLS 1.3 only (lead, 2026-12-12; [the S7
  note](s7-admin-listener.md), 2(e) item 13), so a handshake with it will
  be TLS 1.3; the provider follows the [aws-lc-rs
  plan](aws-lc-rs-migration-plan.md).
  **Ruled (lead, 2026-12-12):** the remote operator client is TLS 1.3 only
  as well, since it talks only to our listener, which is TLS 1.3 only: its
  `rustls` client configuration sets the protocol versions to TLS 1.3
  alone (no TLS 1.2, no downgrade). The S9a client PR enforces it and
  tests that a TLS 1.2-only server is refused.
- **Trust:** only the CA file the operator names (`--ca`): no system roots,
  no `webpki-roots`, no `rustls-pemfile` (PEM through
  `rustls::pki_types::pem`). `--server-name` defaults to the endpoint
  host. The chain anchor is the credential's `trust_anchor_ref`; the client
  does not interpret it, the server compares it (D5).
- `resumption = Resumption::disabled()`: no resumption: no PSK, no ticket
  (a random legacy session ID only, as TLS 1.3's middlebox compatibility
  sends), so each connection is a full handshake with a full certificate
  check.
- `enable_early_data = false` (rustls's default, set explicitly and pinned
  by a test): no request byte travels as 0-RTT data.
- ALPN offers `http/1.1` only. After the handshake the negotiated protocol
  must be exactly `http/1.1`; any other selection, and none, is refused
  before a request byte is sent (exit 6). S7's listener must therefore
  select `http/1.1` (open question 6).
- **Handshake first:** the client drives the handshake to completion, then
  runs its checks, and only then hands request bytes to the TLS writer:
  ALPN as above; the server asked for a client certificate (the client's
  certificate resolver records that it was asked; a handshake without a
  certificate request is a failure for a credentialed command, **(pick)**);
  the request offered a signature scheme the client's key can sign with
  (S9a PR B: the resolver asks the key's `choose_scheme`; with none,
  `rustls` would send an empty certificate, and a listener whose client
  authentication is optional could answer without the credential, so the
  resolver gives nothing and the client sends no request, exit 6);
  the server's end-entity certificate is recorded (DER) for the
  same-certificate check below (deferred to S9b: S9a's one command makes
  one connection, so PR B records nothing). A failure of any check is
  exit 6.
- **A fatal TLS alert** received before any response byte: in TLS 1.3 the
  server checks the client certificate after the client's last handshake
  flight, so a refusal of the client certificate arrives as an alert after
  the client considers the handshake complete. Such an alert is "not
  processed" (exit 6) only because the instance read is sent first on the
  same connection: an alert that ends the instance read means no write
  byte was sent. After the instance read was answered, the server has
  accepted the certificate, and any alert or close once the write was sent
  is exit 5.

### Client credential and key loading

(lead, 2026-12-03, item 11)

`--cert` is a PEM chain (`CERTIFICATE` sections only, at most 8, the file
at most 64 KiB, **(pick)**). `--key` is a PKCS#8 PEM private key file,
loaded as follows, every step before any connection:

1. The file, checked as D1 checks the seed file: a regular file, not a
   symbolic link (`symlink_metadata`, then the opened file compared by
   device and inode on Unix); on Unix owned by the effective user and of
   mode **0600 exactly** (no other permission bit, no special bit), the
   effective user read as D1 reads it. A failure is exit 3, as for the seed
   file. (This replaces the earlier draft's "readable by group or others",
   which contradicted 0600 exactly.)
2. Read into a fixed buffer wiped on drop (`Zeroizing`), with a size cap of
   4 KiB **(pick)**: an Ed25519 key's PEM is about 120 bytes, a P-256
   key's about 240. Larger is exit 3.
3. Exactly one PEM section, `-----BEGIN PRIVATE KEY-----` (PKCS#8), and no
   other text: the client counts the `-----BEGIN ` lines itself, because
   `rustls::pki_types::pem` skips sections it does not know; a second
   section, an `RSA PRIVATE KEY`, `EC PRIVATE KEY` or `ENCRYPTED PRIVATE
   KEY` section, or text outside the section is refused (exit 1). Decoded
   from the client's buffer with the slice parser, **never**
   `from_pem_file` (its reader buffers the file where the client cannot
   wipe it). A PEM decoding error is mapped to fixed text and never
   formatted: `pki_types::pem::Error` can hold a line of the input, the
   key's base64 included.
4. The algorithm (lead, 2026-12-03, N1): the key is loaded with
   `rustls::crypto::aws_lc_rs::sign::any_eddsa_type`, else `any_ecdsa_type`
   (never `any_supported_type`, which tries RSA first), and its public key
   (`SigningKey::public_key()`; `None` is refused) must equal, byte for
   byte, one of the two accepted forms of tasks §13, "Canonical public
   identity": Ed25519, the 12 bytes `302a300506032b6570032100` then the
   32-byte key (44 bytes in all); or P-256, the 26 bytes
   `3059301306072a8648ce3d020106082a8648ce3d030107034200` then a 65-byte
   point whose first byte is `04` (91 bytes in all). Any other key is
   refused (exit 1); `any_ecdsa_type` also loads a P-384 or P-521 key,
   which only this comparison refuses (a P-521 case joins the P-384 case;
   its fixture material comes from the TLS fixture generator, TEST). The operator's `public_identity_of_spki` is not
   enough here: it checks the size and computes the hash, not the
   algorithm.
5. `CertifiedKey::keys_match()`: the end-entity certificate's public key
   must be the key's; a mismatch is refused (exit 1).
6. The owned `PrivateKeyDer` is wiped explicitly (`Zeroize`; it has no
   wipe on drop) once `aws-lc-rs` has parsed it.

The two key forms of step 4 are the operator credential's, which signs
the handshake; the recovery key is D1's and no `remote` command uses it.
For the signature algorithms beyond this proposal, pointers only (they
change nothing it decides for the alpha):
[the recovery-key signature format note](recovery-key-signature-format.md)
(the recovery key's move to a hybrid ML-DSA-87 + ECDSA P-384 pair, a
release gate, T13.11, with Ed25519 kept for the alpha) and
[the crypto-agility spike](crypto-agility.md) (disallowing an algorithm,
an operator credential's included, without recompiling).

**Residuals**, documented in the help and the module docs: `aws-lc-rs`'s
key pair and rustls's `SigningKey` are not wiped by the client (whether
AWS-LC clears the key's memory when it frees the key is to verify; until
then no text may claim it);
`PrivateKeyDer` is wiped only where the client holds an owned copy, not in
copies made inside rustls; the PEM parser's internal base64 buffer
(`SliceIter`'s `b64_buf`, the key's base64 text) is not wiped; on macOS
(deferred with macOS and Windows support, kept for when it returns) an
access control list can let other users read the key file whatever its
mode shows (as for the seed file: `ls -le`, `chmod -N`); copies the system
makes (page cache, swap, a core dump or hibernation image: disable core
dumps, use encrypted or no swap); the client checks no CRL and no OCSP for
the server's certificate (the service's chain check is D5's); and a
process killed before the wipes run. The key never comes from the command
line, the environment or standard input.

Any key source other than the file (PKCS#11, macOS Keychain, Windows CNG)
is S9c; the PKCS#11 key source is built
([its proposal](operator-cli-pkcs11.md)), and the macOS Keychain and
Windows CNG are deferred with macOS and Windows support
([S9c](#s9c-the-signer-seam)).

### Instance binding

**The read** (lead, 2026-12-03, item 1). The instance security policy read
is instance `security_admin` only, so a tenant-only operator would get 403,
and no contract defined an `instance_id` body. This revision adds, on the
lead's ruling, an instance-identity read callable by every authenticated
operator, in [public-api §7.1](../contracts/public-api.md#71-endpoints) and
the [tasks §2 endpoint matrix](../skyoauth-tasks.md#endpoint-matrix):

| Method | Path | Who | Response |
| ------ | ---- | --- | -------- |
| `GET` | `/admin/v1/instance-identity` | a usable credential with any enabled role binding, instance or tenant; a binding on a disabled tenant does not count (API-002 still checks a role) | exactly `{"instance_id":"<UUIDv7>"}` (identity-registry IR-057), `no-store`; changes no row |

The contract records it as public-api OQ-API-16 (Decided, lead decision,
2026-12-03), with a line in tasks §13 and the tasks matrix's tenant row
amended (tenant roles call no instance path but this one). S9b is blocked
until S4 serves it (open question 6).

**First use** (lead, 2026-12-03). The expected `instance_id` comes from the
operator's bootstrap records: D2's `bootstrap` prints it and tells the
operator to keep it ([D2, `bootstrap`](operator-cli-online.md#bootstrap)).
An operator enrolled later gets it from the enrolling `security_admin`'s
records **(pick)**. It is never learnt by trust on first use: `remote
status` requires `--instance-id` like every other command, and does not
offer the value it read as the one to use.

**One connection** (lead, 2026-12-03, item 2). Every connection a command
opens sends the instance-identity read first. A connection that carries a
write sends, on the **same** connection, exactly one more request: the
write, with `Connection: close`. The requests of a connection are
sequential, never pipelined: no byte of the next request is handed to the
TLS writer before the previous response has been read in full and parsed,
and no byte of the write before the `instance_id` was compared, byte for
byte, with `--instance-id`. A mismatch is a refusal, and the write is
never sent: exit 1. A command that needs a second connection (`approve`,
`cancel` and `reject`, below, whose first connection carries the instance
read and the operation read)
repeats the instance read on it and requires the server's end-entity
certificate to be byte-equal to the one recorded on the first; a
different certificate is exit 6 before any byte of the write is sent.
Resumption is off, so each connection shows its certificate in full.

**What it protects** (the earlier claim "a request cannot reach the wrong
installation" is withdrawn). It stops a misdirected write: an endpoint
that names another installation under the same CA (a reused hostname, a
stale name, an operator's slip), and a change of routing between the check
and the write, since both travel on one TLS connection to one peer. It
does not stop a server that holds a certificate the CA issued and answers
with another installation's `instance_id`: the `instance_id` is not secret,
so the CA and the server's key remain what authenticates the installation.

### HTTP

**(pick, kept) a hand-written minimal HTTP/1.1 client**, no `hyper`,
`ureq` or `reqwest`: it speaks only to the admin API, whose routes are
JSON of fixed shapes, and rejecting every surprise is the safe default for
a credentialed client. A real HTTP crate is the alternative, a new crate
and the user's call (open question 5).

**Requests** (lead, 2026-12-03, item 12):

- Request line `METHOD SP path[?query] SP HTTP/1.1`, then `Host` (the
  server name and port), `Accept: application/json`, on a body
  `Content-Type: application/json` and `Content-Length`, and
  `Connection: close` on the last request of the connection only. No
  `Expect`, no `Transfer-Encoding`, no `Accept-Encoding`, no cookie, no
  proxy, no redirect.
- **Path values** (`{tenant}`, `{id}`, `{operation}` and the like, and the
  `after` cursor) pass an allowlist, not an ID grammar (lead, 2026-12-03,
  N2; identity-registry IR-023 and IR-024: clients must not parse IDs or
  rely on a prefix or a length): 1 to 128 bytes, each of `0-9`, `a-z`, `_`
  or `-`. So no `.`, `/`, `%`, `?`, `#`, CR or LF can reach the request
  line, and the value needs no percent-encoding. Anything else is a usage
  error (exit 2) and nothing is built; whether a value that passes names
  anything is the server's to say (400 `invalid_request` or 404
  `not_found`). `--instance-id` must be a lowercase hyphenated UUID
  (IR-057), exit 2 otherwise; it is compared byte for byte, never parsed
  further.
- **Arguments** are read with `std::env::args_os`; a non-UTF-8 argument is
  exit 2 (never a panic, which `std::env::args` would give).
- **JSON bodies** are encoded by the client's codec (below): fixed member
  order, no whitespace, strings escaped as the service's JSON writer
  escapes them (`\"`, `\\`, the five short control escapes, `\u` and four
  lowercase digits for another control character, everything else as
  UTF-8), as D2's `wire.rs` does. `--body FILE` is read as D1 reads an
  artifact (a regular file, size checked first, at most its route's cap:
  64 KiB, 65,536 bytes, the server's write bound, API-157, for a trust
  source write; 128 KiB, 131,072 bytes, the route's own
  `KEYSET_UPLOAD_BODY_LIMIT`, for a keyset version create, open question
  11). **Syntax only** (lead
  ruling, 2026-12-17; public-api API-157: the members of a write's row
  are its whole schema, and the server's 400 is its check): the client
  checks the file for UTF-8 without a byte order mark, exactly one
  top-level object, no duplicate member name at any depth (compared after
  unescaping), no NUL in a string or a member name, a depth cap of 128
  (was 32; the lead's ruling of 2026-12-19, how each side counts in
  [S9b PR 1b-b, as built](#s9b-pr-1b-b-the-trust-source-writes-as-built))
  and no byte after the value (refused: exit 1, the message naming the kind
  of fault, never a member, a value, an offset or the path), and never
  checks member names or types: a member the schema refuses costs one
  round trip, 400 `invalid_request`, exit 1. The file's bytes are sent
  verbatim, never re-encoded. A flag's member is appended to them as text:
  trailing whitespace and the final `}` removed, then
  `,"expected_revision":N` and `,"acknowledge_widening":true` as their
  flags give them (without the comma after a `{` that opens an empty
  object), then `}`; a file that already names that member is exit 2
  ([Commands](#commands)), and the result is checked against the route's
  cap again, on the raw bytes sent (exit 3 over it). The enable and
  disable `PATCH` of a keyset version (64 KiB) take no `--body`: the
  client builds their body, at most 89 bytes.
- **Lists** send no `limit` (lead ruling, 2026-12-17): the server's
  default page, `after` when `--after` is given, one page per invocation
  ([Commands](#commands)), under the 1 MiB list cap below. A short page
  is not the last: only `next` `null` ends a list. For the operations and
  the trust sources an empty page with a `next` is followed like any
  other; for the keyset versions and the egress allowlist, whose `next` is
  the page's last `id`, an empty page with a `next` is refused (exit 6;
  [S9b PR 2a](#s9b-pr-2a-the-keyset-version-reads-as-built) and [S9b PR
  4a](#s9b-pr-4a-the-egress-allowlist-reads-as-built)). For the trust sources, the keyset
  versions and the operations ([The S9b routes
  today](#the-s9b-routes-today)) the server bounds a page at 1 MiB of
  body, except a page of one element, listed alone whatever its size,
  which the client's cap refuses when it is over 1 MiB (exit 6, "page
  over the client cap").

**Responses: the grammar** (lead, 2026-12-03, item 9). Anything else is
malformed: exit 5 after a write was sent, exit 6 after a read.

- **Status line:** `HTTP/1.1 SP 3DIGIT SP reason CRLF`, the reason
  printable ASCII, SP or HTAB; the whole line at most 256 bytes (the
  status-line cap; the earlier draft's "request-line cap" was wrong).
  `HTTP/1.0` and every other version are refused. A 1xx status (`100`
  included; the client sends no `Expect`), every 3xx (`304` included) and
  `204` are refused: every admin response has a body (public-api §7.1,
  the paragraph before the rows: no admin route answers 204 or 304).
- **Header fields:** `name ":" OWS value OWS CRLF`; the name a token,
  compared case-insensitively; the value visible ASCII, SP and HTAB. No
  obs-fold (a line that begins with SP or HTAB is refused), no bare LF, no
  NUL. At most 32 fields, each line at most 1024 bytes, the header block
  at most 8 KiB **(pick)**. The block ends with an empty line (CRLF).
- **Required:** `Content-Length` exactly once, ASCII digits only (no sign,
  no list, no whitespace inside), at most the route's cap; `Content-Type`
  exactly once, `application/json` with no parameter (compared
  case-insensitively).
- **Refused:** any `Transfer-Encoding`, any `Content-Encoding`, a second
  `Content-Type` or `Content-Length`, and `Connection: close` on the
  response to any request that is not the connection's last: the instance
  read of a write command (on the second connection of `approve`,
  `cancel` and `reject` too), and the instance read on their first
  connection (a request meant to follow on the same connection could
  not: exit 6, and the write is never sent). The operation read is the
  first connection's last request, sent with `Connection: close`, so its
  response may close the connection (lead, 2026-12-17, amending the
  earlier text, which listed it here).
- **Kept: `Retry-After`** (lead, 2026-12-12; review of PR #362). Every
  `Retry-After` field is kept, its name compared case-insensitively, its
  value as the field grammar above gives it (the OWS around it removed,
  nothing else). It decides one case only, a complete write response
  503 `{"error":"auth_unavailable"}`: exactly one `Retry-After` field
  whose value is exactly the one byte `1` is "not applied, retry later",
  exit 1; a missing field, two or more fields (even both `1`), or any
  other value (`0`, `2`, `01`, `1.0`, `+1`, `1 1`, `1,1`, an HTTP-date,
  an empty value, any non-digit) is an unknown outcome, exit 5 and
  [Reconcile first](#reconcile-first). On every other response it does
  not change the exit code: a read's 503 is exit 1 whatever its
  `Retry-After` (every catalogue error after a read is 1), and a write's
  500 is exit 5 with or without one. Other fields are ignored.
- **Body:** exactly `Content-Length` bytes. After a response that is not
  the connection's last, no further plaintext may be buffered before the
  next request is sent. After the last response's body (lead, 2026-12-03,
  N12), the client looks only at bytes it has already received: any such
  byte after the body is malformed; it does **not** wait for the end of the
  stream or a TLS `close_notify`, so a peer that keeps the connection open
  after a complete response is not a failure; `Content-Length` already
  delimited the body. An end of stream before the header block or the body
  is complete is an incomplete response.
- **Caps per route** (pick; the 1 MiB caps ruled by the lead,
  2026-12-17): the instance-identity read 1 KiB; an error body 256 bytes
  (the longest catalogue body is under 50); a single object read (an
  operation's included), a write's 2xx body (the approve's, the cancel's
  and the reject's included) and a list page, of every list, 1 MiB. Not
  64 KiB for a single object or a write's answer: a source written from a
  64 KiB body can read back longer (its numbers, public-api §7.1, the
  trust sources row), and an operation's `plan` is a JSON string of the
  plan, whose escapes can double it. A body over its cap is a failure of
  its phase: after a read exit 6, after a write by the first `write_tls`
  rule ([Timeouts](#timeouts), the phase table), so exit 5 once the write
  was sent. The operations list's server budget is the same 1 MiB
  ([Lists](#http), above).
- **What the server guarantees** (lead, 2026-12-03; in the contract since
  2026-12-17, public-api §7.1, the paragraph before the rows): every
  admin response to a `GET`, `POST` or `PATCH` carries `Content-Length`
  (no chunked framing), exactly one `Content-Type`, `application/json`
  with no parameter, no `Content-Encoding`, and no admin route answers
  204 or 304; HTTP/1.1 only (API-162; ALPN `http/1.1`, no `h2`). Not in
  the contract: a connection kept open after a response to a request
  without `Connection: close`, which the client needs for its second
  request on a connection (open question 6).

**JSON: an exact-shape codec** (lead, 2026-12-03, item 10). A hand-written
encoder and parser per route shape, like D2's `operator/src/local/wire.rs`:
the members of the route's success in the service's order, or the single
`error` member; no whitespace, only the escapes the service's writer uses,
integers in their shortest form. It is pinned by golden fixtures shared
with the service, in a new `tests/conformance/fixtures/_wire/` catalogue
**(pick: `admin_http.v1.json`)**, read by the `operator` target and by a
harness module of the `pg` target, as `_wire/local_transport.v1.json` is.
**Order** (lead, 2026-12-03, N6): the router did not serve the
instance-identity route when this was decided (it does now, S4), so S9a
pins hand-made bodies (the
instance-identity body, the catalogue's refusal bodies) and their request
bytes, and S4's harness must then make the real router's bytes match the
committed fixture; nothing in S9a is captured from a router. (The fixture
and its harness are the test work of S9a and S4, not of this PR.)
As built: the `_wire/admin_http.v1.json` fixture is not built; the byte
match of the real router against a wire fixture is conditional on a
committed fixture and stays open until then (lead ruling, 2026-12-18). The
bodies the operator and the service share are
`operator/tests/fixtures/admin_bodies.v1.json`, which a service test checks
byte for byte.
A refusal body must be exactly `{"error":"<code>"}` with a code of
[`_wire/errors.v1.json`](../../tests/conformance/fixtures/_wire/errors.v1.json)
and that code's one status. A 2xx body with an unknown member, a missing
member or another shape is malformed: after a write, exit 5 (the write may
have committed; the client cannot say what), after a read exit 6.

### Timeouts

(lead, 2026-12-03, item 8) **(pick: names and defaults as D2's)**
`--total-wait SECONDS` and `--idle-wait SECONDS`, whole seconds over zero
(now bounded per class: **Range**, below), defaults 100 and 10. **The
defaults are placeholders until S7** (lead, 2026-12-03, N12): D2's
defaults fit the local transport's limits, and the listener's own
deadlines are not defined yet; S7 fixes them.
**S7's numbers** (ruled (lead, 2026-12-12): S7 fixes them, and both waits
must exceed the server's request deadline; the numbers are proposed in
[the S7 listener note](s7-admin-listener.md), not yet decided): the
listener's deadline is the pool's acquire timeout plus the statement
bound plus 10 s, 50 s with the defaults, at most 610 s, for a read; S7a-4
made it a deadline per route class, so the defaults are now the class
idle waits and the derived total wait below (the single 60 s idle wait
and 180 s total wait first proposed here are superseded). A deployment
that raises the listener's bounds raises both.

**Idle wait per command class** (lead, 2026-12-12; supersedes the single
60 s above): the remote client must never use an idle wait below the
request deadline of the command's class. The server documents the
deadline per class ([the S7 listener note](s7-admin-listener.md), 2(b)):
a read 50 s, every other write 90 s (two pool phases since the listener
checks the credential in its own transaction before it reads the body,
1210 s at the maximum bounds), a keyset version create 90 s, an approve
130 s, at the default bounds. So
`--idle-wait` is derived per command class from that table plus a 10 s
margin: reads 60 s, the other writes (cancel, reject, updates, the other
creates) 100 s, keyset version create 100 s, approve 140 s (the longest
class a command's phases reach decides it). A deployment that raises the
listener's bounds raises them in step. **Range** (S9a PR B, from the
two rulings above): a command's `--total-wait` and `--idle-wait` are each
at least its class's request deadline plus 1 s (51 s for a read, the only
class S9a has) and at most 1,000,000,000 s (the client's own cap: this
note sets none; it keeps every deadline a point the clock can add); a
wait outside is "a wait out of range", exit 2 before any file is read
([Exit codes](#exit-codes)). No short-wait exception is kept. A 503
answered at the deadline is, for a write, a **final unknown outcome** (no
`Retry-After`): the client never retries it automatically and reports
exit 5; for a read it is retryable (`Retry-After: 1`). The server tells
the two kinds of write
503 apart (API-162; [the S7 listener note](s7-admin-listener.md), 7.3):
a write 503 **with** `Retry-After: 1` means nothing was applied (a
serialization failure or deadlock, a lock or statement bound, the
validation pool busy, an unreadable signature algorithm policy, the
listener's full in-flight cap: each rolled back or never started); a
write 503 **without** `Retry-After` is an unknown outcome (past the
class's deadline, a `COMMIT` that failed without an answer, an
unavailable store). **Ruled (lead, 2026-12-12):** the former exits 1,
"not applied, retry later"; the latter exits 5 and reconcile first.
"With" means exactly one `Retry-After` field of value `1`; a duplicate
or any other value counts as without ([HTTP](#http), "Kept:
`Retry-After`"). Neither is replayed automatically: one write per
invocation, and a later run is the operator's.

**The listener's caps, as the client meets them** ([the S7 listener
note](s7-admin-listener.md), 7.3; S7b-1): a handshake over the listener's
per-source cap (4 handshakes in flight from one source address) or its
handshake sub-budget is closed at once, no byte sent (exit 6, nothing
changed); a request over its in-flight cap gets the 503 with
`Retry-After: 1` above (exit 1), with `Connection: close` when its body
was over 8 KiB or chunked; a body the client does not finish sending
within the listener's body read timeout (10 s by default) gets 400
`invalid_request` and the connection closes. Caveat: behind SNAT or an L4
balancer without PROXY protocol every client is one source, and the
per-source cap acts as a global cap of 4.

**An answer before the body is sent** (lead ruling, 2026-12-17): the
in-flight cap's 503 and the body read timeout's 400 are answered before
the listener has read the whole body, and the connection then closes
(public-api API-162), so a later `write_tls` of the client can fail with
a reset or a broken pipe. After bytes of the write were sent (the phase
table below) and such a socket error, the client first reads, within the
same waits, any complete answer that arrives, and only then decides: a
complete answer exits as any complete answer to a write (the 503 with
exactly one `Retry-After: 1`, "not applied, retry later", and the 400 are
1); only when no complete answer can be parsed is it exit 5. Never 6:
bytes of the write were sent. The same holds for the answers of the
credential check of a write with a body, which the listener runs before
it reads the body (#604): its 401 and its 503.

**Total wait, derived** (lead ruling, 2026-12-12): `--total-wait`
defaults to 300 s, derived from the same class table for the longest
command, an approve, whose phases are two connections (resolve, connect,
handshake each), the instance read and the operation read on the first,
the instance read and then the approve on the second:

| Part of the approve command | Budget | From |
| --- | --- | --- |
| the preliminary reads and handshakes (instance read, operation read, instance read; the two handshakes) | 60 s | the read class's idle wait (D 50 s + 10 s) |
| the approve | 140 s | the approve class's idle wait (D 130 s + 10 s) |
| margin for the two connections' resolution, connects and handshakes (the listener's handshake timeout is 10 s each) and slow preliminary reads | 100 s | |
| total | 300 s | |

So every other command, whose write's class is shorter (a write 100 s, a
keyset version create 100 s), fits the same default. A deployment that
raises the listener's bounds raises the total wait with the class waits.

**No write the client cannot wait out** (lead ruling, 2026-12-12): before
it hands the first byte of any write to the socket, the client checks
that the time left of `--total-wait` is at least the idle wait of the
write's class (a write 100 s, a keyset version create 100 s, an approve
140 s, at the default bounds); if it is not, the command ends with exit 6
and the message that the write was **not sent**: it never sends a write
whose answer it might not wait for, since that answer could be the
write's only outcome. The preliminary reads may therefore take at most
the total wait minus the write's class idle wait (160 s for an approve
at the defaults).

- `--total-wait` is a **total deadline for the whole command**, from
  before the client's credential files are read (so a PKCS#11 token's
  open counts against it: `operator-cli-pkcs11.md`, 2026-12-29; before,
  from before the name is resolved) to the last byte read, across both
  connections of an `approve`, `cancel` or `reject`; unlike D2's
  per-request limits. A slow token therefore needs a `--total-wait` above
  the command's minimum, or the write is not sent.
- `--idle-wait` bounds each blocking read and write: the socket's read and
  write timeouts are set to the lesser of the idle wait and the time left.
- **Name resolution** (`ToSocketAddrs`, which has no timeout) runs on a
  helper thread; the command waits on a channel for at most the time left,
  and on expiry gives up with exit 6, leaving the thread to end with the
  process. Each resolved address is tried in order with
  `TcpStream::connect_timeout` for the time left.

A phase fails when it gets no answer, a malformed or cut-off answer, a
status or code outside the catalogue or a mismatched pair, or its wait
runs out. An answer of the closed catalogue is not a failure of the phase:
after any read (the instance read and the operation read included) every
catalogue error, `server_error` 500 and `auth_unavailable` 503 included,
is exit 1, as D2; after a write a catalogue 4xx is 1, a 503 with exactly
one `Retry-After: 1` is 1 (nothing applied, lead 2026-12-12), and a 500
or any other 503 (no `Retry-After`, a duplicate, another value) is 5
([Exit codes](#exit-codes)).

| Phase | Exit when it fails |
| ----- | ------------------ |
| resolve, connect, handshake, the client checks | 6 |
| the instance read or an operation read (sent or not); the write is never sent | 6 |
| `instance_id` mismatch; the write is never sent | 1 |
| a read command's request, sent or not | 6 |
| a write, before any of its bytes is handed to the socket | 6 |
| a write, once any of its bytes was handed to the socket (`write_tls` returned more than zero for a record that carries it), until its response is parsed; as built, also once a `write_tls` took part of a `KeyUpdate` reply queued ahead of its first record (a conservative exception: [S9b PR 1b-a, the writes, as built](#s9b-pr-1b-a-the-writes-as-built), "Sent") | 5 |
| after a complete, parsed response to the write: nothing more is awaited | (the write's result) |

**S9b: sending a write in turns** (lead, 2026-12-17; PR 1b). `rustls`
buffers at most 64 KiB of plaintext (`DEFAULT_BUFFER_LIMIT`), so a write
of a 64 KiB body and its head cannot be handed over in one call. The
client hands the request over in turns: it gives the TLS writer what is
left, keeps what the writer took, then flushes (`write_tls` until nothing
is left to send), adding up the bytes each `write_tls` returns, until the
whole request is handed over. **Sent** is the first `write_tls` of the
write that returns more than zero: every failure before it (a writer
error, a write timeout with nothing taken, a `write_tls` that returns 0,
the total-wait guard of "No write the client cannot wait out") is exit 6,
"not sent"; every failure after it, until a complete parsed response, is
exit 5. A read keeps the conservative boundary of S9a (any failure after
its hand-over is exit 6 either way: a read changes nothing). Each 5
against 6 decision of a write is this one rule.

**Bytes before the write** (PR 1b): after the response before the write
on the same connection was parsed and compared, and before the first byte
of the write is handed over, the client checks once, without blocking,
for anything from the server (a byte, an end of stream, an alert, an
error): any is exit 6, "not sent". The check is racy by nature: it closes
the gap a stray or early byte would leave, not the race.

**S9b exits, command by command** (lead, 2026-12-17; the table above
and [Exit codes](#exit-codes), applied):

- **Reads** (`list` and `get`, the instance read, the operation read
  before an `approve`, `cancel` or `reject`): a failure to resolve,
  connect, shake hands or pass the client checks, a request sent or not,
  a malformed or cut-off answer, a status or code outside the catalogue,
  a mismatched pair, a 2xx of another shape, a body over its cap and the
  total wait are exit 6; every catalogue (status, code) pair is exit 1
  (`server_error` 500 and `auth_unavailable` 503 whatever its
  `Retry-After` included), and so is an `instance_id` mismatch. A read
  never exits 5, and a read before a write that fails never lets the
  write go.
- **Writes**: before the first `write_tls` of the write that returns more
  than zero, exit 6 (the bytes-before-the-write check included); after
  it, exit 5 until a complete parsed response. A complete response: a
  2xx of the command's exact pair and shape is 0; a catalogue 400, 401,
  403, 404, 409 (`stale_revision`, `conflict`, `not_approvable`,
  `tenant_disabled`) or 422 is 1; `auth_unavailable` 503 with exactly one
  `Retry-After` field of value `1` is 1, "not applied, retry later";
  `server_error` 500, every other 503 and everything else (a code or a
  status outside the catalogue, a mismatched pair, a malformed answer, a
  2xx of another pair or shape) is 5.
- **The 2xx pairs**: `trust-sources create` 201 with `"result":"applied"`
  or 202 with `"result":"pending"`; `update` 200 `applied` or 202
  `pending`; `disable` 200 `applied` only (a 202 is a mismatch: a short
  disable is never gated, API-157); `approve` 200
  `{"result":"applied","operation_id":...,"object":{...}}` whose
  `operation_id` is the command's `--operation`, the `object` printed as
  received (its shape is the direct write's for the operation's kind,
  public-api §7.1, the approve rows); `cancel` and `reject` 200
  `{"id":...,"outcome":...}` whose `id` is the command's and whose
  `outcome` is `cancelled` for a cancel, `rejected` for a reject. Another
  pair after a write is exit 5.
- **Reconcile** after exit 5 ([Reconcile first](#reconcile-first)): the
  message names the read: `remote trust-sources get` and its `revision`
  after an `update` or a `disable` (first `remote operations list` for an
  update the server may have gated; a short disable never is), `remote
  trust-sources list` and the source's `name` after a `create` (first
  `remote operations list --tenant ID`, paged through with `--after`, for an
  open operation of the create's kind and plan: a create the server gated
  leaves no source row, so an empty source list proves nothing, and an open
  operation found means do not repeat it; then the source list, paged
  through, by name), `remote
  operations get` and its `outcome` after an `approve`, `cancel` or
  `reject`. The command never runs it itself, and never repeats a write:
  one write per invocation, no `Idempotency-Key` in M1a.

### Exit codes

(lead, 2026-12-03, item 3; D2's table, its meanings kept, applied to HTTP)

| Code | Meaning |
| ---- | ------- |
| 0 | A read answered; a write applied (a 2xx of the exact applied shape); a gated write left pending (lead interim, below); an operator disable or a credential revocation that finds the row already disabled or revoked ([Reconcile first](#reconcile-first), Updates). |
| 1 | Refused. A 4xx of the closed catalogue with its own status (`unauthenticated` 401, `forbidden` 403, `not_found` 404, `invalid_request` 400, `stale_revision`, `conflict`, `not_approvable`, `tenant_disabled` 409, `widening_not_acknowledged` 422), after a read or a write (except a `stale_revision` on an operator disable or a credential revocation that finds the row already disabled or revoked: 0, above); after a read also `server_error` 500 and `auth_unavailable` 503, as D2 does for `preview` and `status`; after a write `auth_unavailable` 503 with exactly one `Retry-After` field of value `1` ([HTTP](#http)), "not applied, retry later" (lead, 2026-12-12: the server sends it only when nothing was applied, [Timeouts](#timeouts); never replayed automatically). An `instance_id` mismatch, a key refused (algorithm, PEM form, `keys_match`), a PKCS#11 module, token, PIN or key object refused before any connection ([the PKCS#11 proposal](operator-cli-pkcs11.md)), an approve whose digest does not match, or whose operation read's `expected_revision` or `outcome` does not ([D3 gated writes](#d3-gated-writes)), a `--body` file that fails the client's syntax check ([HTTP](#http), JSON bodies). An operator disable or a credential revocation answered 409 `stale_revision` whose re-read still shows the row enabled: the message `unexpected state: still enabled after stale_revision`, the row printed, no retry ([Reconcile first](#reconcile-first), Updates). Nothing was written. |
| 2 | Usage: as D1; also a path value outside the path-value allowlist, an `--instance-id` that is not a UUID, a non-UTF-8 argument, a wait out of range, a `--request-digest` that is not canonical unpadded base64url of 32 bytes (43 characters) **(pick)**, an `--expected-revision` that is not a decimal integer from 0 to 2^63 - 1 in its shortest form **(pick)**, or that is 0 for a trust source update or disable or a keyset version enable or disable ("--expected-revision must be at least 1 for an update, enable or disable: a stored object starts at revision 1"; `ExpectedRevision::is_stored`, the approve's check of an update's or an enable's answer too; the #424 review), a flag the command does not take ([Commands](#commands)), and a key source other than `file` and `pkcs11`, `--key` beside `pkcs11`, a `--pkcs11-*` flag without it, a missing `--pkcs11-*` flag, a module path that is not absolute or a token label over 32 bytes ([the PKCS#11 proposal](operator-cli-pkcs11.md)), before any file is read, as D2's Q7. Once the `--body` file is read, a file whose object already names `expected_revision` or `acknowledge_widening` given by its flag, or that names `acknowledge_widening` at all (lead ruling, 2026-12-17; [Commands](#commands)), nothing sent. Deferred with macOS and Windows support (Who decided what), kept for when it returns: the file key source is accepted on Windows (option (b), decided: the user, 2026-12-11, relayed by the lead), so no `remote` command exits 2 for its platform. |
| 3 | I/O: as D1; `--ca`, `--cert`, `--key` or `--body` missing, unreadable, over its limit, a symbolic link, or (the key on Unix) not owned by the effective user or not of mode 0600 exactly; with `--key-source pkcs11`, the PIN file as the key file, and the module file missing, unreadable, a symbolic link, not a regular file, owned by neither root nor the effective user, or writable by its group or others ([the PKCS#11 proposal](operator-cli-pkcs11.md)); the output cannot be written (after a success the message says what succeeded, as D2; a decision's review that cannot be written is exit 3 before the decision is sent, its message never saying it committed: [as built](#s9b-pr-1b-a-the-writes-as-built), "The flow"). |
| 4 | Not used: `verify-challenge` only. |
| 5 | The outcome of a write is unknown: the write was sent and then the connection failed, timed out or ended before a complete response; or the response was `server_error` 500 (conservative, lead 2026-12-03, though the catalogue says nothing was written) or `auth_unavailable` 503 without exactly one `Retry-After: 1` (none, a duplicate or another value; a write 503 with exactly one `Retry-After: 1` is 1, lead 2026-12-12, superseding the 2026-12-03 "503 is 5" for it); or a status or code outside `_wire/errors.v1.json`, a status and code that do not match, a malformed response or a 2xx of an unknown shape. Reconcile first (below). Also, as D2, a write that committed but that no channel could report. |
| 6 | Nothing was changed: no request byte was sent (resolve, connect, handshake, a client check, the total wait), or a read before the write failed so the write was never sent, or a read command's response failed after it was sent (malformed, cut off, outside the catalogue, a mismatched pair). Not a catalogue error after a read: that, 500 and 503 included, is 1. The same command may be run again. |

**Hints** (D2 style; each refusal that can hide an earlier success adds its
sentence every time, since a command cannot know whether it is a retry):
`stale_revision` adds `if an earlier attempt of this write may have
committed, read the object and compare its revision and values before
writing again` (the object read through its family's single-object
`GET`, [Reconcile first](#reconcile-first)); `conflict` after a create adds `if an earlier create may
have committed, find it by its natural key` (the family's list command);
`not_approvable` after an approve adds `if an earlier approve of this
operation may have committed, read the operation's outcome` (`remote
operations get`). `widening_not_acknowledged` adds `this write widens
access: review it, then repeat with --acknowledge-widening`.

### Reconcile first

(lead, 2026-12-03, item 6) The earlier "a replay cannot apply twice" is
withdrawn: an expected revision stops a second apply of an update, but not
of a create, and not a second pending operation. As D2 (ruling 1), after
exit 5 the command prints, on standard error, what to run, and never runs
it itself; one write per invocation, never repeated:

- **First, let the request settle** (as built for the trust source writes,
  S9b PR 1b-b): a lost answer can leave the request in flight, and each
  read below is its own snapshot, so the request can commit a pending
  operation between two reads without advancing the object's revision,
  and an empty list with an unchanged revision would then queue a second
  proposal. The reads start only after the request has settled: at least
  the write class's request deadline (90 s at the listener's default
  bounds, longer where they are raised: [Timeouts](#timeouts)) plus
  `--idle-wait` after the command ended. That wait is a minimum, not
  proof: past the deadline the listener drops the request, but a `COMMIT`
  the database already received is not bounded by it (the S7 listener's
  deadlines, `service/src/admin_http/serve.rs`: "a `COMMIT` may have been
  in flight"), so the reads are repeated after a further wait, and the
  write is run again only if both rounds agree (S9b, round 3 of the
  reconcile text).
- **Updates** (a PATCH or disable with an expected revision): first, for
  an update the server may have gated (a binding or grant update that is
  not disable-only, a re-enable, the toggle; tasks §13, "D3 widening
  rule"), list the open operations as for gated writes below; an open
  operation for this update means do not repeat it (lead, 2026-12-03,
  N10). As built in S9b PR 1b-b: only an operation whose expected
  revision and plan values match the write's is equivalent to it (two
  proposals can target one object at one revision with different values),
  and even an equivalent one may be an earlier acknowledged command's, so
  the operator checks its `actor_id` and `expires_at` before relying on
  it or cancelling it; a trust source write without
  `--acknowledge-widening` leaves nothing pending (the service applies a
  disable-only update and refuses any other unacknowledged write), so its
  reconcile skips this step. Then
  read the object (the toggle reads the instance security
  policy's `GET`), through the family's single-object `GET` (each family
  on the router has one,
  [The S9b routes today](#the-s9b-routes-today)), or, for a family
  without one, through the family's list, finding the object by its ID
  on the client. Still at the expected
  revision: not applied, the same write may be repeated. Past it with the
  values the write sent: treat as committed,
  do not repeat. Past it with other values: another write intervened; do
  not repeat blindly, review.
  **Except the operator disable and the credential revocation**
  (`PATCH /admin/v1/operators/{admin}` and
  `PATCH /admin/v1/operators/{admin}/credentials/{credential}`), which
  take exactly `{"status":"disabled"}` with no revision: these two are
  state-idempotent, not revision-guarded. A 409 `stale_revision` on a
  repeat means the row is already in that state or changed; the command
  re-reads it through the family's single-object `GET` (the operator's,
  the credential's) and reports its current status: a row already
  disabled (or revoked) is reported as such, exit 0. A row the re-read
  still shows enabled (which should not happen) is exit 1 with the
  message `unexpected state: still enabled after stale_revision`, the row
  printed, and no retry (lead, 2026-12-11).
- **Creates** (a POST whose ID the server generates). A create the server
  may have gated (a trust source create that widens access) leaves no
  object when the answer is lost after it was accepted as pending, so an
  empty list does not mean nothing was written: first follow the gated-write
  rule below (list the tenant's open operations for one of the write's
  kind and plan; an open operation found means do not repeat it), then find
  the object by its natural key across every page of the list (follow
  `next`) before any retry. For a trust source an empty search by name is
  inconclusive: an applied create can be renamed before the reconcile (no
  proposal open, its name free again, its issuer reusable), and the
  client shows no history, so the list is also searched for a source with
  the body's `kind`, `exact_issuer` and `audiences` under another name,
  which may be the create renamed (an issuer is not unique: review it).
  Neither search is conclusive: one update can change both the name and
  the audiences, so an applied create matches neither on every round.
  While the settlement or an intervening change remains uncertain, the
  operator gets independent confirmation outside the command (the
  client has no read of the history or the audit trail; from the
  tenant's other operators and approvers) before running it again (as
  built in S9b PR 2a). A trust source create without
  `--acknowledge-widening` needs none of this: the service refuses it
  before it writes anything, so nothing was created. Find the object by
  its natural key with the family's list, for example a principal by
  (tenant, kind, name) (tasks §13 D2), an egress entry by (purpose,
  exact destination). A key an update can change (a principal's, a
  service's, a principal binding's or a service grant's name, a checker's
  key, as a trust source's name above) is a
  hint only: an empty search is inconclusive, and the create is not
  sent again without an operator's reconciliation (public-api API-162;
  lead, 2026-12-24). A family without a unique natural key (a tenant,
  whose name is a non-unique label) cannot be reconciled exactly: list,
  compare and decide; a repeat may create a duplicate. A keyset version
  has no natural key the client can match (it does not compute the
  fingerprint, and two versions can share a window): its reads only help
  a review, and a lost create is sent again only with independent
  confirmation that the first request settled without applying or
  queuing (see "Neither applied nor queued" below). There is no
  `Idempotency-Key` in M1a (lead,
  2026-12-11; tasks §13, "S4 write router: open tasks", (e); public-api
  API-162).
- **Gated writes**: list the open operations (`remote operations list`,
  instance or tenant) for one of the write's kind and plan. An open
  operation found: do not send the write again; let it be approved or
  cancel it, after checking its `actor_id` and `expires_at`, since an
  equivalent operation may be an earlier command's (as built in S9b PR
  1b-b; the list prints each operation's members, its plan included, so
  `remote operations get` is not needed to compare it). The list is read
  with `--json`: the text output escapes a character outside printable
  ASCII as `\u{fc}`, which is not JSON, so a plan with such a character
  decodes only from `--json`'s output (`\u00fc`). A trust source
  plan is compared decoded: `plan` is a JSON string holding the plan's
  JSON text, and the plan's `proof_bounds` is JSON text again where the
  body has an object (`"{}"` against `{}`), so the operator decodes both
  and compares each body member with the plan member of the same name as
  JSON values, not as text (a create's plan adds `id`, `tenant_id`,
  `cluster_id` and `requester_credential_id`, an update's `source_id`,
  `changed` and `requester_credential_id`;
  `docs/proposals/second-approver-gated-writes.md`, "The plan"). None found does
  not mean nothing was written: under
  `single_actor_mode` (or with the toggle off) the write may have applied
  at once and left no operation. Then a gated update, whose target it
  knows, reads that target as for updates (its family's single-object
  `GET` where one exists, so the toggle reads
  `GET /admin/v1/instance-security-policy`, which has no list; else the
  family's list). A gated create, a trust source's or a keyset version's,
  does not know the ID the server generated, so it cannot use the
  single-object `GET`: it follows the **Creates** rule above before it
  sends the create again: a trust source is found by its natural key (its
  tenant and `name`) in the family's list; a keyset version, which has no
  natural key the client can match, is not reconciled from the versions
  read (a window can be shared, and the read can precede a delayed
  commit): it is sent again only with independent confirmation that the
  first request settled without applying or queuing.
- **Neither applied nor queued** (round 5 of the exit-5 text, S9b PR 2b,
  the review of #424): the list of open operations and the object's read
  can each precede a delayed `COMMIT` (each is its own snapshot, and the
  settle wait is a minimum), and a pending proposal appears in the list
  only after its commit, while it leaves no trace on the object (a
  pending create leaves no object, a pending update or enable the
  revision unchanged). So a gated write's "still at the expected
  revision" and "none found" do not by themselves allow a retry: every
  acknowledged write's text (a trust source create or update, a keyset
  version create or enable, each with `--acknowledge-widening`) ends
  "Before running this command again, confirm that the original request
  has settled and that it neither applied nor queued the write: these
  reads can each precede a delayed commit, and a pending proposal appears
  in the operations list only after its commit (a pending create leaves
  no source). If that cannot be established, do not run this command
  again." (the parenthesis is the write's: no source, no version, or the
  revision unchanged by a pending update or enable). The settle wait, its
  minimum-not-proof clause, the equivalent-proposal wording and `--json`
  stay; the texts without the flag, from which nothing can be pending,
  and the disables, never gated, are unchanged.
- **Approve, cancel and reject**: read the operation (`remote operations
  get`): `applied` (or, after a cancel, `cancelled`, after a reject,
  `rejected`) means it committed; still
  `pending` and unexpired means it did not, and the same command may be
  repeated.

### D3 gated writes

(lead, 2026-12-03, item 5; the gating itself is the user's D3 widening rule
and role-grant gating, tasks §13)

- **Pending is not applied.** When the server answers a write with a
  pending operation, the client prints `result: pending, not applied:
  needs a distinct security_admin's approval`, then `operation_id`,
  `request_digest`, `expected_revision` and `expires_at`. It never prints
  "granted", "enrolled", "created" or "applied" for it. The client decides
  pending versus applied by the response's shape only (the pending shape
  is decided: public-api API-159, open question 6), never by guessing
  from the write's kind.
- **Exit code (LEAD INTERIM):** a pending result exits **0**, with the
  unmistakable `pending, not applied` line, and with `"result":"pending"`
  (versus `"applied"`) in `--json`. A script must read `result`. The owner
  decided it, for now (2026-12-27; open question 4).
- **`acknowledge_widening`:** sent (`"acknowledge_widening":true`) only
  when the operator gives `--acknowledge-widening`, never implied, and
  only on the request that creates or changes the object, never on an
  approve (lead ruling, 2026-12-17; public-api §7.1, the approve rows). A
  widening write without it is 422 `widening_not_acknowledged`: exit 1,
  with the hint above.
- **Approve** echoes the pending operation's `request_digest` and
  expected revision, which the operator gives
  (`--request-digest`, `--expected-revision`) from a `remote operations
  get` they reviewed. The approver command, on its first connection, reads
  the operation (after the instance read), **shows the plan** (kind,
  target, requester, `expires_at`, and the plan's canonical text, quoted
  as D1 quotes strings) and **checks the digest**: it recomputes
  `request_digest` from the envelope the read returns (the preimage of
  public-api OQ-API-14, with the read's `plan` string spliced in
  verbatim; unpadded base64url of SHA-256; the client's tests check the
  two vectors OQ-API-14 gives, until a shared fixture holds them) and
  requires it to equal both the read's `request_digest` and
  `--request-digest`, the read's `expected_revision` member (not its
  `revision`, the operation row's own; lead ruling, 2026-12-17) to equal
  `--expected-revision`, and the read's `outcome` to be `pending`. Any
  mismatch is exit 1, and the approve is never sent. The review (kind,
  target, requester, `expires_at`, the quoted plan, the digest and the
  revision) goes to standard error **(pick)**, so standard output holds
  the result alone. Only then
  does it open the second connection
  (instance read, same end-entity certificate, then the approve with
  `Connection: close`).
- **Cancel and reject** (decided, lead, 2026-12-11): the router's cancel
  and reject take exactly `{}`, so `remote operations cancel` and
  `remote operations reject` take no `--request-digest` and no
  `--expected-revision`. On the first connection they read the operation
  (after the instance read) and may print its `request_digest` and
  expected revision; then, on the second connection (instance read, same
  end-entity certificate), they send the cancel or the reject with the
  body `{}` and `Connection: close`, nothing extra.

### Output and redaction

- As D2: results on standard output, one `name: value` per line in the
  response's member order, then `result:`; strings quoted with D1's
  `quoted`; errors as one line `skyoauth-operator: <message>` plus, for 5
  and 6, the next step. `--json` **(pick)** prints one JSON object instead:
  the response's members and `result` (`ok` for a read, `applied`,
  `pending`).
- The server's error JSON is printed only as its stable `error` code. The
  catalogue's bodies carry nothing else (ERR-072); the earlier draft's
  `request_id` is dropped, as no such member exists.
- `Debug` and `Display` of every type that holds a key, a certificate, an
  endpoint or a response body print none of them. Messages name a flag and
  the kind of a failure, never a value given on the command line, a path,
  the endpoint or a PEM error's text. `--verbose` prints the step names
  (resolve, connect, handshake, checks, instance read, request, response)
  and the HTTP status, never a header or a body.

### S9b as built, overview

Every S9b family is merged (2026-12-19, `main` at #432). This overview
names what was built and the rules every command shares; the sections
after it are the record of each PR, and where they and this overview
differ, the PR's section and the rules above it ([Exit codes](#exit-codes),
[Reconcile first](#reconcile-first), [D3 gated
writes](#d3-gated-writes)) are the detail. S9a, `remote status`, is
#403 and #406; the S9b contract and proposal edits are #409; the
`--flag=VALUE` form of every value flag is #421.

| PR | Commands (`skyoauth-operator remote ...`) |
| --- | --- |
| 1a, #412 | `operations list` and `get`; `trust-sources list` and `get` |
| 1b-a, #417 | `operations approve`, `cancel` and `reject` |
| 1b-b, #422 | `trust-sources create`, `update` and `disable` |
| 2a, #424 | `keyset-versions list` and `get` |
| 2b, #425 | `keyset-versions create`, `enable` and `disable` |
| 3, #426 | `instance-security-policy get` and `update` |
| 4a, #427 | `egress-allowlist list` and `get` |
| 4b, #428 | `egress-allowlist create`, `enable` and `disable` |
| 5a, #429 | `operators`, `credentials` and `operator-roles`, `list` and `get` |
| 5b, #430 | `operator-roles create`, `enable` and `disable` |
| 5c, #431 | `operators disable`; `credentials revoke` |
| 5d, #432 | `operators enroll`; `credentials add` |

No family exists for a route the admin router does not serve (the
tenant and workload routes, predicate writes and audience assignment:
tasks §13, "Operator remote: no family for predicate writes or audience
assignment"; [The S9b routes today](#the-s9b-routes-today), Open).

**One exit-code matrix** for every command ([Exit codes](#exit-codes)
is the full table; 4 is `verify-challenge`'s only):

| Code | Meaning for a `remote` command |
| --- | --- |
| 0 | A read answered; a write applied; a gated write left pending (`result: pending, not applied`, `"result":"pending"`: open question 4); a narrowing that finds the row already disabled or revoked. |
| 1 | Refused: a catalogue error (after a read also 500 and 503; after a write a 503 with exactly one `Retry-After: 1`), another instance, a key or a `--body` file's syntax refused, an approve whose digest, revision or outcome does not match (the decision not sent). |
| 2 | Usage, before any file is read; and, once read, a `--body` file naming `acknowledge_widening`, or `expected_revision` with `--expected-revision`. Nothing sent. |
| 3 | A credential, `--body` or `--public-key` file that cannot be read as required (and a `--public-key` that is not one public key), or an output that cannot be written (a decision's review included, before the decision is sent). |
| 5 | A write was sent and its outcome is unknown: cut off or timed out before a complete answer, a 500, a 503 without exactly one `Retry-After: 1`, an answer outside the catalogue, a 2xx not of the route's shape, or one that contradicts the service. Reconcile first. |
| 6 | Nothing changed: nothing was sent (resolve, connect, handshake, a client check, the wait, a read before the write that failed), or a read's answer was cut off, malformed or not of its route's shape. |

**One write per connection, sent once.** A write's command makes one
connection: the instance read (no `Connection: close`, and its answer
must leave the connection open), then the write as the connection's last
request with `Connection: close`, under its class's waits; the write is
sent from the first `write_tls` that takes a byte of it, and never sent
again by the command. The decisions alone make two connections: the
first reads the instance and the operation (its last request) and shows
the review on standard error; the second, to the same server end-entity
certificate, sends the instance read and then the decision with
`Connection: close` ([S9b PR 1b-a, the writes, as
built](#s9b-pr-1b-a-the-writes-as-built)).

**Gated writes.** `acknowledge_widening` is sent only with
`--acknowledge-widening`, only on the request that creates or changes
the object, never on an approve, a disable or a narrowing, and never
from a `--body` file. Each write family has an answer matrix (the
writes' sections below): a 2xx, whole or cut after its status line, to
a write the service refuses without the flag (every create and enable,
the toggle to `false`, an enrolment and a credential add) sent without
it contradicts the service (exit 5); a 202 to a write that is never
gated (a disable, a short or disable-only update, an operator disable, a
credential revoke) or that the service refuses unacknowledged
contradicts it too; a 202 to an acknowledged write is otherwise not a
contradiction, but a family's own refusals still hold: an acknowledged
keyset version create whose body or window the service refuses (400
before the gate) is a contradiction when answered with any 2xx, a 202
whose plan echoes the window included (exit 5, `Unaccepted`, not a
pending success; [S9b PR 2b, the keyset-version writes, as
built](#s9b-pr-2b-the-keyset-version-writes-as-built), "A body the
service refuses"). Pending is printed as pending, never as applied.

**Reconcile, never replay.** After exit 5 the command prints on standard
error what to read, and never reads or writes again itself: let the
request settle (a minimum, not proof), list the open operations with
`--json` and decode each plan, read the object (an update) or search by
its natural key (a create; a credential by its key's public identity).
These reads cannot prove a negative: each can precede a delayed
`COMMIT`, and a pending proposal appears in the list only after its
commit. A keyset version create in particular has no natural key the
operator can match (the client does not compute the fingerprint, and
two versions can share a window), so its reads only help a review. The
write is run again only with independent confirmation, outside the
command, that the first request settled without applying or queuing it
([Reconcile first](#reconcile-first), "Neither applied nor queued").
The operator disable and the credential revoke are state-idempotent: a
`stale_revision` is followed by one read of the row, on a second
connection with its own instance read; the `PATCH` is still sent
exactly once, never a second time ([S9b PR 5c, the operator and
credential narrowings, as
built](#s9b-pr-5c-the-operator-and-credential-narrowings-as-built)).

**No leak in the diagnostics.** No error message, `--verbose` line,
`Debug` or `Display` shows a key, a certificate, the endpoint, a path, a
command-line value, a `--body` or `--public-key` file's bytes, or a
response body; a server error is printed only as its `error` code, and
`--verbose` prints step names and the HTTP status only ([Output and
redaction](#output-and-redaction)). The results are not redacted: a read
and a write print the object's members on standard output, and a
decision prints every member of the operation on standard error for
review before it is sent, the plan included (for an enrolment or a
credential add, the encoded public key and the trust anchor reference),
so captured review or result output can hold them.

**Open rows by owner** (tasks §13, [M1a lead
decisions](../skyoauth-tasks.md#13-m1a-lead-decisions-2026-11-24); each
named by its title there, with the row "S9b closing" as their index):

| Owner | Rows |
| --- | --- |
| coding | "Operator remote decisions: what 1b-a left open" (but (b)); "Operator remote keyset-version reads: open" (but (g)); "Operator remote keyset-version writes: what 2b left open" (with its questions for the lead); "Keyset version re-disable" (service and contract); "Operator remote trust-source writes: a body the service refuses"; "Operator remote write tests: refusals to a keyset or trust source body the service refuses first"; "Operator credential files: the check-then-open race" (no owner named in the row); the lift of open question 10 (below) |
| TEST | "Operator remote trust-source approve check against the real service"; "Operator remote trust-source writes: a real-router test"; "Operator remote keyset-version writes: a real-router test"; "Operator remote instance-security-policy: a real-router test for get and update"; "Operator remote egress allowlist: a drift check and a real-listener test"; "Operator remote operator, credential and role binding reads: a drift check and a real-listener test" (its (c) the role binding writes); "Operator remote decisions: what 1b-a left open" (b); "Operator remote keyset-version reads: open" (g); the real-listener test of the 5c and 5d writes, in no row but "S9b closing" |
| lead or user | Open question 8, the identity the commands show (not ruled); keep-alive in the contract (open question 6); "Operator remote trust-source writes: what 1b-b left open" (questions for the lead) |

### S9b PR 1a, the reads, as built

Built: `remote operations list` and `get`, `remote trust-sources list`
and `get`, over a session that sends the instance read and then the
command's one `GET` on the same connection. Where the note was silent,
PR 1a decided **(pick)**:

- **Requests**: a request is its method (`GET` only in 1a), a target
  built from constant segments and checked path values alone (1 to 128
  bytes of `0-9`, `a-z`, `_` and `-`, the flags' and the query's), and
  its 2xx cap. A list's query is `after=<ID>` when `--after` is given and
  nothing otherwise. The ID flags are checked by the parse: a value that
  is not a path value is exit 2 before any file is read
  (`--tenant is refused: ...`). `remote operations` and
  `remote trust-sources` without a command, or with another than `list`
  and `get`, are exit 2 too, argument 3 named.
- **One connection**: the instance read carries no `Connection: close`;
  its response must not say `close` (the field's value read as a
  comma-separated token list, each token compared case-insensitively)
  and the stream must not end after it, else exit 6 ("the server closed
  the connection, or said it would, after a response that was not the
  connection's last") and the command's request is never sent
  (`keep-alive, close` says `close`; `closed` does not). The guarantee
  is about a close the client has observed before it reuses the
  connection: the field, or a `close_notify` or the end of TCP that
  arrived with the response's last bytes (the client reads until the
  response is complete and does not wait for more). A close that
  arrives only after the command's request was sent cannot be prevented:
  it is that request's failure (cut off, exit 6), and a read changes
  nothing. The instance
  read's response is classified first: a catalogue refusal (a 401
  `unauthenticated` with `Connection: close`, say) is exit 1 and another
  instance ID is exit 1 whether or not the response closes; the
  connection must stay open only after a matching 200 that a request
  follows, and `remote status`, which sends no other request, takes a
  matching 200 that closes. The command's
  request carries `Connection: close`;
  after its 200 the client sends `close_notify`, best effort, as
  `remote status` does. The session itself is not public in the
  library: a request is sent only through `read_route`, after a matching
  instance read. The connect budget per address and the recording
  of the server's end-entity certificate are left to PR 1b, which has
  the first command with a second connection.
- **Bodies**: a 200 is parsed as the service's writer writes it:
  compact, no whitespace, only the escapes `\"`, `\\`, `\b`, `\f`, `\n`,
  `\r`, `\t` and `\u00XX` (lowercase, for the other control characters),
  every other character as its own UTF-8, numbers in the JSON grammar
  kept as their text (a `proof_bounds` number may be `1000000000000000.0`
  or `1.8446744073709552e+19`), no member name twice in an object, at
  most 160 arrays and objects nested (the service's reader takes 127 in a
  `proof_bounds`, the top-level object included), no byte after the value. The members are exactly the
  route's, in the service's order, each of its type: a string, a string
  or `null`, an integer in its shortest form that a 64-bit signed integer
  holds (or `null` where the column is nullable), an array of strings,
  a boolean or `null`, `proof_bounds` an object of any members or `null`.
  The closed sets are checked: an operation's `outcome`, a source's
  `kind`, `assertion_profile`, `replay_mode` and `status`. An operation's
  `kind` and `plan` (a string) are not parsed further.
  Since hardening batch 1 an operation's `id` is a stored ID (1 to 255
  bytes, no NUL, the column's bound), in a list and in a write's pending
  answer: an empty one is of another shape (exit 6, a write's exit 5).
  Since the digest-shape PR (lead ruling 2026-12-19) an operation's
  `request_digest` is the text the service writes there, in a `get`, a
  list and a write's pending answer alike: canonical unpadded base64url
  of the stored 32 bytes, 43 characters of `A-Z`, `a-z`, `0-9`, `-` and
  `_`, the last one of `AEIMQUYcgkosw048` (the rule of
  `--request-digest`; the service's `base64url::encode` of its
  `RequestDigest`, `service/src/admin_http/operations.rs` l.60 and l.112).
  An empty or malformed one is of another shape: exit 6 for `remote
  operations get` and `list`, exit 5 for a write's pending answer. A
  decision (`remote operations approve`, `cancel` and `reject` alike)
  reads the operation on its first connection (the handshake, the
  instance read, then the operation's `GET`, `decide.rs` l.376-388) and
  holds it to this shape at `Object::operation` (l.389), before the
  review is shown (l.391) and before the decision's checks (l.392): such
  an operation is exit 6 (`RequestFailed(Shape)`, the binary's
  `Failure::Unchanged`, `cmd_remote_status.rs` l.2061 and l.2140-2146),
  no review is shown, no second connection is made and the decision is
  not sent (the first connection's two reads were). Before this PR the
  read took any string there: the review was shown, then an approve was
  refused at its digest check, exit 1 (`Mismatch::Digest`, `decide.rs`
  l.248: no malformed text equals the recomputed digest), with one
  connection and the decision not sent, while a
  cancel or a reject, which checks only the scope (l.234), made the
  second connection and sent the decision. It is not recomputed outside
  an approve: the approver's recompute
  (`decide.rs`, `recomputed_digest`) is the control, and a write's pending
  answer checks its shape only (lead ruling 2026-12-19).
- **The object asked for**: an operation's `tenant_id` is `null` on the
  instance routes and the `--tenant` on the tenant's, a source's
  `tenant_id` the `--tenant`, in a page's every element as in a `get`; a
  `get`'s `id` is the `--operation` or the `--source`. Anything else is
  exit 6, as a body of another shape.
- **`next`**: `null`, or a string that is a path value, which the next
  invocation can send back as `--after`; anything else is exit 6. A path
  value that starts with `--` is refused too (exit 6): the command line
  reads such a value given as the next argument as a flag (`--after --x`
  is exit 2). Since `--flag=VALUE` came in, `--after=--x` could send
  one back; the refusal stays for now and is lifted in a follow-up PR
  (lead ruling, 2026-12-18; [Open questions](#open-questions), item 10).
  It is
  not compared with the page's last ID: an empty page with a `next` is
  taken.
- **Output**: text as D2's `status` pages, `operations: N` (or
  `sources: N`), then each element's members as
  `operations[I].NAME: value`, then `next: "<ID>"` or `next: null`, then
  `result: ok`; a `get` prints `NAME: value` per member then
  `result: ok`. A string is quoted with D1's `quoted`, a number printed
  as the server wrote it, an array or an object on one line, compact,
  its strings and member names quoted. `--json` prints one compact JSON
  object, the response's members in its order and `"result":"ok"` last,
  each string with printable ASCII as is (but `"` and `\` escaped) and
  every other character as `\u` and its UTF-16 code units, four lowercase
  hexadecimal digits each.
- **Errors**: each message names the command (`remote operations list:
  ...`). A 200 not of its route's shape is "the request was sent, but its
  response is not of the route's shape", a body over 1 MiB "its body is
  over the client's cap", both exit 6. A catalogue error after either
  request, `server_error` 500 and `auth_unavailable` 503 included, and
  another instance ID are exit 1. The `--verbose` steps add `request`
  before the command's request.
- **Where the code is**: the session, the requests, the JSON parser and
  the shapes are in the library (`operator/src/remote/`: `client.rs`,
  `http.rs`, `route.rs`, `json.rs`, `reads.rs`); the commands share
  `remote status`'s binary file, so no new binary file is added.
- **Also in PR 1a**, from the review of S9a PR B: a key's public key BIT
  STRING whose unused bits are not zero is refused (DER, X.690 11.2), as
  is one that has no octet but declares unused bits (`[1]` or `[7]` with
  no octet after it, X.690 8.6.2.3), in the PKCS#8 and the SEC1 wrapper
  alike; and a test reads the error
  catalogue's fixture (`tests/conformance/fixtures/_wire/errors.v1.json`)
  and fails when the client's table of codes and statuses differs from
  it.

### S9b PR 1b-a, the writes, as built

Built: the client's writes and `remote operations approve`, `cancel` and
`reject` over two connections. Not built here, left to PR 1b-b: the
operation-creating writes (`remote trust-sources create`, `update` and
`disable`, with their `202 pending` result) and the `--body` file and its
syntax check. Where the note was silent, PR 1b-a decided **(pick)**:

- **The flow**: the first connection sends the instance read, then the
  operation read (`GET .../operations/{op}`, the instance's or with
  `--tenant` the tenant's, its last request), checked as `remote
  operations get` checks it. Every member of the operation is printed on
  standard error, `skyoauth-operator: review: NAME: value` in the
  response's order (as a `get` prints them), before any check, for the
  three decisions, then flushed. The review is required before the
  decision: if its write or flush fails, the command exits 3 (the output
  that cannot be written) before the second connection is made, nothing
  sent, and its message says "the decision was not sent: its review
  cannot be written (KIND)", never that anything committed (lead,
  2026-12-17, second review of PR #417). The review is written through a
  `File` of a duplicate of descriptor 2 (`as_fd().try_clone_to_owned()`,
  under standard error's lock), not through the lock: `std` takes an
  `EBADF` on standard error for success, so a descriptor 2 open read-only
  would show nothing and let the decision go (third review of PR #417; a
  descriptor 2 closed when the command starts is never seen: the
  standard library reopens it as `/dev/null` before `main`, so the review
  is discarded as with `2>/dev/null`, PR 1b-b as built, Messages). For an
  approve, then, in this
  order: the `request_digest` recomputed from the read (OQ-API-14) must
  equal the read's own, then `--request-digest`, the read's `expected_revision`
  must equal `--expected-revision` (its text, compared with the flag's
  shortest form), and its `outcome` must be `pending`; the first that
  does not is exit 1 ("the decision was not sent: the operation is not
  pending", say: the first connection's reads were sent), and nothing
  more is sent. A cancel and a reject check nothing of the read: the
  server decides. An operation read of another shape is exit 6, and so is
  any failure of the first connection but a refusal and another instance
  (exit 1): no second connection is made. The operation read, the
  connection's last, may close the connection. The first connection is ended (its
  `close_notify` sent after the operation read, then the socket closed)
  before the second is made, within the same `--total-wait`.
- **The second connection**: its server end-entity certificate must be
  byte for byte the first's (`peer_certificates`' first, taken after the
  handshake and the client checks), else exit 6 ("the server's
  certificate on the second connection is not the first connection's"),
  nothing sent on it; then the instance read, then the write, its last
  request, with `Connection: close`. On the second connection a complete
  refusal of the instance read (a catalogue error with its status) or an
  `instance_id` that is not `--instance-id` is exit 1, and any other
  failure before the write (the handshake, a client check, the
  certificate, the instance read cut off, malformed or answered with
  `Connection: close`, the time left) exit 6: the decision is not sent
  (lead, 2026-12-17; this supersedes the earlier "a failure of the second
  connection before the write is exit 6 whatever its phase").
- **The bodies**: an approve sends exactly
  `{"request_digest":"<flag>","expected_revision":<flag>}`, no
  `acknowledge_widening`; a cancel and a reject send exactly `{}`; each
  with `Content-Type: application/json` and its `Content-Length`. The
  answer must be the route's exact 200 (approve `result`, `operation_id`
  the `--operation`, `object` the direct write's object of the
  operation's kind; cancel and reject `id` the `--operation`, `outcome`
  `cancelled` or `rejected`), else exit 5. The write's 2xx cap is 1 MiB.
- **The approve's object, by kind** (lead, 2026-12-17): the operation's
  `kind`, as reviewed, is carried into the answer's check. For
  `trust_source_create` and `trust_source_update` the `object` must be
  of the trust source read's exact shape (`remote trust-sources get`'s),
  its `tenant_id` the `--tenant`, and (since S9b PR 2b, the review of
  #424) its `proof_bounds` a JSON object: the service answers an applied
  create or update with the bounds it stored, always an object
  (`service/src/admin_http/objects.rs`, `SourceObject`), while the read's
  shape also takes `null`, which only a read or the short disable answers
  for stored bounds it cannot render, so the read's shape keeps `null`.
  Since the approve's plan check that followed S9b, its `id` must also be
  the one its plan names: a create's plan's `id`, an update's
  `source_id` (`service/src/operation/source_plan.rs`), an ID the store
  can hold (1 to 255 bytes, no NUL; the read's shape takes any text);
  nothing else of the plan is read, nor its shape checked. Since S9b PR 2a, for
  `trust_keyset_version_create` and `trust_keyset_version_enable` the
  `object` must be of the keyset version read's exact shape (`remote
  keyset-versions get`'s), its `tenant_id` the `--tenant`; since the
  plan check, its `id` and `keyset_id` the plan's `version_id` and
  `keyset_id`, the plan exactly the service's members of its kind in
  their canonical order, each of its JSON type (`KeysetPlan` in
  `operator/src/remote/keyset_write.rs`; a create's ten, an enable's
  four, `service/src/operation/keyset_plan.rs`), its other members
  compared with nothing. Since S9b PR 3,
  for `instance_security_policy_update` the `object` must be of the policy
  read's exact shape (`remote instance-security-policy get`'s), its
  `widening_second_approver` the plan's (the plan exactly its two members,
  `requester_credential_id` and `widening_second_approver`) and its
  `revision` the operation's `expected_revision` plus one (from 1); since
  the plan check, its `instance_id` the `--instance-id` (before, it was
  not compared: the same connection's instance read checked the server),
  but not its `single_actor_mode` beyond its type ([S9b
  PR 3, the instance security policy commands, as
  built](#s9b-pr-3-the-instance-security-policy-commands-as-built)).
  Since S9b PR 4b, for `egress_allowlist_entry_create` and
  `egress_allowlist_entry_enable` the `object` must be the entry of the
  plan ([S9b PR 4b, the egress allowlist writes, as
  built](#s9b-pr-4b-the-egress-allowlist-writes-as-built)). Since S9b PR
  5b, for `operator_role_binding_create` and
  `operator_role_binding_enable` the `object` must be the binding of the
  plan ([S9b PR 5b, the role binding writes, as
  built](#s9b-pr-5b-the-role-binding-writes-as-built)); since S9b PR 5d,
  for `operator_enroll` and `operator_credential_add`, at
  `--expected-revision` 0, the operator and its credential, or the
  credential, of the plan ([S9b PR 5d, enrollment and credential add, as
  built](#s9b-pr-5d-enrollment-and-credential-add-as-built)). The client
  has no read of any other kind's object (a kind it does not know
  included), so for it the `object` need only be a JSON object, shown as
  received. A malformed answer is exit 5.
- **The waits**: cancel and reject are of the write class, approve of the
  approve class ([Timeouts](#timeouts)): `--idle-wait` defaults 100 and
  140, both waits from 91 and from 131 to 1,000,000,000. "No write the
  client cannot wait out" is checked once, just before the write's first
  byte is handed to the TLS writer, after the check for bytes below and
  the request's serialization (so the time they took is counted): the
  time left must be at least the command's `--idle-wait`, else exit 6
  ("less of --total-wait is left than --idle-wait, so its answer might
  not be waited for").
- **Bytes before the write**: the check is one `read_tls` of the socket
  with a read timeout of 1 ms (a standard socket refuses a zero
  timeout; kept, lead, 2026-12-17); a byte, an end of stream or any error
  but a timeout is exit 6, and so is a socket whose read timeout cannot
  be set. A read interrupted by a signal (`EINTR`) is no sign of the
  server's: it is read again, as every other read is. A close that
  arrives after it can still meet the write: that is the race the note
  names, and the write's failure (exit 5).
- **Sent**: counted as the note says, the first `write_tls` of the
  write that returns more than zero; the request is handed over in turns
  (the writer's `write` of what is left, then `write_tls` until nothing
  waits). After a socket error or a stall once sent, the client reads
  what the server may already have answered (an early 503 or 400 before
  it read the body); a complete answer decides as any answer does (a
  catalogue 4xx is 1, `auth_unavailable` 503 with one `Retry-After: 1` is
  1), and only without one is it exit 5. (The earlier text's "an end of
  stream or a TLS alert while sending is exit 5 without that read" was
  wrong and is dropped: a send sees neither, only the socket's error,
  which that read follows.) A write interrupted by a signal is written
  again. **A conservative exception** (lead, 2026-12-17, review of PR
  #417): when the server sent a `KeyUpdate` asking for one, `rustls`
  queues the client's reply ahead of the request's first record, and the
  first `write_tls` that returns more than zero counts as sent even when
  it took only bytes of that reply: a failure then is exit 5 where the
  phase table's "a record that carries it" says 6. The client does not
  tell control traffic apart: 5 is the safe side (reconcile, never
  repeat blindly). The test
  `a_write_that_sent_only_a_key_update_reply_is_sent` pins it.
- **The connect budget**: each address is given the time left divided by
  the addresses not yet tried, at least 1 ms, so one that hangs leaves
  the others their time (reads and writes alike).
- **Output**: as a `get`, the answer's members then `result: applied`
  (an approve's `result` member is not repeated: `operation_id`, then
  `object` on one line); `--json` one compact object, the members and
  `"result":"applied"` last.
- **Messages**: exit 5 adds `Reconcile first: read the operation with
  remote operations get (the same --operation and --tenant) before
  running this command again: an outcome of <applied, cancelled or
  rejected> means the <decision> committed; pending means it did not:
  pending and unexpired, it may be run again; an expired operation still
  reads pending: approve is refused, cancel and reject may still
  succeed.` The `not_approvable` hint is added after a cancel and a
  reject too (ratified, lead, 2026-12-17: a repeated cancel or reject of
  an operation already revoked is 409 `not_approvable`), the
  `stale_revision` hint as the note words it; the help glosses
  `not_approvable` as refused on the operation's stored state (it may
  still read pending, as an expired one does: approve is refused, cancel
  and reject still work). A review that does not match says "the
  decision was not sent", never "nothing was sent": the first
  connection's reads were sent. A decision that committed but whose
  output cannot be written is exit 3, the message saying it committed and
  to read the operation's outcome, as D2. The help's exit codes name a
  remote decision under 5, with bootstrap, issue-challenge and restore.
- **Test fixture**: `operator/tests/fixtures/admin_bodies.v1.json` holds
  an instance and a tenant operation and a trust source as the service's
  serializer writes them, checked byte for byte by a service unit test
  (`the_shared_bodies_are_the_serializers_output`, no database) and read
  by the client's tests: the reads, the digest recomputation and the
  decisions run on the service's own bytes. The operator crate gains no
  dependency on the service. It stays under `operator/tests/fixtures/`,
  not `tests/conformance/fixtures/_wire/`: that tree's layout is held by
  the conformance registry and its checks, which this PR does not change
  (lead, 2026-12-17).
- **Where the code is**: the write in `client.rs`, the bodies in
  `route.rs`, the flags' values in `config.rs`, the flow, the review's
  checks, the digest and the answers in `decide.rs` (the digest's
  strings escaped by the recovery challenge writer's `push_string`,
  `recovery/canonical.rs`, each with its own test vectors); the commands
  share `remote status`'s binary file.
- **Amendments** (lead, 2026-12-17, review of PR #417), superseding the
  earlier text where it differs: the operation read on the first
  connection is that connection's last request and may close it (the
  "Refused" list of [HTTP](#http)); on the second connection a complete
  refusal of the instance read or another instance is exit 1, any other
  failure before the write exit 6 (above, and [Exit codes](#exit-codes)
  as built); the approve's `object` is checked by the operation's kind;
  the time left is checked just before the first write; the false
  sentence on an end of stream while sending is dropped. From the
  second review of the PR: a review that cannot be written is exit 3,
  the decision not sent ("The flow", above); a write whose first bytes
  were only a `KeyUpdate` reply counts as sent, a conservative exception
  ("Sent", above, and the phase table of [Timeouts](#timeouts)).

### S9b PR 1b-b, the trust-source writes, as built

Built: `remote trust-sources create CONN --tenant ID --body FILE
[--acknowledge-widening]`, `update CONN --tenant ID --source ID --body
FILE --expected-revision N [--acknowledge-widening]` and `disable CONN
--tenant ID --source ID --expected-revision N`, over PR 1b-a's client
write. Where the note was silent, PR 1b-b decided **(pick)**:

- **The flow**: one connection, the instance read then the write, its
  last request (`Connection: close`), with 1b-a's checks before the write
  (no bytes waiting, the time left at least `--idle-wait`) and its count
  of sent. A create is `POST /admin/v1/tenants/{tenant}/trust-sources`,
  an update and a disable `PATCH .../trust-sources/{source}`. The waits
  are the write class's, as cancel's and reject's. A refusal of the
  instance read or another instance is exit 1, any other failure before
  the write exit 6.
- **The `--body` file**: read after the credential files and before any
  connection, as a certificate file is read (a regular file, not a
  symbolic link, the same file once opened, at most 65,536 bytes; else
  exit 3, the message naming `--body` and the fault, never the path). Its
  contents are checked for JSON syntax only (UTF-8 without a byte order
  mark, exactly one object, no member name twice in one object at any
  depth, compared after unescaping, no NUL in a string or a name, at most
  128 arrays and objects nested, a `\u` surrogate only as a pair, nothing
  but whitespace after it): a fault is exit 1 and names its kind, never a
  member, a value or an offset. The server's schema is the one check of
  the members. The depth cap (`MAX_BODY_DEPTH`, raised from 32 to 128 by
  the lead's ruling of 2026-12-19) counts the file's top-level object
  itself: the deepest file the client sends nests 128 arrays and objects,
  that object included. The service's reader (`serde_json`'s recursion
  limit of 128, which refuses the 128th array or object nested) reads at
  most 127, that object included, so a `proof_bounds` of at most 126
  levels, its own object included; the client's cap is one above it, so
  every body the service reads can be sent, and a file nested exactly 128
  deep is sent and refused by the service (400 `invalid_request`, exit 1).
  The same limit holds for every route this scanner reaches: the trust
  source create and update (`service/src/admin_http/sources.rs` l.296 and
  l.354) and the keyset version create (`keysets.rs` l.287, whose
  `public_jwks` and `provenance` are `JsonObject`s) all read their body
  through the one `AdminWrite` extractor, which parses with
  `serde_json::from_slice` and then walks the bytes again with
  `is_strict_json` (`write.rs` l.260 and l.344-347), both on a default
  `serde_json::Deserializer` (1.0.157 in the lock, no `unbounded_depth`);
  the keyset create differs only in its larger size bound
  (`KEYSET_UPLOAD_BODY_LIMIT`), not in its depth.
  The scan recurses once per level; a test scans a body 128 deep, of
  arrays and of objects, on a thread of a 256 KiB stack in a debug build.
  A top-level `acknowledge_widening` is exit 2 whether or not the flag is
  given (only the flag acknowledges a widening), and so is a
  top-level `expected_revision` when `--expected-revision` gives it.
- **The body sent**: the file's bytes unchanged when no flag adds a
  member; otherwise its trailing whitespace and final `}` taken off,
  `,"expected_revision":N` (an update) and `,"acknowledge_widening":true`
  (the flag) appended in that order, then `}` (no comma after the `{` of
  an empty object). Over 65,536 bytes with the appended members is exit 3,
  as a file over its limit (the note's exit codes for `--body`; the brief
  had 2: a question for the lead). The library's constructors also refuse
  a file over 65,536 bytes before its scan (`BodyError::FileTooLarge`,
  exit 3), whoever read it. A disable sends exactly
  `{"status":"disabled","expected_revision":N}`.
- **The answer**: applied is the route's own status only, 201 for a
  create, 200 for an update and a disable, with
  `{"result":"applied","object":...}`, the object of the trust source
  read's exact shape, its `tenant_id` the `--tenant`, its `id` the
  `--source` (an update, a disable), its `status` `disabled` (a
  disable) and its `revision` the one the service writes: 1 for a create
  (a new row), `--expected-revision` plus one for an update and a disable
  (each advances the row by one; `--expected-revision
  9223372036854775807` has no successor, so no answer to it is applied).
  Pending is 202 only, with `{"result":"pending","operation":...}`, the
  operation of the operation read's exact shape, its `tenant_id` the
  `--tenant`, its `outcome` `pending`, its own `revision` 1 (a new
  operation), its `kind` the write's (`trust_source_create`,
  `trust_source_update`), its `expected_revision` 0 for a create (the
  service's: a create has no target revision) and the flag's for an
  update, and an update's `plan` (a JSON object's text) of `source_id`
  the `--source`, a create's (since 2026-12-19, the rest of the lead
  decision 2026-12-18 row) of the `name`, `kind`, `exact_issuer` and
  `status` the body holds as
  strings, escapes decoded (the answer matrix below, its paragraph after
  the table). Each revision is compared as the exact integer, so a
  negative one never fits. A disable is never gated, so a 202 to it is
  not pending. Anything else, a 200 to a create or a 201 to an update
  included, is exit 5: the write may have been applied. Since S9b PR 2b
  (the review of #425), the applied source's `proof_bounds` is an object
  (the bounds stored) for a create and an update's full replacement, and
  may be `null` only in a disabled source answered to the short disable
  (`disable`, or an update whose body file is exactly
  `{"status":"disabled"}` without `--acknowledge-widening`); as for
  `disable`, such an update's 200 must be a disabled source whatever its
  bounds, and a 202 to it is exit 5 (the service applies it at once,
  `submit_disable_source`, never pending). Since round 8 of the review of
  #425, a create and an update keep their `--acknowledge-widening`, and
  a status the service never answers to a write sent without it, whole
  or failed after its status line (`SourceWrite::failed`, as
  `KeysetWrite::failed`), contradicts it: exit 5. Any 2xx to a create
  (the service refuses every unacknowledged create before writing,
  `authorize_widening_write`, `service/src/trust/write.rs`) is
  `ReadFailure::Unacknowledged`; the 202 to an update without the flag
  (the service applies a disable-only update at once and refuses any
  other unacknowledged update: it queues none) is
  `ReadFailure::UnacknowledgedPending`, and the 202 to a disable, which
  takes no flag and which the service applies at once, is
  `ReadFailure::NeverPending` ("it was answered with a pending (202)
  status, which the service never answers for this write": its text
  names no flag, as an operator disable's). An update is pending only
  with the flag. A 200 to an unacknowledged update is the service's, and a
  response cut inside its status before its digits tell it is 202
  (`HTTP/1.1 20`) may be one: neither is a contradiction, and the lost
  answer's rules apply, except for an update whose body sends the status
  `enabled`: every such update widens, and since hardening batch 1 any
  2xx to it without the flag, whole or after, is
  `ReadFailure::Unacknowledged` (the answer matrix below, its full
  replacement row). Their texts come from PR 2b's macro
  (`contradicted!`), with the source's reads: "Reconcile first: the
  service answered this create, sent without --acknowledge-widening, with
  a 2xx (success) status, which it never does (it refuses every
  unacknowledged trust source create), so its outcome is unknown. Do not
  run this command again now: read the tenant's sources with remote
  trust-sources list --tenant (every page, for this body's name) and the
  tenant's open operations with remote operations list --tenant --json
  (every page), and get independent confirmation outside this command
  (from the tenant's other operators and approvers) of what was applied
  or queued before any retry."; for an update, "the service answered
  this write, sent without --acknowledge-widening, with a pending (202)
  status, which it never does (it applies a disable and a disable-only
  update at once and refuses any other unacknowledged update)", and for
  a disable, "the service answered this disable with a pending (202)
  status, which it never does (it applies every trust source disable at
  once)", each with the source read with "remote trust-sources get (the
  same --tenant and --source)", and the same rest. The matrix of every write
  is PR 2b's (below, "The answer matrix").
- **Output**: applied, the source's members as `remote trust-sources get`
  prints them, then `result: applied` (`--json`: the members and
  `"result":"applied"` last). Pending, `result: pending, not applied:
  needs a distinct security_admin's approval` first, then the operation's
  `operation_id`, `request_digest`, `expected_revision` and `expires_at`
  (`--json`: those four and `"result":"pending"`), exit 0, never "applied"
  or "created".
- **Messages**: exit 1 adds the hint of `widening_not_acknowledged`
  (create, update, sent without `--acknowledge-widening`, since S9b PR 3:
  "this write widens access: review it, then repeat with
  --acknowledge-widening"), of `stale_revision` (update, disable: read
  the object and compare its revision and values, `remote trust-sources
  get`) and of `conflict` (create: find the source by its natural key, its
  name, in `remote trust-sources list --tenant`). Exit 5 adds `Reconcile
  first:`, which starts with waiting until the request has settled (at
  least the write's request deadline, 90 s at the listener's default
  bounds, plus `--idle-wait` after the command ended: each read is its own
  snapshot, and a request still in flight can commit between them), then
  the reads for the verb. Without `--acknowledge-widening` nothing can be
  pending from the command (the service refuses an unacknowledged create
  and applies a disable-only update or refuses any other), so the text
  skips the open operations: an update reads the source's revision; a
  create's text says that the service refuses an unacknowledged create
  before it writes anything, so nothing was created by the command (since
  S9b PR 2a: it no longer has a search to run, nor a settlement to wait
  for), and to run it with `--acknowledge-widening` if the create is
  intended. Since round 8 of the review of #425, those texts are only
  for an answer lost before a status that contradicts the service (any
  2xx to the create, the 202 to the update or a disable): such a status
  gets its own text, which says the outcome is unknown, reads the source
  (`remote trust-sources get`; a create's, the tenant's sources by this
  body's name) and the open operations with `--json`, and advises no
  retry before an independent confirmation ("The answer", above). With
  the flag, it first lists the open
  operations (`remote operations list` prints each one's `actor_id`,
  `expected_revision`, `expires_at` and plan, so `get` is not needed) for
  a pending operation of the write's kind whose plan holds the body's
  values (and, for an update, `--source`, at `--expected-revision`): an
  equivalent proposal, perhaps an earlier command's, whose `actor_id` and
  `expires_at` the operator checks before relying on it or cancelling it,
  and never runs the command again while it is pending; then the source as
  without the flag. A disable, never gated, reads the source's revision
  and status only (past it and disabled, the source is disabled, by this
  disable or another write: not run again). None of those reads is run by
  the command. Round 3 of the text (review of PR 1b-b): every text says
  the wait is a minimum, not proof (a `COMMIT` the database already
  received is not bounded by the deadline), so the reads are repeated
  after a further wait and the write is run again only if both rounds
  agree; with the flag, the text says how to match a plan (decode `plan`,
  a JSON string, then its `proof_bounds`, JSON text again, and compare the
  body's members with the plan's members of the same names as JSON values;
  a create's plan adds `id`, `tenant_id`, `cluster_id` and
  `requester_credential_id`, an update's `source_id`, `changed` and
  `requester_credential_id`); and a create's text says an empty search by
  name is inconclusive (the create may have
  been renamed; the list shows no history), so the list is also searched
  for a source with the body's `kind`, `exact_issuer` and `audiences`
  under another name, reviewed before writing (an issuer is not unique).
  Round 4 (review of S9b PR 2a): the plan is matched from the open
  operations listed with `--json`, whose `plan` decodes (the text output
  escapes a character outside printable ASCII as `\u{fc}`, not JSON); the
  create's search texts are only those of a create with the flag (one
  without it created nothing, above); and that text adds that neither
  search is conclusive (an applied create that a later update changed in
  both its name and its audiences matches neither), so while the
  settlement or an intervening change remains uncertain the operator gets
  independent confirmation outside the command (from the tenant's other
  operators and approvers: the client has no read of the history or the
  audit trail) and runs it again only if neither search finds one and
  that is confirmed.
  Round 5 (S9b PR 2b, the review of #424; [Reconcile
  first](#reconcile-first), "Neither applied nor queued"): the list and
  the read can each precede a delayed commit, and a pending proposal is
  listed only after its commit, so every text with the flag (a create's
  and an update's) ends "Before running this command again, confirm that
  the original request has settled and that it neither applied nor queued
  the write: these reads can each precede a delayed commit, and a pending
  proposal appears in the operations list only after its commit (a
  pending create leaves no source). If that cannot be established, do not
  run this command again." (an update's parenthesis: "a pending update
  leaves the revision unchanged"). The create's independent confirmation
  now precedes that clause ("so get independent confirmation outside this
  command ... that no such source was created."), and an update's
  unchanged revision with no equivalent proposal means it "had not applied
  when read", no longer that it may be run again. The texts without the
  flag and the disable's are unchanged.
  A write the server answered whose output cannot be written is exit 3,
  its line neutral (the server answered; list the open operations and read
  the source before writing again), never saying applied or created; when
  standard error cannot be written either, exit 5. On Unix the output and
  that message are written through a duplicate of the stream's descriptor,
  as a decision's review is, since the standard library takes an `EBADF`
  on standard output or error for a write that succeeded. That `EBADF`
  comes only from a descriptor open read-only (exit 3 with the neutral
  recovery line above, or 5 when the outcome is unknown). A descriptor 0,
  1 or 2 closed when the command starts is never seen by it: the standard
  library
  reopens it as `/dev/null` before `main`, so an applied write with its
  standard output closed exits 0 and its result is discarded. This is
  accepted (lead ruling, 2026-12-18): the process cannot tell it from a
  deliberate `>/dev/null`, the write is not repeated on exit 0, and the
  operator reads the result with `remote operations get` or `remote
  trust-sources get`. An empty output (every failure's) is not written and
  duplicates nothing, and an output that cannot be written never lowers
  an exit 5. The rule is the library's (`remote/output.rs`: `deliver`,
  `after_output`, `after_errors`), the binary's writer calls it, and its
  unit tests pin it without a failing descriptor.
- **Where the code is**: the scanner and the appended members in
  `remote/body.rs`, the file read in `remote/credential.rs`
  (`read_body`), the routes in `remote/route.rs`, the flow and the answer
  checks in `remote/source_write.rs` (the operation's shape through
  `reads.rs`'s `is_operation`); the commands share `remote status`'s
  binary file.
- **The command line**: with this PR every value flag also takes
  `--flag=VALUE`, split at the first `=`, the one way to give a value that
  begins with `--` (a request digest can); a value given as the next
  argument still may not ([Commands](#commands)).

### S9b PR 2a, the keyset-version reads, as built

Built: `remote keyset-versions list CONN --tenant ID --keyset ID [--after
ID]` and `get CONN --tenant ID --keyset ID --version ID`, PR 1a's reads
over the keyset versions' two `GET` routes
(`/admin/v1/tenants/{tenant}/keysets/{keyset}/versions` and
`.../versions/{version}`), and a stricter check of an approve's answer.
Where the note was silent, PR 2a decided **(pick)**:

- **The family and its flags**: `keyset-versions`, its IDs
  `--tenant`, `--keyset` and `--version`, each required where its route
  has it, each a path value ([HTTP](#http)); a list takes `--after` and
  sends no `limit`, as the other lists (lead ruling, 2026-12-18), so there
  is no `--limit`. The family had no write command yet: `create`,
  `enable` and `disable` came with PR 2b (below), and any other command
  is a usage error.
- **The object's shape**: exactly the nine members of the service's
  `KeysetVersionObject` (`service/src/admin_http/objects.rs`), in its
  order: `id`, `tenant_id`, `keyset_id`, `fingerprint` (strings);
  `effective_at` (an integer); `expires_at` (an integer or `null`);
  `status` (`enabled` or `disabled`); `provenance` (an object of any
  members, never `null`: the service's member is a `JsonObject`);
  `revision` (an integer from 1: `trust_keyset_version_revision_check`,
  migration 0007). Since S9b PR 4b the `id` is a string of 1 to 255
  bytes, as an egress entry's (another, in a page or a get, is exit 6). The
  version's key set is never a member, so nothing key-like is printed. Its
  `tenant_id` must be the `--tenant` and its `keyset_id` the `--keyset`;
  a get's `id` must be the `--version`. The fingerprint is not decoded:
  the client compares nothing with it, and a reconcile reads it as text.
  Its window is one the service takes (`window` and `time` in
  `service/src/admin_http/keysets.rs`): `effective_at` and `expires_at`,
  when set, each from `EARLIEST_MICROSECONDS`
  (-210,866,803,200,000,000, PostgreSQL's earliest `timestamptz`) to
  `LATEST_MICROSECONDS` (`i64::MAX - 1`), and `expires_at` after
  `effective_at`; a time before the epoch is taken. The client cannot
  import the service's constants
  (`service/src/persistence/registry/model.rs`), so `remote/reads.rs`
  copies them, each naming its source; a drift check is a TEST task
  (tasks §13, "Operator remote keyset-version reads: open"). The window is
  part of the shape: a list's, a get's and an approve's object alike.
- **The page**: `{"versions":[...],"next":...}`, each element of that
  shape, tenant and keyset, under the same 1 MiB cap. Its `next`, when
  not `null`, must be the last element's `id`: the service sets it to
  exactly that when a version follows (its list handler), so a `next` on
  an empty page, or any other ID, is refused (exit 6). The page advances:
  its IDs strictly increasing byte-wise and each above `--after` (the
  service lists `id > after` by ID, `COLLATE "C"`,
  `service/src/persistence/registry/trust.rs`), so a page repeated at its
  own `next`, or one whose first ID is the cursor's, is refused (exit 6)
  and paging cannot loop. An empty page after a cursor is taken with
  `next` `null` only. The operations and
  trust sources pages keep PR 1a's looser rule (any path value), a
  follow-up's to tighten if wanted. A `next` that starts with `--` stays
  refused as for every list. Output as PR 1a's: `versions: N`,
  `versions[I].NAME: value` (the provenance on one line), `next:` and
  `result: ok`, or one JSON object with `--json`.
- **The approve's answer**: for `trust_keyset_version_create` and
  `trust_keyset_version_enable`, the `object` is checked as the get
  checks one, but only for its tenant: the approve names no keyset and
  no version, so its `keyset_id` and `id` were not compared with the
  operation's plan in PR 2a or PR 2b; since the approve's plan check that
  followed S9b they are, with the plan's `keyset_id` and `version_id`
  (the plan exactly the service's members, "The approve's object, by
  kind" in PR 1b-a's section above). It must also be at
  the revision its write leaves (review of PR 2a): a create's new row at
  revision 1, `enabled` or `disabled` as its body asked; an enable's row
  `enabled` at one past the operation's `expected_revision` (which is
  `--expected-revision`, checked before the approve is sent), the same
  checked successor as a trust source write's (`ExpectedRevision::
  successor`), so an expected revision of 2^63 - 1 has none and no answer
  matches. The expected revision must be one the service gives such an
  operation (second review of PR 2a): 0 for a create, which has no target
  revision (`service/src/trust/keyset.rs`), and from 1 for an enable,
  whose target is a stored row (`trust_keyset_version_revision_check`);
  at any other no answer matches. The trust source kinds had no revision
  check at all; they take the same rule: a `trust_source_create`'s source
  at 1 from 0 (`service/src/trust/source.rs`), a `trust_source_update`'s
  at one past an expected revision from 1 (migration 0004's
  `CHECK (revision >= 1)`), its status either. A mismatch is classified
  as every other approve answer not of its shape: `WriteFailed(Shape)`,
  exit 5 (the approve was sent and may
  have been applied; reconcile with `remote operations get`). The two
  trust source rules (a create at 1 from 0, an update at one past an
  expected revision from 1) are as-built assumptions until TEST's tenant
  trust source approve slice (PR 4) checks them against the real service
  (lead ruling, 2026-12-18; the failure mode is the conservative exit 5). A
  disable is not gated and answers no operation.
- **Exits**: as PR 1a's reads: 1 for the server's catalogue and another
  instance, 6 for a body not of the route's shape; a read is never 5. An
  approve's answer that is not the version its write leaves is 5, as
  above.
- **The command is the verb**: a read is chosen by its family and its
  command (`list` or `get`), never by its flags or their order.
- **The shared bodies**: the fixture `operator/tests/fixtures/
  admin_bodies.v1.json` holds two keyset versions (one expiring and
  enabled, its provenance with a non-ASCII character and a fraction; one
  with no expiry, before the epoch, disabled), checked byte for byte
  against the service's serializer (its unit test in
  `service/src/admin_http/operations.rs`), so a change of the member order
  fails there, and read by the operator's tests as a get, a page and an
  approve's answer.
- **The reconcile texts (round 4)**: with this PR the trust source
  writes' exit-5 texts changed as [1b-b's Messages](#s9b-pr-1b-b-the-trust-source-writes-as-built)
  says in its round 4: the plan hint names `--json`, a create without
  `--acknowledge-widening` says nothing was created, and a create with it
  says neither search is conclusive.
- **Where the code is**: the shape, the window and the page rule in
  `remote/reads.rs` (`Object::keyset_version`, `Page::keyset_versions`,
  the approve's `is_keyset_version`, `in_window`), the routes in
  `remote/route.rs`, the kinds and the revision rule in `remote/decide.rs`
  (`KEYSET_VERSION_KINDS`, `is_applied`, shared with the trust source
  kinds); the commands
  share `remote status`'s binary file.

Left open (tasks §13, "Operator remote keyset-version reads: open"): a
drift check of the copied time range (the approve's `keyset_id` and `id`
against the plan, also left open here, is done since the approve's plan
check that followed S9b, with the plan's parse in
`remote/keyset_write.rs`, `KeysetPlan`); whether the other lists take the stricter `next` and
advance rules; and the service's
re-disable of a disabled version (tasks §13, "Keyset version
re-disable"), which the client does not block.

### S9b PR 2b, the keyset-version writes, as built

Built: `remote keyset-versions create CONN --tenant ID --keyset ID --body
FILE [--acknowledge-widening]`, `enable CONN --tenant ID --keyset ID
--version ID --expected-revision N [--acknowledge-widening]` and `disable
CONN --tenant ID --keyset ID --version ID --expected-revision N`, PR
1b-b's writes over the keyset versions' `POST .../keysets/{keyset}/
versions` and `PATCH .../versions/{version}`. Where the note was silent,
PR 2b decided **(pick)**, or followed the lead's rulings of 2026-12-18:

- **The flow**: as PR 1b-b's, one connection, the instance read then the
  write with `Connection: close`. A create's waits are the keyset version
  create class's (at least 91 s; `--idle-wait` 100 s by default: its
  request deadline is 90 s at the listener's default bounds,
  [Timeouts](#timeouts)), an enable's and a disable's the write class's
  (91 s, 100 s). The time left must cover `--idle-wait` before the write
  is sent, as for every write.
- **The body caps, per route** (open question 11, closed): the create's
  `--body` file is at most 131,072 bytes (the route's
  `KEYSET_UPLOAD_BODY_LIMIT`), read as a trust source's file is to that
  cap (`read_keyset_body`), refused before its scan over it
  (`BodyError::FileTooLarge(131072)`, exit 3), and checked again on the
  raw bytes sent after `,"acknowledge_widening":true` is appended
  (`BodyError::TooLarge(131072)`, exit 3); each message names that cap
  alone. The scanner is the trust sources' (`remote/body.rs`), its cap a
  parameter; a trust source write keeps its 65,536 bytes and its
  messages. The enable and disable `PATCH` (64 KiB) take no `--body`: the
  client builds `{"status":"enabled"|"disabled","expected_revision":N}`,
  with `,"acknowledge_widening":true` for an enable's flag, at most 89
  bytes, so the route's cap cannot be met.
- **The create's body**: its five members (`public_jwks`, `effective_at`,
  `expires_at`, `status`, `provenance`) are the server's to check; the
  client checks the syntax only, as for a trust source, and forwards
  every member as given (one named `status` or `expected_revision`
  included). A top-level `acknowledge_widening` is exit 2: only the flag
  gives it.
- **The acknowledgement**: the service gates every create and every
  enable as a widening, and refuses one without `acknowledge_widening`
  with 422 `widening_not_acknowledged` (a create of a disabled version
  too). As a trust source's gated verb, the client sends an enable without
  `--acknowledge-widening` as given (`{"status":"enabled",
  "expected_revision":N}`) and reports the service's refusal (exit 1, the
  widening hint); it never refuses it locally (the lead's ruling of
  2026-12-18, as for #422: the 422 reaches the caller). A disable never
  sends the member: `--acknowledge-widening` on a disable is a usage
  error (exit 2).
- **A contradictory answer**: the service refuses every create and every
  enable without the acknowledgement before it writes anything
  (`service/src/trust/keyset.rs`, the gate), so any 2xx to one sent
  without the flag (201 or 202 to a create, 200 or 202 to an enable, or
  another) contradicts it: exit 5 (`ReadFailure::Unacknowledged`, "it was
  answered with a 2xx (success) status without --acknowledge-widening,
  which the service never does"), with its own text, which advises no
  retry: "Reconcile first: the service answered this write, sent without
  --acknowledge-widening, with a 2xx (success) status, which it never
  does (it refuses every unacknowledged keyset version create and
  enable), so its outcome is unknown. Do not run this command again now:
  read the keyset's versions with remote keyset-versions list (the same
  --tenant and --keyset, every page) and the tenant's open operations
  with remote operations list --tenant --json (every page), and get
  independent confirmation outside this command (from the tenant's other
  operators and approvers) of what was applied or queued before any
  retry." The same holds once a 2xx status line was received and the
  response then failed (a 204, which the client never takes; a 2xx cut
  off, or with a `Content-Length` over the write's 1 MiB cap):
  `Session::write_seen` returns, with any failure after the write was
  sent, whether what was received began with `HTTP/1.1 2DD `, or was cut
  inside that status once its `2` came (`HTTP/1.1 2`, `HTTP/1.1 20`: no
  other class begins so; a cut before the first digit is not one; the
  review of #425, round 6) (`http::success_status`), and since round 8
  whether that status is the 202, its three digits received
  (`http::seen_status`, `Seen::Pending`); `KeysetWrite::failed` turns
  such a failure of a refused write into the refusal's failure, so the
  lost answer's text (nothing was written) is given only when no 2xx
  status was seen (the review of #425, round 5). A disable is never
  gated: its 200 is checked as any, and a 202 to it, whole or failed
  after `HTTP/1.1 202`, contradicts the service (it applies every
  disable at once, `service/src/admin_http/keysets.rs`, `update`): exit 5
  (`ReadFailure::NeverPending`, "it was answered with a pending (202)
  status, which the service never answers for this write": a disable
  takes no flag, so its text names none, as an operator disable's; it
  was `ReadFailure::UnacknowledgedPending` until after hardening batch
  1), with "Reconcile first: the service answered this disable with a
  pending (202) status, which it never does (it applies every keyset
  version disable at once), so its outcome is unknown." and the same
  reads, confirmation and no retry (round 8).
- **A body the service refuses**: a create's body must hold `status`
  (`"enabled"` or `"disabled"`), `effective_at` (an integer in the form
  the service takes as an `i64`) and `expires_at` (the same, or `null`);
  the service requires all three (`CreateBody`) and refuses a body that
  lacks one or holds one in another form (400 `invalid_request`), and a
  window it refuses (400 `invalid_request`, its `window`, before the
  gate: a time outside `EARLIEST_MICROSECONDS..=LATEST_MICROSECONDS`, an
  `expires_at` not after `effective_at`; the client checks it with the
  keyset version read's own rule, `reads::is_window`). The client still
  sends such a body as it is (the service's 400 reaches the caller:
  exit 1), but a 2xx to it, whole or failed after its status line, a
  202 whose plan echoes the window included, contradicts the service:
  exit 5 (`ReadFailure::Unaccepted`, "it was answered with a 2xx
  (success) status although its body lacks a status, effective_at or
  expires_at in the form the service takes, or a window it refuses,
  which the service never accepts"), with a sibling of the text above
  from the same macro (`contradicted!`): "Reconcile first: the service
  answered this create with a 2xx (success) status, but its body lacks a
  status, effective_at or expires_at in the form the service takes, or a
  window it refuses (it answers such a body 400 invalid_request), so its
  outcome is unknown." and the same reads, confirmation and no retry.
  Without the flag the client gives the unacknowledged text: its
  diagnostic choice, as either refusal contradicts a 2xx; the service
  itself decodes the body first (400), then checks the window (400), and
  only then the gate (422). The client treats as contradictions only the
  refusals its comparison depends on (the acknowledgement, the three
  copied members and the window), not every refusal of the service (a
  `public_jwks` or `provenance` the service would refuse is not checked:
  its 2xx is checked as any answer).
- **The answer**: applied is 201 for a create, 200 for an enable and a
  disable, the object of the keyset version read's exact shape and window
  (PR 2a's), its `tenant_id` the `--tenant` and its `keyset_id` the
  `--keyset` (both pinned), its `revision` 1 for a create (its `id`, the
  server's, not compared), and for an enable or a disable its `id` the
  `--version`, its `status` the one written and its `revision` the
  successor of `--expected-revision` (`ExpectedRevision::successor`, the
  approve's own rule; 2^63 - 1 has none, so no answer is applied; an
  `--expected-revision` below a stored version's 1,
  `ExpectedRevision::is_stored`, which the command line refuses, matches
  no answer either). A created version's `status`, `effective_at` and
  `expires_at` must be the body file's (the service copies them,
  `service/src/admin_http/keysets.rs`): the client takes them from the
  one scan of the file (`body::keyset_body` returns them with the body,
  from the top-level members' spans the syntax check found; there is no
  second scan and no empty fallback), compares all three internally and
  prints none; a body that lacks one, or holds one in a form the service
  refuses, is the refused body above, never a partial comparison.
  Another status or window is exit 5. Pending
  is 202 only, for a create (`trust_keyset_version_create`, the
  operation's `expected_revision` 0) or an enable
  (`trust_keyset_version_enable`, its `expected_revision` the flag's,
  from 1), the operation of the operation read's shape, of the
  `--tenant`, its `outcome` `pending`, its own `revision` 1, and its
  `plan` (a JSON object's text) of `keyset_id` the `--keyset` and, for an
  enable, `version_id` the `--version`; for a create, the same members of
  the body as the plan's `status`, `effective_at_us` and `expires_at_us`
  (`service/src/operation/keyset_plan.rs`). A 202 to a disable is the
  contradiction above, and anything else is exit 5. Output is PR 1b-b's.
- **A trust source create's bounds** (the lead's question on #425): a
  trust source create's applied answer (201) must also have its
  `proof_bounds` an object (`decide::has_bounds`, as an approved create's
  since PR 2a's review): the service answers the bounds the create
  stored. So must an update's full replacement's (round 6 of the review
  of #425: the service answers the object it stored,
  `service/src/admin_http/objects.rs`, `SourceObject`). Only the short
  disable's answer may have `proof_bounds` `null`, and only for a
  disabled source: `disable`, or an update whose body is exactly that
  form (`DisableBody`, `service/src/admin_http/sources.rs`: `status`
  `"disabled"` and `expected_revision`, no other member, so the file's
  one top-level member `status`, the string `disabled`, and no
  `--acknowledge-widening`; `body::update_body` tells it from the same
  scan). An enabled source with `null`, or a `null` to any other update
  body (one that says `disabled` among other members included), is exit
  5. The update and the disable also match no answer for an
  `--expected-revision` below 1, as above.
- **The answer matrix** (round 8 of the review of #425): what the
  service can answer each write, with its lines at the commit this round
  started from (`service/src/`), and the status that contradicts it.
  "Whole or after" means a whole response of that status, or one that
  failed after it (a 2xx: once its `2` came; the 202: once its three
  digits came, so `HTTP/1.1 20` is not one). A write's 4xx and 5xx are
  the catalogue's, as for every write.

  | Write | Flag | The service | Applied | Pending | Contradiction (exit 5) |
  | --- | --- | --- | --- | --- | --- |
  | source create | without | 422 before writing: `trust/write.rs` l.301 (`require_acknowledged` in `authorize_widening_write`, called at `trust/source.rs` l.1431) | never | never | any 2xx, whole or after: `Unacknowledged` |
  | source create | with | the mode table, `trust/write.rs` l.248-280 | 201 | 202 `trust_source_create`, its plan's `name`, `kind`, `exact_issuer` and `status` the body's strings (else `Shape`) | none |
  | source update, full replacement | without | disable-only: applied at once, `trust/source.rs` l.2084-2085; widening: 422, l.2087 | 200 | never | 202, whole or after: `UnacknowledgedPending`; to the status `enabled` (always widening, `update_class`), any 2xx, whole or after: `Unacknowledged` (hardening batch 1) |
  | source update, full replacement | with | disable-only: applied at once; widening: the mode table, l.2088 | 200 | 202 `trust_source_update` | none |
  | source update, the short disable's form (never with the flag) | without | `submit_disable_source`, `admin_http/sources.rs` l.375-381, `trust/source.rs` l.1967-1983 | 200, disabled | never | 202, whole or after: `UnacknowledgedPending` |
  | source disable | refused, exit 2 | as the short disable | 200, disabled | never | 202, whole or after: `NeverPending` (it takes no flag) |
  | keyset version create | without | 400 for a body or window it refuses (`admin_http/keysets.rs`), else 422: `trust/keyset.rs` l.1494 | never | never | any 2xx, whole or after: `Unacknowledged` |
  | keyset version create | with | 400 as above, else the mode table | 201, the body's status and window | 202 `trust_keyset_version_create` | any 2xx to a body or window it refuses: `Unaccepted` |
  | keyset version enable | without | 422: `trust/keyset.rs` l.1850 | never | never | any 2xx, whole or after: `Unacknowledged` |
  | keyset version enable | with | the mode table | 200, enabled | 202 `trust_keyset_version_enable` | none |
  | keyset version disable | refused, exit 2 | `disable_version`, 200 only: `admin_http/keysets.rs` l.396-420 | 200, disabled | never | 202, whole or after: `NeverPending` (it takes no flag) |

  Every other 2xx, or a 2xx of another shape, is `ReadFailure::Shape`
  (exit 5). The client also compares the answer with the request where
  it is cheap: the written status (keyset enable and disable, source
  disable and short disable), a created version's status and window, the
  ids, tenant and revisions. Not compared, for the lead to decide
  (recommendations, nothing built): the service copies every member of a
  source create's body into the row (`CreateBody::into_new`,
  `admin_http/sources.rs` l.140-166) and every one of an update's
  fifteen (`UpdateBody::into_changes`, l.210-231). Comparing `name`,
  `kind` (a create), `exact_issuer` and `status` with the body's is cheap
  (strings the answer renders as written, found by the one scan that
  `keyset_body` already makes) and worth it: `name` is the natural key a
  lost answer is searched by. Built in hardening batch 1 for an applied
  answer (`body.rs`, `Sent`; `SourceWrite::is_applied`): each of those
  members that the body holds as a string, escapes decoded, must be the
  source's, else exit 5 (`Shape`); a member the body leaves out or holds
  as no string is not compared (the service answers such a body 400), nor
  an update's `kind` (immutable: 400). A pending create's plan too, since
  2026-12-19 (`SourceWrite::is_pending`): the service
  builds the plan from the same `NewTrustSource` (`trust/source.rs`
  l.1463, `CreateSourcePlan::new`, `operation/source_plan.rs` l.297-323),
  `name` and `exact_issuer` as the body's strings, `kind` and `status` as
  the stored names (`as_str`, l.210-211, l.243 and l.333), which are the
  only strings the body's readers take (`stored` and `status`,
  `admin_http/sources.rs` l.81-89, `admin_http/keysets.rs` l.88-98, each
  the exact `FromStr` of `persistence/registry/model.rs` l.41-78), and the
  202 answers the stored plan's canonical text (`admin_http/operations.rs`
  l.102). So a create's plan must be JSON text, and each of those members
  that the body holds as a string, escapes decoded on both sides, must be
  the plan's, else exit 5 (`Shape`, the create's reconcile). Not
  compared: an update's plan beyond its `source_id` (the row asked for a
  create's only). Not recommended without a check of the service's
  rendering first: `proof_bounds` (JSON stored and rendered again, its
  member order and number forms may differ), `audiences` and `algorithms`
  (their order and duplicates as stored, not verified). A member the body
  leaves out or holds as no string still makes no 2xx a contradiction
  (as the keyset create's `Unaccepted` does): `Unaccepted`'s texts name
  the keyset create's members, so a trust source's would need texts of
  its own (the row "Operator remote trust-source writes: a body the
  service refuses").
- **Messages**: exit 1 adds the widening hint (create, enable, sent
  without `--acknowledge-widening`: since S9b PR 3), the
  stale hint (enable, disable, naming `remote keyset-versions get`) and
  the conflict hint (create: find it by its window, its `effective_at` and
  `expires_at`, in `remote keyset-versions list --tenant --keyset`). Exit
  5's `Reconcile first:` follows round 4 of PR 1b-b's text (PR 2a's
  review) and round 5 (the review of #424, below):
  - A create or an enable without `--acknowledge-widening` whose answer
    was lost: the service refuses every keyset version create and enable
    before it writes anything (`widening_not_acknowledged`, a create of a
    disabled version too), so the text says nothing was created (enabled)
    by this command and no operation is pending from it, and to review
    the write and run it with the flag if it is intended: "Without
    --acknowledge-widening the service refuses every keyset version
    enable before it writes anything, so nothing was enabled by this
    command and no operation is pending from it. If the enable is
    intended, review it, then run it with --acknowledge-widening." (the
    create's: "create", "created"). It names no search, no read and no
    settle wait. A 2xx status to such a write, whole or failed after its
    status line, is the contradictory answer above.
  - Every other write settles first (at least the request deadline, 90 s
    for a create, 90 s for an enable and a disable, plus `--idle-wait`),
    the wait a minimum, not proof, the reads repeated and the write run
    again only if both rounds agree.
  - With the flag, the open operations first, listed with `--json` (the
    text output escapes a character outside printable ASCII as `\u{fc}`,
    which is not JSON, so only `--json`'s `plan` decodes): a pending
    create whose plan holds the `--keyset` and the body's values is an
    equivalent proposal, matched by decoding `plan`, then its
    `public_jwks` and `provenance` (JSON text again), and comparing as
    JSON values the body's `effective_at` and `expires_at` with the
    plan's `effective_at_us` and `expires_at_us`, its `status` and
    `provenance` by name, and its `public_jwks` with the plan's server
    projection (keys sorted by `kid`, only `alg`, `crv`, `e`, `n`, `x`,
    `y`, `kid` and `kty`); the plan adds `version_id`, `keyset_id`,
    `fingerprint`, `allowed_algorithms` and `requester_credential_id`. A
    pending enable at `--expected-revision` whose decoded plan holds the
    `--version` and the `--keyset` is one too.
  - An acknowledged create is then looked for in `remote keyset-versions
    list`. A version has no natural key, and the client cannot compute
    its fingerprint (the server's), so a lost answer is matched on the
    body's window (`effective_at`, `expires_at`) only, not on its status:
    an enable or a disable may have changed it since (a version is never
    deleted and its window, keys and provenance are never rewritten).
    Neither search is conclusive: a version of the window may be another
    write's (two creates can share a window), and an empty search does
    not show that no create commits later, so the text asks for
    independent confirmation outside the command (from the tenant's
    other operators and approvers) that no such version was created; and
    the service has no idempotency key, so the text says a repeated
    create makes another version even if this one was created: "...
    matched on this body's window (effective_at and expires_at) only, not
    on its status, which a later enable or disable may have changed
    since. ... The service has no idempotency key: running this create
    again makes another version even if this one was created."
  - An acknowledged enable or a disable reads the version: at
    `--expected-revision`, not applied (an acknowledged enable's: with no
    equivalent proposal, "had not applied when read"); past it with the
    status written, done by this or another write; past it with another
    status, reviewed. A disable is never gated.
  - Round 5: an acknowledged create's and enable's text ends "Before
    running this command again, confirm that the original request has
    settled and that it neither applied nor queued the write: these reads
    can each precede a delayed commit, and a pending proposal appears in
    the operations list only after its commit (a pending create leaves no
    version). If that cannot be established, do not run this command
    again." (an enable's parenthesis: "a pending enable leaves the
    revision unchanged"). The texts without the flag and the disable's do
    not.

  No hint names a value of the body. A write the server answered whose
  output cannot be written is exit 3 with its own neutral line (or 5), as
  PR 1b-b's.
- **Redaction**: no message or hint holds a byte of the body file, the
  endpoint, a path or a key file's contents. An applied write's output
  is the server's version object, printed as a get prints it: its
  `provenance` included (for a create, the body's, which the service
  copies; the round trip is tested with the shared fixture's provenance,
  of a character outside ASCII), never a key (a version object holds
  none). A pending write's output is the operation's `operation_id`,
  `request_digest`, `expected_revision` and `expires_at` (with `--json`,
  those and `result`), never its `plan`, which holds the server's
  projection of the keys and the provenance; `remote operations
  list|get|approve` show the plan as received. The tests put a
  distinctive value in the keys and in the provenance of the body and
  check that no run prints either (success, a pending answer, each
  refusal and exit, exit 5, exit 3), the answers built in the tests
  carrying a provenance of their own; the round trip's body keeps the
  key's value, which its output does not show.
- **Where the code is**: `remote/keyset_write.rs` (the flow and the
  answer checks, sharing `source_write.rs`'s answer classifier and
  helpers), the routes in `remote/route.rs`
  (`keyset_version_create`, `keyset_version_patch`), the cap in
  `remote/body.rs` (`keyset_body`, `MAX_KEYSET_BODY_BYTES`), the file read
  in `remote/credential.rs` (`read_keyset_body`), the waits in
  `remote/config.rs`; the commands share `remote status`'s binary file.
- **Tests**: an applied create's and an enable's answer in the operator's
  integration and CLI tests is the shared fixture's version
  (`keyset_version_open`, a new row at revision 1, for a body of its
  status and window; `keyset_version`, enabled at 2 for an enable at 1,
  and at revision 1 for the CLI's round trip of a body of its status,
  window and provenance), the serializer's bytes; a disable's, and every
  answer of another revision, status, ID or window, is built in the
  test.

Left open (tasks §13, "Operator remote keyset-version writes: what 2b
left open"): the approve's `keyset_id` and `id` against the plan (the
approve's answer was checked for its shape, tenant, window and revision
since PR 2a's review, but not against the plan, as the answer check took
no plan; done since the approve's plan check that followed S9b, which
carries the reviewed plan into that check) and a real-router test of the
two routes.

### S9b PR 3, the instance security policy commands, as built

Built: `remote instance-security-policy get CONN` and `remote
instance-security-policy update CONN --widening-second-approver
true|false --expected-revision N [--acknowledge-widening]`, PR 2a's read
and PR 2b's write over `GET` and `PATCH /admin/v1/instance-security-policy`
(`service/src/admin_http/policy.rs`, `service/src/operation/toggle.rs`).
Where the note was silent, PR 3 decided **(pick)**:

- **The read**: one object, no ID flag (`--tenant` and every other ID
  flag are exit 2). The policy is of exactly six members, in this order:
  `instance_id` (a string, which must be the `--instance-id`: the same
  connection's instance read compared it with the service's),
  `widening_second_approver` and `single_actor_mode` (booleans),
  `audit_sink_config_digest` (lowercase hex of whole bytes, non-empty, or
  `null`: the service writes `crate::hex::lowercase` of a digest of at
  least one byte), `audit_sink_validated_at` (`null`, or a time of the
  stored range, and then only with a digest) and `revision` (from 1: the
  row's `CHECK (revision >= 1)`). The audit sink pair is the store's:
  "only a configured sink can have been validated"
  (`service/migrations/0002_foundation.sql` l.169-170, `CHECK
  (audit_sink_validated_at IS NULL OR audit_sink_config_digest IS NOT
  NULL)`), and a validation time is within
  `service/migrations/0007_registry_shape.sql` l.69-72 (from `4714-11-24
  00:00:00+00 BC` to `294247-01-10 04:00:54.775806+00`, the client's
  `EARLIEST_MICROSECONDS` and `LATEST_MICROSECONDS`, the keyset version
  window's own bounds). A configured sink not yet validated (a digest,
  `null` time) is valid. One check (`reads::is_sink`) serves the read and
  a write's or an approve's object. Any other shape, another instance's
  policy included, is exit 6. It is printed as every get prints its
  object (`remote/reads.rs`, `Object::policy`).
- **The write**: as a keyset version enable's, one connection, the
  instance read then the write with `Connection: close`, the write
  class's waits (91 s at least, `--idle-wait` 100 s by default). The body
  is the client's own, exactly
  `{"widening_second_approver":<bool>,"expected_revision":N}`, with
  `,"acknowledge_widening":true` for the flag (`route.rs`,
  `instance_security_policy_update`); `--widening-second-approver` is
  `true` or `false` exactly (any other value, another case included, is
  exit 2), and `--expected-revision` is from 1 (0 is exit 2 before any
  connection, `ExpectedRevision::is_stored`: the row starts at 1).
- **The acknowledgement**: setting the second approver off always widens
  (whatever the current value), and the service refuses it without
  `acknowledge_widening` (422 `widening_not_acknowledged`) after the
  authorization and before the policy row's lock or any write
  (`toggle.rs` l.247-252). As for a keyset version enable, the client
  sends the toggle off without the flag as given and reports the
  service's refusal (exit 1, the widening hint); it never refuses it
  locally. The toggle on needs no acknowledgement, and its 422 (which
  the service never answers) has no hint, nor has a 422 to the toggle
  off sent with the flag.
- **The answer**: applied is 200 only, under `single_actor_mode`
  (`toggle.rs` l.254-263): the policy of the read's exact shape, its
  `instance_id` the `--instance-id`, its `widening_second_approver` the
  value sent and its `revision` the successor of `--expected-revision`;
  its `single_actor_mode` is checked for its type only (lead ruling: the
  object is the read after the write, and the mirrored mode can change
  between the decision and that read). Pending is 202 only (l.264-277):
  the operation of the operation read's shape, the instance's
  (`tenant_id` `null`), of kind `instance_security_policy_update`,
  `outcome` `pending`, its own `revision` 1, its `expected_revision` the
  flag's, and its `plan` (a JSON object's text) exactly the service's two
  members (`TogglePlan::to_plan`): `requester_credential_id`, a non-empty
  string compared with nothing, and `widening_second_approver`, the value sent.
  Anything else is exit 5 (`ReadFailure::Shape`). The output is PR 2b's:
  the policy as the get prints it, then `result: applied`; or the
  pending lines.
- **The answer matrix** (as PR 2b's, at the commit this PR started from):

  | Toggle | Flag | The service | Applied | Pending | Contradiction (exit 5) |
  | --- | --- | --- | --- | --- | --- |
  | to `false` | without | 422 before writing: `toggle.rs` l.250-252 (`require_acknowledged`) | never | never | any 2xx, whole or after: `Unacknowledged` |
  | to `false` | with | the mode: `toggle.rs` l.254-277 | 200, the policy of `false` at N + 1 | 202 `instance_security_policy_update`, plan `false` | none |
  | to `true` | without or with | the mode, as above | 200, the policy of `true` at N + 1 | 202, plan `true` | none |

  A 202 is not a contradiction for the toggle on or an acknowledged
  toggle off: the service queues either whenever the instance is not in
  single actor mode. A 202 to the unacknowledged toggle off is one (exit
  5, `Unacknowledged`): the service refuses it before it queues anything.
  Every other 2xx, or a 2xx of another shape, is `ReadFailure::Shape`
  (exit 5). Not compared: `single_actor_mode` beyond its type; a pending
  plan's `requester_credential_id` (the
  requester's own credential, which the client cannot know); the audit
  sink's `audit_sink_config_digest` and `audit_sink_validated_at` beyond
  their shape and the store's pairing and range (the toggle does not
  write them); and any other instance state.
- **Answers the service never gives, left out** (the review's sweep,
  round 2): each is an answer the service can give, or one the client
  cannot tell from one it can. An applied 200 whose policy has
  `single_actor_mode` `false`: the service applies only when the row it
  locked is in single actor mode and its update does not write the mode,
  but the object is the read after the write, and the mirrored mode can
  change between the decision and that read; an exit 5 on that race is
  worse than the contradiction it would catch (lead ruling). A 202
  under single actor mode: the
  pending operation carries no mode, and the mode may have changed since
  the client last read it. A 2xx to a stale `--expected-revision`: the
  client does not know the current revision (the write reads nothing
  first), and a revision of 0 is exit 2 before any connection. An applied
  200 to the value the policy already holds: the service applies it and
  raises the revision (the reconcile text says so). A 200 where a 202 was
  expected, or the reverse: the client does not know the mode before it
  writes.
- **The approve of a toggle** (`remote operations approve` of an
  `instance_security_policy_update`; [S9b PR 1b-a, the writes, as
  built](#s9b-pr-1b-a-the-writes-as-built), "The approve's object, by
  kind"): its `object` must be of the policy read's exact shape, its
  `widening_second_approver` the plan's (the plan in its exact two-member
  form, else exit 5) and its `revision` the operation's
  `expected_revision` plus one (from 1). Its `instance_id` was not
  compared in PR 3 (the approve's answer check took no `--instance-id`,
  and the same connection's instance read compared the server's with
  it); since the approve's plan check that followed S9b, `decide` passes
  `--instance-id` down and the policy's `instance_id` must be it (an
  answer checked alone, `Decision::answer_planned`, compares none). The
  toggle's operation is the instance's alone (the service refuses its
  kind under a tenant, `service/src/operation/mod.rs`, `requester_role`;
  since S9b PR 4b the check covers every such kind, `INSTANCE_KINDS`),
  so an approve, cancel or reject of it with `--tenant` is never sent:
  exit 1 after the review, `Mismatch::Scope` ("the operation's kind is
  the instance's alone, and the decision has --tenant"), checked before
  the approve's digest, revision and outcome. The client has no such
  check for the tenant kinds without `--tenant` (a tenant's operation is
  read only under its tenant, so the read already pins its scope).
  `single_actor_mode` is not required to be either value (an approve is
  the path when the mode is off, and the mode may have changed since).
- **Messages**: exit 1 adds the widening hint ("this write widens access:
  review it, then repeat with --acknowledge-widening") for a
  `widening_not_acknowledged` to the toggle off sent without
  `--acknowledge-widening` only (`PolicyWrite::is_unacknowledged`: with
  the flag given, or to the toggle on, the service's 422 is printed
  without it, as the hint would repeat what was done; since S9b PR 3 the
  trust source and keyset version writes guard theirs the same way), and
  the stale hint for
  `stale_revision`: "if an earlier attempt of this write may have
  committed, read the policy and compare its revision and
  widening_second_approver before writing again (remote
  instance-security-policy get)". Exit 5's `Reconcile first:`:
  - The toggle off without `--acknowledge-widening` whose answer was lost
    before any 2xx status: "Without --acknowledge-widening the service
    refuses every toggle of widening_second_approver to false before it
    writes anything, so nothing was changed by this command and no
    operation is pending from it. If the toggle is intended, review it,
    then run it with --acknowledge-widening." No wait, no read.
  - A 2xx to it, whole or failed after its status line: the
    `contradicted!` text, its scope the instance's: "Reconcile first: the
    service answered this toggle to false, sent without
    --acknowledge-widening, with a 2xx (success) status, which it never
    does (it refuses every unacknowledged toggle to false), so its
    outcome is unknown. Do not run this command again now: read the
    policy with remote instance-security-policy get and the instance's
    open operations with remote operations list --json (every page), and
    get independent confirmation outside this command (from the
    instance's other operators and approvers) of what was applied or
    queued before any retry."
  - Every other toggle: settle (90 s plus `--idle-wait`, a minimum, not
    proof, both rounds to agree), read the policy and compare its
    `revision` and `widening_second_approver`, and list the instance's
    open operations with `remote operations list --json` (without
    `--tenant`): a pending `instance_security_policy_update` at
    `--expected-revision` whose decoded plan holds the value sent is an
    equivalent proposal. The toggle has no idempotency key, and one to
    the value the policy already holds still raises its revision by one,
    so a revision past `--expected-revision` does not prove this request
    applied. The text ends with round 5's clause ("a pending toggle
    leaves the revision unchanged").

  A toggle the server answered whose output cannot be written is exit 3
  with its own line ("the server answered the instance security policy
  update, but its output cannot be written: list the instance's open
  operations (remote operations list) and read the policy (remote
  instance-security-policy get) before writing again"), or 5.
- **Where the code is**: `remote/policy_write.rs` (the flow, the answer
  checks and `toggle_plan`, shared with `decide.rs`), the routes in
  `remote/route.rs`, the shape in `remote/reads.rs`; the commands share
  `remote status`'s binary file.
- **Tests**: the read's and an applied toggle's policy, and a pending
  toggle off, are the shared fixture's (`policy`, `policy_open`; the
  service's own serializer, `admin_http/operations.rs`,
  `the_shared_bodies_are_the_serializers_output`), the pending toggle on
  its `operation_instance`; an answer of another value, revision or
  instance is built in the test.

### S9b PR 4a, the egress allowlist reads, as built

Built: `remote egress-allowlist list CONN [--after ID]` and `remote
egress-allowlist get CONN --entry ID`, PR 2a's reads over the instance
egress allowlist's two `GET` routes (`/admin/v1/egress-allowlist` and
`.../egress-allowlist/{entry}`, `service/src/admin_http/egress.rs`, for an
instance `security_admin`). The writes (`POST`, and the `PATCH` of an
enable or a disable) are a later PR (4b) and have no command: `create`,
`enable`, `disable` and every other command of the family are exit 2.
Where the note was silent, PR 4a decided **(pick)**:

- **The family and its flags**: `egress-allowlist`, no `--tenant` (an
  entry is the instance's; since T11.2 the list takes `--tenant` for the
  tenant view, [T11.2, the tenant view of the egress allowlist, as
  built](#t112-the-tenant-view-of-the-egress-allowlist-as-built)); the
  get's `--entry`, required, a path value as every ID flag
  ([HTTP](#http)), so its path segment needs no encoding; the list's
  `--after`, as every list's. A list sends no `limit`, as every list
  (lead ruling, 2026-12-18), so there is no `--limit` (exit 2, `has no
  flag --limit`), and the server's default page (100) is read.
- **The entry's shape**: exactly the five members of the service's
  `EgressEntryObject` (`service/src/admin_http/objects.rs`), in its
  order: `id` (a string of 1 to 255 bytes since S9b PR 4b, the column's
  bounds: `CHECK (id <> '')`, `service/migrations/0002_foundation.sql`
  l.311, and `egress_allowlist_entry_id_octet_length_check`,
  `service/migrations/0005_operator.sql` l.65-66; its `egr_` prefix is not
  read, IR-023 and IR-024), `purpose` (`oidc_discovery`, `jwks` or
  `token_review`, the stored names of `EgressPurpose`),
  `exact_destination` (since S9b PR 4b, a string the column can hold,
  `service/migrations/0002_foundation.sql` l.321-323: 1 to 2048 bytes,
  the client's copy of the service's `MAX_DESTINATION_BYTES`,
  `service/src/admin/egress.rs`, with no ASCII whitespace, the column's
  `[:space:]` under `COLLATE "C"`, and no control character, its
  `[:cntrl:]`, U+0000 to U+001F and U+007F to U+009F; `is_destination`
  in `remote/reads.rs`), `status` (`enabled` or `disabled`) and
  `revision` (an integer from 1, as every stored revision). No other
  check of the destination: the URL rule (`is_valid_destination`) is the
  service's, and the client prints the value as received. A get's `id`
  must be the `--entry`. A page's `next`, its last `id`, must also be a
  cursor the client can send back (1 to 128 bytes of `0-9`, `a-z`, `_` and
  `-`), so a page that ends at an `id` of 129 to 255 bytes with a `next`
  is refused. Anything else is exit 6.
- **The page**: `{"egress_allowlist":[...],"next":...}`, each element of
  that shape, under the 1 MiB cap, with the versions page's rule: its IDs
  strictly increasing byte-wise and each above `--after` (the store lists
  `id > after` by ID), its `next`, when not `null`, its last element's
  `id`, so a `next` on an empty page is refused (one rule, `advances` in
  `remote/reads.rs`, now shared by the two pages). The service sets `next`
  when the page is full (`operations::next`), not only when an entry
  follows, so a full last page carries a `next` and the page after it is
  empty with `null`; the rule takes both. A `next` that starts with `--`
  stays refused as for every list.
- **Output**: as every read's: `egress_allowlist: N`,
  `egress_allowlist[I].NAME: value`, `next:` and `result: ok`, or a get's
  `NAME: value` lines; with `--json` one JSON object. The destination is
  a string as any other: quoted, a quote, a backslash, a control character
  or a character outside printable ASCII escaped (`\u{e9}` in text,
  `\u00e9` in JSON). No error prints a byte of the answer or of the
  command line.
- **Exits**: as every read's: 0, 1 for the server's catalogue (403 for a
  caller without the instance `security_admin` role, 404 for an entry that
  does not exist) and another instance, 3 for an output that cannot be
  written (no line says anything committed: a read commits nothing), 6
  for a body not of the route's shape; never 5.
- **The shared bodies**: `egress_entry` (a `jwks` entry whose destination
  holds a quote, a backslash and a non-ASCII character, at revision 3) and
  `egress_page` (two entries, `oidc_discovery` disabled and `token_review`
  enabled, `next` the second's ID) in `operator/tests/fixtures/
  admin_bodies.v1.json`, compared byte for byte with the service's
  serializer in `the_shared_bodies_are_the_serializers_output`
  (`service/src/admin_http/operations.rs`; the page built by a test-only
  helper of `egress.rs`, as the private `EntriesPage` has no other
  constructor) and read by the operator's tests as a get and a page.
- **Where the code is**: the shape and the page rule in `remote/reads.rs`
  (`Object::egress_entry`, `Page::egress_allowlist`, `advances`), the
  routes in `remote/route.rs` (`egress_allowlist_list`,
  `egress_allowlist_entry`); the commands share `remote status`'s binary
  file.

Left open: the writes (S9b PR 4b) and the approve's check of an
`egress_allowlist_entry_create` or `_enable` object, which `decide.rs`
does not yet know. Both are built since PR 4b ([S9b PR 4b, the egress
allowlist writes, as
built](#s9b-pr-4b-the-egress-allowlist-writes-as-built)).

### S9b PR 4b, the egress allowlist writes, as built

Built: `remote egress-allowlist create CONN --purpose P
--exact-destination URL --status S [--acknowledge-widening]`, `remote
egress-allowlist enable CONN --entry ID --expected-revision N
[--acknowledge-widening]` and `remote egress-allowlist disable CONN
--entry ID --expected-revision N`, over the allowlist's `POST` and the
entry's `PATCH` (`service/src/admin_http/egress.rs`,
`service/src/admin/egress.rs`), one connection each as every write's:
the instance read, then the write with `Connection: close`, the write
class's waits (`WRITE_IDLE_WAIT`, `MIN_WRITE_WAIT`). Where the note was
silent, PR 4b decided **(pick)**:

- **The bodies are the client's own**, built from the flags as the policy
  update's (no `--body` file): a create sends exactly
  `{"purpose":P,"exact_destination":D,"status":S}`, with
  `,"acknowledge_widening":true` for the flag; an enable exactly
  `{"status":"enabled","expected_revision":N}` (and the flag's member), a
  disable exactly `{"status":"disabled","expected_revision":N}` (no flag:
  a disable never widens). `--purpose` is `oidc_discovery`, `jwks` or
  `token_review` and `--status` `enabled` or `disabled`, else exit 2;
  `--expected-revision` from 1 (0: exit 2). The destination must be UTF-8
  (else exit 2) and is written as a JSON string with the escapes of the
  canonical writer (`push_string`), every other character as is; its
  rule (`is_valid_destination`) is the service's alone, and its 400 is
  exit 1. A body over 64 KiB (the route's bound) is exit 3 before any file
  is read or connection made.
- **No leak of the destination**: no message, hint or reconcile text
  holds the destination (or any value of the command line); a conflict's
  hint says to find the entry "by its purpose and exact_destination", the
  reconcile names the flags. An applied entry is printed as received, as
  a get prints it.
- **The order of the service's refusals** (`service/src/admin/egress.rs`,
  read for this PR): a create is checked by the request layer (400),
  then authorization (403), then the gate (`widening_mode`): without
  `acknowledge_widening` every create (a disabled one too) and every
  enable is refused 422 before any entry is read; then the destination
  rule (400), then, applied, the unique pair (409 `conflict`) or, gated,
  the pending operation. An enable reads the entry (404, a stale revision
  409 `stale_revision`, a stored destination the rule now refuses 409
  `conflict`) before it writes or queues. A disable is never gated and
  never acknowledged: 200 applied only.
- **The answer matrix** (anything else of a 2xx is exit 5 of the route's
  shape):

  | Write | Without the flag | With the flag | Applied (exit 0) | Pending (exit 0) |
  |---|---|---|---|---|
  | create | 2xx: exit 5, contradiction (a complete answer to a destination the column cannot hold, either way: exit 5, the route's shape's message, the same reads) | 201 or 202 | 201, the entry: `purpose`, `exact_destination`, `status` those sent, `revision` 1, `id` of 1 to 255 bytes | 202, `egress_allowlist_entry_create`, `tenant_id` `null`, `pending`, own `revision` 1, `expected_revision` 0, plan of the five members, its `purpose`, `exact_destination`, `status` those sent, `entry_id` and `requester_credential_id` of 1 to 255 bytes with no NUL |
  | enable | 2xx: exit 5, contradiction | 200 or 202 | 200, `id` the `--entry`, `enabled`, `revision` `--expected-revision` plus one | 202, `egress_allowlist_entry_enable`, `tenant_id` `null`, `pending`, own `revision` 1, `expected_revision` `--expected-revision`, plan of the five members, its `entry_id` the `--entry`, `purpose` and `status` stored names, destination one the column can hold (`is_destination`: 1 to 2048 bytes, no ASCII whitespace, no control character), `requester_credential_id` of 1 to 255 bytes with no NUL |
  | disable | (no flag) | (no flag) | 200, `id` the `--entry`, `disabled`, `revision` `--expected-revision` plus one | 202: exit 5, contradiction |

  A contradiction holds whole or cut after the status line, as for the
  keyset version writes: a 2xx to a create or an enable without the flag
  is `ReadFailure::Unacknowledged`, a 202 to a disable, which takes no
  flag, `ReadFailure::NeverPending` (its text names no flag). Before
  both, a complete 2xx answer to a create whose `--exact-destination` the
  column cannot hold (`is_destination`: empty, over 2048 bytes, or with an
  ASCII whitespace or a control character), with the flag or without, is
  exit 5 of the route's shape (`ReadFailure::Shape`, "its response is not
  of the route's shape"), not the contradiction's message; its outcome is
  unknown all the same, so the lines after it say to read before any
  retry, never that nothing was created: without the flag the
  contradiction's reads (`EGRESS_CONTRADICTED`: the allowlist and the
  instance's open operations), with it the create's reconcile (settle,
  then the open operations and the allowlist). The client knows the
  service refuses such a
  destination (400 `invalid_request` from its `is_valid_destination`; 422
  `widening_not_acknowledged` first without the flag), so a 2xx is an
  answer the service cannot give. A response cut after its 2xx status
  line is not complete and is not checked so: it keeps its true cause,
  as for any destination (with the flag, the cut, exit 5 with the
  create's reconcile; without it, the contradiction). Not
  compared: an applied enable's or disable's
  `purpose` and `exact_destination` (the client read nothing before);
  a pending enable's plan's other members (the stored entry's, so the
  approver sees which destination becomes reachable); every plan's
  `requester_credential_id`.
- **Refusals** (exit 1): `widening_not_acknowledged` adds the widening
  hint only to a create or an enable sent without the flag (never to a
  disable); `conflict` to a create adds "if an earlier create may have
  committed, find it by its purpose and exact_destination (remote
  egress-allowlist list)"; `stale_revision` to an enable or a disable
  adds the hint to read the entry (`remote egress-allowlist get`); 404,
  400 and an enable's `conflict` (its stored destination refused) add
  nothing.
- **Reconcile (exit 5)**, as the keyset version writes' rounds 3 to 5:
  settle first; a create or an enable without the flag whose answer was
  lost before a 2xx did nothing; with the flag, list the instance's open
  operations with `--json` (no `--tenant`) and decode the plan, then read
  the entry (`remote egress-allowlist get`, an enable, a disable) or look
  for a create in the allowlist by its purpose and exact_destination. The
  service has no idempotency key, and it queues a pending create before
  it reads the unique pair (`service/src/admin/egress.rs`,
  `create_egress_entry`): a repeated create applied at once is refused
  (`conflict`), and one with the gate on (a second approver, not
  single-actor) queues another open operation (202), even when the entry
  exists, whose approve is then refused (409 `not_approvable`). So the
  entry and the open operations are found first, and the create is not
  run again until the first one's outcome is established. A write
  with the flag is run again only once the request is confirmed settled
  and to have neither applied nor queued it. An output that cannot be
  written after the answer is exit 3 with the line to list the open
  operations and read the allowlist.
- **The approve's check** (`decide.rs`): for `egress_allowlist_entry_create`
  and `_enable`, the approve's `object` must be of the entry's shape, its
  `id` the plan's `entry_id`, its `purpose` and `exact_destination` the
  plan's, the plan the exact five members (else exit 5); a create's
  `status` the plan's and `revision` 1 from `expected_revision` 0; an
  enable's `status` `enabled` and `revision` the operation's
  `expected_revision` plus one (from 1, none at 2^63 - 1). An approve
  refused on the plan (409 `not_approvable`: the destination rule, or the
  pair another entry's since the request) is exit 1. `Mismatch::Scope`
  now covers every kind the service makes only without a tenant
  (`requester_role` in `service/src/operation/mod.rs`): the policy
  update, the two egress kinds and the four operator kinds
  (`INSTANCE_KINDS`): a decision of one with `--tenant` is never sent.
- **The keyset version's `id`** (a fix to PR 2a's shape): a string of 1
  to 255 bytes, as an entry's (`trust_keyset_version_id_octet_length_check`,
  `service/migrations/0004_trust_binding_grant.sql` l.96-98), so a page
  or a get with an empty `id`, or one over 255 bytes, is exit 6. No
  shared body or test used such a keyset version `id`.
- **The entry's `id` and destination** (a fix to PR 4a's shape, review of
  PR 4a): an entry's `id` is 1 to 255 bytes and its `exact_destination`
  one the column can hold (1 to 2048 bytes, no ASCII whitespace, no
  control character), [as PR 4a's section now
  says](#s9b-pr-4a-the-egress-allowlist-reads-as-built); an egress plan's
  `exact_destination` is held to the same rule, and its `entry_id` and
  `requester_credential_id` to 1 to 255 bytes (the entry's column, and
  `admin_credential_id_octet_length_check`,
  `service/migrations/0005_operator.sql` l.112-114) with no NUL
  (`is_stored_id`, since the review of #430). Anything else, in a read,
  a write's answer or an approve's object, is exit 6 or 5 as before.
- **The shared bodies**: `operation_egress_create` (a pending create at
  0, its destination one the service's rule takes, as every applied or
  queued create's, `is_valid_destination` asserted in the service test;
  the body's escaping of a quote, a backslash and a non-ASCII character is
  checked on a create the service refuses, 400) and
  `operation_egress_enable` (a pending enable of `egr_1`
  at 1), each plan the service's `EgressEntryPlan::to_plan` and its real
  digest, compared byte for byte in
  `the_shared_bodies_are_the_serializers_output`.
- **Where the code is**: `remote/egress_write.rs` (`EgressWrite`,
  `EgressPlan`, `write_egress`), the routes in `remote/route.rs`
  (`egress_allowlist_create`, `egress_allowlist_patch`), the purpose in
  `remote/config.rs` (`EgressPurpose`), the approve's check in
  `remote/decide.rs`; the commands share `remote status`'s binary file.

### T11.2, the tenant view of the egress allowlist, as built

Built: `remote egress-allowlist list CONN --tenant ID [--after ID]`, the
read of the tenant view of the instance's egress allowlist, `GET
/admin/v1/tenants/{tenant}/egress-allowlist` (public-api §7.1;
`service/src/admin_http/egress.rs`, `list_tenant`), for the tenant's
`trust_admin` or `auditor`. Where the note was silent, this PR decided
**(pick)**:

- **The command**: the list's `--tenant`, optional, as `remote operations
  list`'s: without it the instance's page (PR 4a, unchanged), with it
  the tenant view. A path value as every ID flag. The get takes no
  `--tenant` (exit 2, `has no flag --tenant`): the contract has no
  tenant read of one entry. No new family: the entries are the same
  instance-global rows, and the family's reads stay together.
- **The entry's shape**: exactly four members, the instance entry's
  without `revision`, in its order: `id`, `purpose`,
  `exact_destination` and `status`, each checked as in PR 4a
  (`EGRESS_VIEW` in `remote/reads.rs`). Nothing is pinned to `--tenant`:
  an entry names no tenant. An element with a `revision`, or any other
  member, is exit 6, and so is the view's page read without `--tenant`
  (each route's page is read with its own shape only).
- **The page**: `{"egress_allowlist":[...],"next":...}`, the instance
  page's member name and rule (`advances`; the service sets `next` when
  the page is full), under the same 1 MiB cap; a list sends no `limit`.
- **Output and exits**: as every read's (PR 4a's): the same lines without
  `revision`; 1 for the server's catalogue (403 for a caller without the
  tenant's `trust_admin` or `auditor` role, an instance `security_admin`
  included), 3 and 6 as every read's; never 5.
- **The shared body**: `tenant_egress_page` (the two entries of
  `egress_page` as the view pages them, `next` the second's ID) in
  `operator/tests/fixtures/admin_bodies.v1.json`, compared byte for byte
  in `the_shared_bodies_are_the_serializers_output` (built by the
  test-only `egress::tests::view_page`) and read by the operator's tests.
- **Where the code is**: the shape and the page in `remote/reads.rs`
  (`EGRESS_VIEW`, `Page::tenant_egress_allowlist`), the route in
  `remote/route.rs` (`tenant_egress_allowlist_list`); the command shares
  `remote status`'s binary file.

### S9b PR 5a, the operator, credential and role binding reads, as built

Built: `remote operators list CONN [--after ID]`, `remote operators get
CONN --operator ID`, `remote credentials list CONN --operator ID [--after
ID]`, `remote credentials get CONN --operator ID --credential ID`,
`remote operator-roles list CONN [--after ID]` and `remote operator-roles
get CONN --binding ID`, PR 2a's reads over the six `GET`s of
`service/src/admin_http/operators.rs` (`/admin/v1/operators`,
`.../operators/{admin}`, `.../operators/{admin}/credentials`,
`.../credentials/{credential}`, `/admin/v1/operator-roles` and
`.../operator-roles/{binding}`), each an instance `security_admin`'s. The
writes (an operator's enrolment and disable, a credential's add and
revoke, a binding's create, enable and disable) are later PRs (5b to 5d)
and have no command: `create`, `enroll`, `add`, `disable`, `enable`,
`revoke` and every other command of the three families are exit 2 (since
PR 5b, but for `remote operator-roles create`, `enable` and
`disable`; since PR 5c, but for `remote operators disable` and `remote
credentials revoke` too). Where
the note was silent, PR 5a decided **(pick)**:

- **The families and their flags**: `operators`, `credentials` and
  `operator-roles` (the route's segment), no `--tenant` (each is the
  instance's). `--operator` names the operator (`{admin}`): the operators
  get's ID, and required by both credentials reads, whose routes exist
  only under an operator; `--credential` and `--binding` are the other
  gets' IDs. Each is a path value ([HTTP](#http)), in either form. A list
  sends no `limit` (no `--limit`, exit 2) and takes `--after` alone.
- **The shapes**, each exactly the members of the service's object
  (`service/src/admin_http/objects.rs`), in its order, anything else exit
  6:
  - an operator (`OperatorObject`): `id`, 1 to 255 bytes (the column's
    `CHECK (id <> '')` and octet length, `service/migrations/
    0005_operator.sql` l.102-104; its prefix not read, IR-023 and IR-024;
    its `id` and every `admin_id` reference also refuse the reserved actor
    ids the service excludes (exactly `deployment_operator`, or a
    `recovery_key:` prefix, compared byte for byte, `0009_reserved_ids_and_dormant_grants.sql`
    l.14-31; `recovery_key` alone is valid), and every stored id refuses an
    embedded NUL, which the database cannot store; each is exit 6);
    `status`, `enabled` or `disabled` (l.105); `created_at`, an integer of
    microseconds in the service's range of times (`service/migrations/
    0007_registry_shape.sql` l.99-102), as a keyset version's times;
  - a credential (`CredentialObject`): `id` and `admin_id`, 1 to 255 bytes
    each (`0005_operator.sql` l.112-118), the `admin_id` the
    `--operator`, as the service answers a credential of another operator
    with 404; `public_identity`, `spki-sha256:` and 64 lowercase hex
    digits; `trust_anchor_ref`, a string the column can hold (l.145-149:
    1 to 2048 bytes, no ASCII whitespace, no control character, the egress
    destination's rule, `is_destination`, and the service's own
    `is_valid_trust_anchor_ref`), printed as received; `status`
    (l.150); `revoked_at`, `null` or a time in that range
    (`0007_registry_shape.sql` l.104-107);
  - a credential in a page (`CredentialSummaryObject`): `id`, `admin_id`
    (again the `--operator`), `status` and `revoked_at`, no key material;
  - a role binding (`RoleBindingObject`): `id` and `admin_id`
    (`0005_operator.sql` l.167-173); `role`, one of `security_admin`,
    `trust_admin`, `client_admin`, `provider_admin` and `auditor`
    (l.174-176); `tenant_id`, `null` (the instance) or 1 to 255 bytes
    (l.177-180, the tenant's `CHECK (id <> '')`, `service/migrations/
    0002_foundation.sql` l.72); `status` (l.181); `revision`, from 1
    (l.182).
- **The rules across members**, each the column's check, so a body the
  store cannot hold is exit 6: a credential whose `revoked_at` is set is
  `disabled` (`admin_credential_revoked_disabled_check`, l.154-155); a
  binding's `tenant_id` is `null` for `security_admin`, set for
  `trust_admin`, `client_admin` and `provider_admin`, either for `auditor`
  (`admin_role_binding_scope_check`, l.183-184, and `AdminRole`'s scopes,
  `service/src/persistence/registry/model.rs`). A get's `id` must be its
  ID flag's.
- **The pages**: `{"operators":[...],"next":...}`,
  `{"credentials":[...],"next":...}` and
  `{"operator_roles":[...],"next":...}`, under the 1 MiB cap, each with
  the versions and entries pages' rule (`advances`): IDs strictly
  increasing byte-wise and above `--after`, a non-null `next` the last
  `id` (so never on an empty page) and a cursor the client can send back.
  The service sets `next` when a page is full (`operations::next`), so a
  full last page carries one and the page after it is empty with `null`.
- **Output and exits**: as every read's: `operators: N`,
  `operators[I].NAME: value` (`credentials`, `operator_roles`), `next:`,
  `result: ok`, or a get's `NAME: value` lines; `--json` one JSON object.
  A `trust_anchor_ref` is a string as any other (`\u{e9}` in text,
  `\u00e9` in JSON). 0; 1 for the catalogue (403 for a caller without the
  instance `security_admin` role, 404 for an operator, a credential of
  that operator or a binding that does not exist) and another instance; 3
  for an output that cannot be written; 6 for a body of another shape;
  never 5. No error prints a byte of the answer.
- **The shared bodies**: `operator`, `operators_page` (full, `next` its
  last ID), `credential` (disabled and revoked, its `trust_anchor_ref`
  with a quote, a backslash and a non-ASCII character),
  `credentials_page` (a revoked and an enabled credential, `next` `null`),
  `role_binding_instance`, `role_binding_tenant` and `operator_roles_page`
  in `operator/tests/fixtures/admin_bodies.v1.json`, compared byte for
  byte with the service's serializer in
  `the_shared_bodies_are_the_serializers_output` (the pages built by
  test-only helpers of `operators.rs`, as `EntriesPage`'s is).
- **Where the code is**: the shapes and rules in `remote/reads.rs`
  (`Object::operator`, `Object::credential`, `Object::operator_role`,
  `Page::operators`, `Page::credentials`, `Page::operator_roles`,
  `is_revocation`, `is_scope`), the routes in `remote/route.rs`; the
  commands share `remote status`'s binary file.

Left open: the writes (PRs 5b to 5d) and the approve's check of the four
operator kinds. What the store allows and the service never writes: a
`public_identity` in another form (the column checks only its length; the
service derives every one as `spki-sha256:` and the hex SHA-256 of the
key in every production write; only its test sources store another: the
`test-support` bootstrap input, the `test-support`
`create_admin_credential` (`service/src/persistence/registry/
test_support.rs`, an identity string as given) and the test-only
recovery `IssueChallenge` (`service/src/persistence/registry/
recovery.rs`, whose plan's identity a restore enrolls as given), so a
test that seeds one is exit 6 here), and a `disabled` credential with no
`revoked_at` (every disable of the service sets both; the client takes
it, as the column's check does). (Since PR 5b, the role binding writes
and the approve's check of the two binding kinds are built.)

### S9b PR 5b, the role binding writes, as built

Built: `remote operator-roles create CONN --operator ID --role ROLE
[--tenant ID] [--acknowledge-widening]`, `remote operator-roles enable
CONN --binding ID --expected-revision N [--acknowledge-widening]` and
`remote operator-roles disable CONN --binding ID --expected-revision N`,
over the bindings' `POST` and the binding's `PATCH`
(`service/src/admin_http/operators.rs`, `service/src/admin/operator.rs`),
one connection each as PR 4b's: the instance read, then the write with
`Connection: close`, the write class's waits. Where the note was silent,
PR 5b decided **(pick)**:

- **The bodies are the client's own**, built from the flags: a create
  sends exactly `{"admin_id":O,"role":R,"tenant_id":T}`, `T` the
  `--tenant` as a string or `null` without it (the member is required by
  the route, `null` for the instance's scope), with
  `,"acknowledge_widening":true` for the flag; an enable exactly
  `{"status":"enabled","expected_revision":N}` (and the flag's member), a
  disable exactly `{"status":"disabled","expected_revision":N}` (no flag).
  `--operator`, `--tenant` and `--binding` are path values (UTF-8, else
  exit 2); `--role` is one of the five stored names, else exit 2;
  `--expected-revision` from 1 (0: exit 2). `--tenant` is the binding's
  scope, a body member, not a route's tenant: the route is the
  instance's. The client does not check that the role takes the scope
  (`security_admin` none, the tenant roles one, `auditor` either) before
  it sends: the service's 400 is exit 1. It does check the scope of every
  answer: an applied binding's (PR 5a's shape) and a pending plan's (the
  check, once left open, is done since the review of #430).
- **The order of the service's refusals** (`service/src/admin/operator.rs`,
  read for this PR): the request layer (400, unknown members), then
  authorization (403), then the gate (`widening_mode`): without
  `acknowledge_widening` every create and every enable is refused 422
  before any row is read. A create then checks the operator (404) and a
  tenant scope's tenant (404, a disabled one 409 `tenant_disabled`);
  pending, the scope (400) and the operation (`expected_revision` 0);
  applied, the row (an operator, role and scope bound already: 409
  `conflict`; the scope: 400). An enable reads the binding (404) and its
  tenant (409 `tenant_disabled`); pending, a stale revision is 409
  `stale_revision` at the request and the plan is the stored row's;
  applied, the compare-and-set (409 `stale_revision`). A disable is never
  gated and never acknowledged: the compare-and-set (404, 409
  `stale_revision`), then a write that leaves no active instance
  `security_admin` is 409 `conflict`; 200 applied only.
- **The answer matrix** (anything else of a 2xx is exit 5 of the route's
  shape):

  | Write | Without the flag | With the flag | Applied (exit 0) | Pending (exit 0) |
  |---|---|---|---|---|
  | create | 2xx: exit 5, contradiction | 201 or 202 | 201, a binding of PR 5a's shape: `admin_id`, `role`, `tenant_id` those sent, `enabled`, `revision` 1 | 202, `operator_role_binding_create`, `tenant_id` `null`, `pending`, own `revision` 1, `expected_revision` 0, plan of the five members, its `admin_id`, `role`, `tenant_id` those sent, `binding_id` and `requester_credential_id` non-empty |
  | enable | 2xx: exit 5, contradiction | 200 or 202 | 200, `id` the `--binding`, `enabled`, `revision` `--expected-revision` plus one | 202, `operator_role_binding_enable`, `tenant_id` `null`, `pending`, own `revision` 1, `expected_revision` `--expected-revision`, plan of the five members, its `binding_id` the `--binding` |
  | disable | (no flag) | (no flag) | 200, `id` the `--binding`, `disabled`, `revision` `--expected-revision` plus one | 202: exit 5, contradiction |

  A contradiction holds whole or cut after the status line: a 2xx to a
  create or an enable without the flag is `ReadFailure::Unacknowledged`,
  a 202 to a disable, which takes no flag, `ReadFailure::NeverPending`
  (its text names no flag). A plan is
  exactly `admin_id`, `binding_id`, `requester_credential_id`, `role` and
  `tenant_id` (the service's canonical order, its `BindingPlan::from_plan`
  bounds): `binding_id` and `requester_credential_id` stored IDs of 1 to
  255 bytes with no NUL (`is_stored_id`), `admin_id` an operator's ID
  (`is_operator_id`: also not `deployment_operator` nor
  `recovery_key:`-prefixed), `role` a stored name, `tenant_id` `null` or
  a stored ID, and the role takes the scope (`is_scope`, the column's
  `admin_role_binding_scope_check`; the service checks it before it
  queues a create, and an enable's plan is a stored row's), so a pending
  `security_admin` create with `--tenant` whose plan echoes it is exit 5.
  The approve's check parses the plan the same way. Not compared: an
  applied enable's or disable's `admin_id`, `role` and `tenant_id` (the
  client read nothing before); a pending enable's plan's other members
  (the stored binding's, so the approver sees which role becomes live);
  every plan's `requester_credential_id`.
- **Refusals** (exit 1): `widening_not_acknowledged` adds the widening
  hint only to a create or an enable sent without the flag; `conflict` to
  a create adds that the operator holds the role in that scope already
  (a disabled binding is enabled, not created again) and to find it by
  its operator, role and scope (`remote operator-roles list`); `conflict`
  to a disable adds that it would leave no active instance
  `security_admin`; `stale_revision` to an enable or a disable adds the
  hint to read the binding (`remote operator-roles get`); 404, 400,
  `tenant_disabled` and an enable's `conflict` add nothing. No hint
  repeats an ID.
- **Reconcile (exit 5)**, as PR 4b's: a create or an enable without the
  flag whose answer was lost before a 2xx did nothing; with the flag,
  settle, list the instance's open operations with `--json` (no
  `--tenant`) and decode the plan, then read the binding (`remote
  operator-roles get`, an enable, a disable) or look for a create among
  the bindings by its operator, role and scope (`remote operator-roles
  list --json`). The triple is unique, but the service has no idempotency
  key and queues a pending create without reading the bindings (its scope
  alone is checked): a repeated create may be refused (`conflict`, when
  the gate applies it) or queue another open operation (202, the gate on
  and not single-actor), even when the binding exists, whose approve is
  then `not_approvable`; so the binding and the open operations are both
  read before a create is run again. A repeated enable is checked against
  the stored revision: after an applied one `stale_revision`, after a
  pending one another open operation, so its reconcile lists the open
  operations first. A disable's repeat after it applied is
  `stale_revision`, so its read settles it. An output that cannot be written after the answer
  is exit 3 with the line to list the open operations and read the
  bindings.
- **The approve's check** (`decide.rs`): for `operator_role_binding_create`
  and `_enable`, the approve's `object` must be of a binding's shape (PR
  5a's, its scope rule included), its `id` the plan's `binding_id`, its
  `admin_id`, `role` and `tenant_id` the plan's, the plan the exact five
  members with the bounds and scope rule above, its `status` `enabled`
  (else exit 5); a create's `revision` 1
  from `expected_revision` 0, an enable's the operation's
  `expected_revision` plus one (from 1, none at 2^63 - 1). An approve
  refused on the plan (409 `not_approvable`) is exit 1; a decision of
  either kind with `--tenant` is never sent (`Mismatch::Scope`, as
  before).
- **The shared bodies**: `operation_binding_create` (a pending create of
  `adm_1` as the instance's `security_admin`, `arb_1`, at 0) and
  `operation_binding_enable` (a pending enable of the tenant binding
  `arb_2`, `trust_admin` of `ten_a`, at 4), each plan the service's
  `BindingPlan::to_plan` and its real digest, compared byte for byte in
  `the_shared_bodies_are_the_serializers_output`.
- **Where the code is**: `remote/role_write.rs` (`RoleWrite`,
  `BindingPlan`, `write_role`), the routes in `remote/route.rs`
  (`operator_role_create`, `operator_role_patch`), the role in
  `remote/config.rs` (`OperatorRole`), the approve's check in
  `remote/decide.rs`; the commands share `remote status`'s binary file.

### S9b PR 5c, the operator and credential narrowings, as built

Built: `remote operators disable CONN --operator ID` and `remote
credentials revoke CONN --operator ID --credential ID`, over the
operator's and the credential's `PATCH`
(`service/src/admin_http/operators.rs`, `disable` and `revoke`;
`service/src/admin/operator.rs`, `disable_operator` and
`revoke_operator_credential`), one connection each as PR 5b's: the
instance read, then the write with `Connection: close`, the write class's
waits (a second one, a `GET`, after a `stale_revision` only). Both
narrow: never gated, no acknowledgement, no revision (the two tables
have none, OQ-IR-16). Where the note was silent, PR 5c decided
**(pick)**:

- **The body is the client's own and fixed**: exactly
  `{"status":"disabled"}` for both (the service's `DisableBody`,
  `deny_unknown_fields`, whose `status` takes `"disabled"` alone:
  `"enabled"` is 400, since no route enables either row again). Neither
  command has a switch: `--acknowledge-widening`, `--expected-revision`
  and every other write's flag are exit 2. `--operator` and
  `--credential` are path values (UTF-8, else exit 2).
- **The order of the service's refusals** (read for this PR): the request
  layer (400: the body, a path value with NUL), then authorization (401,
  403), then the status compare-and-set: an operator disable changes the
  row only from `enabled` (`DISABLE_ENABLED_IDENTITY`), a revocation only
  from an unset `revoked_at`, setting it and `status = 'disabled'` in one
  statement (`REVOKE_UNREVOKED_CREDENTIAL`); a missing row is 404, an
  already disabled or revoked one 409 `stale_revision` (the row has no
  revision: its status is what moved). Then the last-`security_admin`
  check, after the write in its savepoint: a write that leaves no active
  instance `security_admin` is 409 `conflict` (`LastSecurityAdmin`),
  writing nothing. A revocation is then held to the path's operator
  (`of_the_operator`): on its `Ok`, and on `stale_revision` and
  `conflict` (which come only after the credential was read), a
  credential of another operator is 404, the bytes of a missing one, the
  write rolled back. 200 applied only.
- **The answer matrix** (anything else of a 2xx is exit 5 of the route's
  shape):

  | Write | Applied (exit 0) | Pending |
  |---|---|---|
  | operator disable | 200, an operator of PR 5a's shape, `id` the `--operator`, `status` `disabled` | 202, whole or cut after its status line: exit 5, contradiction |
  | credential revoke | 200, the whole credential of PR 5a's shape (revoked only if disabled), `id` the `--credential`, `admin_id` the `--operator`, `status` `disabled`, `revoked_at` a stored time (not `null`) | 202, whole or cut after its status line: exit 5, contradiction |

  Not compared (the client read nothing before): the operator's
  `created_at`; the credential's `public_identity` and `trust_anchor_ref`,
  each still held to its shape. The answer is printed as `get` prints the
  row, then `result: applied` (`--json`: the row's members and
  `"result":"applied"`).
- **Refusals** (exit 1, the service's code): `conflict` adds that the
  write would leave no active instance `security_admin` (to a
  revocation: give the role to another operator, or another credential
  to this one, first); 404, 403, 401, 400 and any other code add
  nothing. No hint repeats an ID, and none is of a widening.
- **`stale_revision` re-reads the row** (the lead's ruling of
  2026-12-11, "Reconcile", above: both writes are state-idempotent, not
  revision-guarded): the command reads the row once more through its
  single-object `GET` (`remote operators get`'s, `remote credentials
  get`'s, on a second connection with its own instance read; the `PATCH`
  is sent exactly once and never repeated), of PR 5a's exact shape, its
  `id` the `--operator` (the `--credential`, its `admin_id` the
  `--operator`). Already disabled (a credential's `revoked_at` a stored
  time): the row as `get` prints it, then `result: already_disabled`
  (`already_revoked`), exit 0, never `applied`. Still enabled: the row,
  `result: unexpected_state`, and exit 1 with the line `unexpected
  state: still enabled after stale_revision` (for a credential disabled
  with `revoked_at` `null`, which the service's `stale_revision`
  excludes too: `not revoked`), no retry. A re-read that fails keeps a
  read's exit (a refusal or another instance 1, any other failure 6),
  its message the `stale_revision` and then the re-read's failure; it is
  never exit 0. A caller whose own `--cert` credential the row disables
  (its operator disabled, that credential revoked) is refused
  `unauthenticated` at the instance read before any `PATCH` once the
  write applied (Reconcile, below); a re-read refused `unauthenticated`
  (the credential made unusable in between) is exit 1.
- **Reconcile (exit 5)**, as the role binding disable's: settle (the
  write's request deadline plus `--idle-wait`; a minimum, not proof),
  then read the row (`remote operators get --operator=ID`, its `status`;
  `remote credentials get --operator=ID --credential=ID`, its
  `revoked_at`): a narrowing is never queued, so no operations list is
  needed, and a repeat of an applied one is refused `stale_revision` and
  then reported `already_disabled` (`already_revoked`, exit 0), so the
  read is enough. When `--operator` is the operator of the `--cert`
  credential, or `--credential` is that credential, the same CONN is
  refused `unauthenticated` once the write applied (the service finds no
  usable credential at the instance-identity read), a repeat too, not
  `stale_revision`: the read is made with another instance
  `security_admin`'s credential, and that refusal itself shows the write
  applied (or another one did). A 202 is the contradiction's text (PR
  5b's disable style: read the row and the instance's open operations, and get
  independent confirmation before any retry). Its message names no flag,
  since neither write takes `--acknowledge-widening`
  (`ReadFailure::NeverPending`, since hardening batch 1: "it was answered
  with a pending (202) status, which the service never answers for this
  write"), as the other flagless disables' (trust source, keyset version,
  egress allowlist entry, role binding) do since #436, the follow-up to
  hardening batch 1; only a trust source update sent without the flag
  keeps `ReadFailure::UnacknowledgedPending`'s.
  An output that cannot be written after the answer is exit 3 with the
  line to read the operator or the credential.
- **No leak**: no error holds a byte of the answer, of the body or of the
  command line; the endpoint and the instance IDs are never shown; the
  credential's `public_identity` and `trust_anchor_ref` are printed only
  on exit 0, as `get` prints them.
- **The shared bodies**: `operator_disabled` (`adm_1`, disabled), and
  PR 5a's `credential` (`crd_1` of `adm_1`, revoked), are the answers the
  tests take, compared byte for byte in
  `the_shared_bodies_are_the_serializers_output`.
- **One list of role names**: the binding read's `role` check
  (`remote/reads.rs`, `ROLES`) is `OperatorRole::NAMES`
  (`remote/config.rs`), the names of `OperatorRole::ALL`, not a copy.
- **Where the code is**: `remote/operator_write.rs` (`OperatorWrite`,
  `write_operator`, the re-read `reread_operator` and `Reread`), the
  routes in `remote/route.rs` (`operator_disable`, `credential_revoke`),
  the shapes in `remote/reads.rs` (`Object::is_operator`,
  `Object::is_credential`); the commands share `remote status`'s binary
  file.

### S9b PR 5d, enrollment and credential add, as built

Built: `remote operators enroll CONN --public-key FILE
--trust-anchor-ref REF [--acknowledge-widening]` and `remote credentials
add CONN --operator ID --public-key FILE --trust-anchor-ref REF
[--acknowledge-widening]`, over `POST /admin/v1/operators` and `POST
/admin/v1/operators/{admin}/credentials`
(`service/src/admin_http/operators.rs`, `enroll` l.214 and
`add_credential` l.259; `service/src/admin/operator.rs`,
`enroll_operator` l.738 and `add_operator_credential` l.802), one
connection each as PR 5b's: the instance read, then the write with
`Connection: close`, the write class's waits. Both widen and are gated.
Where the note was silent, PR 5d decided **(pick)**:

- **The body is the client's own**: exactly
  `{"public_key_der":K,"trust_anchor_ref":T}`, then
  `,"acknowledge_widening":true` with the flag (the service's `KeyBody`,
  `operators.rs` l.68, `deny_unknown_fields`, its key canonical unpadded
  base64url): `K` the key's DER in that form, `T` the reference as a JSON
  string (RFC 8785's escapes).
- **The `--public-key` file**: read as `--body` is (a regular file, not a
  symbolic link, at most 64 KiB, checked before its contents are read;
  its owner and mode unchecked: it holds no secret), then its contents:
  DER, or exactly one `PUBLIC KEY` PEM section and no other text, decoded;
  either way one parse of the DER as a `SubjectPublicKeyInfo` outline
  (`remote/der.rs`, `is_spki`), so a private key's DER is never sent
  either. Exit 3, with a fixed text and nothing sent: an empty file, a
  private key's section (any label ending in `PRIVATE KEY`), a second
  section, text before or after the section, another label, a body that
  is not base64, a DER that is not such an outline, a file over 64 KiB,
  one that is not a regular file. The DER's length has no client bound
  but the file's cap (the lead's ruling on PR 5d): the 4096-byte bound
  is the service's (`MAX_SPKI_DER_BYTES`, `service/src/identity.rs`
  l.200; `IdentityError::TooLarge`, 400 `invalid_request` by
  `from_identity`, `service/src/admin_http/error.rs` l.213-221), checked
  after authorization and the acknowledgement's gate, so a client usage
  error would come before them. Such a key is sent, and its 400 is the
  ordinary refusal (exit 1, no hint). Whether the key is taken stays the
  service's check, before any ID is generated
  (`service/src/admin/operator.rs`, module docs l.149-164): a key
  `canonical_public_identity` refuses (`check_key`, l.452: an empty or
  over-long DER, one that is not a key's outline or not a key the
  service accepts), or whose algorithm the deployment's signature
  algorithm policy refuses (`AlgorithmRefused`), is 400
  `invalid_request` (exit 1), so a pending request is refused before its
  operation exists; at an approve, a policy that has refused the plan
  key's algorithm since is 409 `not_approvable` (exit 1), and the
  operation stays pending. The public identity the credential must carry
  is the client's derivation (`crate::identity::public_identity_of_spki`:
  `spki-sha256:` and the DER's SHA-256 in lowercase hexadecimal); a DER
  over the service's bound has none, so no applied or pending answer is
  taken for it (exit 5).
- **`--trust-anchor-ref`** is checked as the service checks it
  (`is_valid_trust_anchor_ref`,
  `service/src/persistence/registry/operator.rs` l.464): 1 to 2048 bytes,
  no ASCII space and no character for which `char::is_control` holds,
  else exit 2 with a fixed text that never shows the value.
- **The order of the service's checks** (read for this PR): the request
  layer (400: the body), authorization (an instance `security_admin`),
  then the acknowledgement (`widening_mode`, `service/src/admin/mod.rs`
  l.919: 422 `widening_not_acknowledged` before any row is read or the key
  checked), then the key, the reference and the algorithm policy
  (`check_key`, `check_policy`; an add first reads the operator,
  `check_credential_add` l.547: 404 `not_found`), then 201 applied (a
  registered key: 409 `conflict`), or 202 pending when the gate is on
  (the key's uniqueness unchecked until the approve).
- **The answer matrix** (anything else of a 2xx is exit 5 of the route's
  shape):

  | Write | Applied (exit 0) | Pending (exit 0) |
  |---|---|---|
  | enroll | 201, exactly `{"operator":<operator>,"credential":<credential>}` (`EnrolledObject`, `service/src/admin_http/objects.rs` l.339), each of PR 5a's shape: the operator `enabled`, the credential's `admin_id` its `id` | 202, an `operator_enroll` operation of the instance, `expected_revision` 0, its own `revision` 1, its plan the service's seven members (`EnrollPlan`, `service/src/operation/operator_plan.rs` l.86), `public_key_der` the body's text byte for byte, `trust_anchor_ref` the one sent |
  | add | 201, the credential, `admin_id` the `--operator` | 202, an `operator_credential_add` operation, as above, its plan the five members of `CredentialAddPlan` (l.144), `admin_id` the `--operator` |

  Either credential must be `enabled`, its `revoked_at` `null`, its
  `public_identity` the key's and its `trust_anchor_ref` the one sent. The
  IDs are the server's: their shape only is checked. A 2xx (success)
  status, whole or failed after its status line, to a write sent without
  `--acknowledge-widening` contradicts the service: exit 5. A 202 to an
  acknowledged write is never a contradiction.
- **Approve** (`remote/decide.rs`, `is_of_kind`): an approve of either
  kind needs `--expected-revision` 0 (the plans' `expected_revision`),
  and its plan must be exactly the service's members, the IDs stored IDs
  (`admin_id` an operator's), `created_at_us` a 64-bit integer, the key
  canonical unpadded base64url of 1 to 4096 bytes. An enroll's object:
  the operator's `id` the plan's `admin_id`, `enabled`, its `created_at`
  the plan's `created_at_us` (`apply_operator_enroll`,
  `service/src/operation/approval.rs` l.1035), the credential's `id` the
  plan's `credential_id`, of that operator, of the plan key's identity
  and the plan's reference, `enabled` and unrevoked. An add's: the
  credential, as an enroll's, of the plan's `admin_id`. Both kinds are
  instance-only (`Mismatch::Scope` with `--tenant`).
- **Refusals** (exit 1, the service's code): `widening_not_acknowledged`
  adds the widening hint only when the write was sent without the flag;
  `conflict` adds that a credential of this key exists already (a key's
  `public_identity` is unique, `service/migrations/0005_operator.sql`
  l.127) and to find it (`remote credentials list` and `get`); 404 (an
  add: no such operator), 400 and any other code add nothing. No hint
  repeats a value.
- **Reconcile (exit 5)**: without the flag, the service refused the write
  before it read a row, so nothing was created and nothing is pending
  (unless a 2xx was received: the contradiction's text, to read the
  operators, or the `--operator`'s credentials, and the instance's open
  operations, and get independent confirmation before any retry). With
  the flag: settle (a minimum, not proof), list the instance's open
  operations with `--json` and decode each plan, an equivalent proposal
  being one of the kind whose plan holds the key as sent, the reference
  and (an add) the `--operator`; then look for a credential of this key
  (by its `public_identity`) among the operators' credentials not known
  before (each operator's list, every page): one means the key is
  registered, by this write or by another (an earlier or concurrent
  request can send the same key and reference), so do not run it again,
  and get independent confirmation before taking it as this write's;
  then the unqueued last words. A key registered to any
  credential, revoked or not, is unique (`AlreadyExists` naming
  `admin_credential_public_identity_key`), and a retry sends the same
  key, so a retry never registers a second credential of it. Neither
  write has an idempotency key: once the first applied, a repeat applied
  at once is refused `conflict`; a pending request does not check the
  uniqueness, so a repeat with the gate on (multi-actor) queues another
  open operation (202), even when the key is registered, whose approve is
  refused 409 `not_approvable` (`service/src/admin_http/error.rs`,
  `from_approval`, `AlreadyExists`), the operation staying pending until
  it is cancelled, rejected or expires. An output that cannot be written
  after the answer is exit 3 with the line to list the operations and
  read the operators or credentials.
- **No leak**: no error holds a byte of the key file, its base64, its
  path, the reference, the answer or the command line; the endpoint and
  the instance IDs are never shown. The reference and the identity are
  printed only on exit 0, as the server's object holds them.
- **The shared bodies**: `enrolled` (`adm_4` with `crd_4`),
  `credential_added` (`crd_5` of `adm_1`), `operation_enroll` and
  `operation_credential_add`, of RFC 8032's first Ed25519 test key and a
  reference with characters the writer escapes, compared byte for byte in
  `the_shared_bodies_are_the_serializers_output`.
- **Where the code is**: `remote/enroll_write.rs` (`EnrollWrite`,
  `write_enroll`, `KeyPlan`), the routes in `remote/route.rs`
  (`operator_enroll`, `credential_add`), the file in
  `remote/credential.rs` (`read_public_key`), the reference in
  `remote/config.rs` (`TrustAnchorRef`); the commands share `remote
  status`'s binary file.

Beyond the note, accepted by the lead (PR 5d's review):

- **(a) The outline check**: a `--public-key` DER that is not one
  `SubjectPublicKeyInfo` outline is exit 3 with nothing sent, so a
  private key in DER form (PKCS#8 or any other) is never sent; the
  service would refuse it too, but only after it arrived.
- **(b) The approve's revision**: an approve of either kind requires
  `--expected-revision` 0, the revision the service queues both at
  (their rows have none): an approved object at any other is not of the
  kind (`is_of_kind`, exit 5), as an operation read at another is not
  the service's.
- **(c) The enroll's reconcile**: the search for a credential of this key
  goes by its `public_identity` among the credentials of the operators
  not known before, whatever its reference; such a credential means the
  key is registered (by this write or by another), never credited to this
  invocation without independent confirmation.

### T13.3, the writes' dry run, as built

`--dry-run` is a switch of every remote write that has a dry run route
([the dry-run proposal](dry-run-and-diff.md), section 6; public-api
API-164): every write command above but `operations approve`, `cancel`
and `reject`, which have no dry run and refuse the switch as a flag they
do not have, as the reads and `remote status` do. The library is
`operator/src/remote/dry_run.rs`; each write module has a `dry_run`
beside its send.

- **The request.** The write's own checks and request, unchanged: the
  same method and body, the path under `/admin/v1/dry-run` instead of
  `/admin/v1` (`http::Request::dry_run`). `--acknowledge-widening` is
  sent exactly when given, as the write sends it, and never required: the
  service runs a dry run as acknowledged and answers
  `acknowledgement_required`, so a body that takes no acknowledgement
  still refuses the flag (exit 2). One connection, the instance read
  first, then the dry run, handed to the TLS writer in turns as a write
  is (`Session::dry_run`; `rustls` takes 64 KiB of plaintext at a time,
  and a keyset version's body is up to 128 KiB), a complete early answer
  (a 400 or 503 before the whole body was read) deciding as a write's
  does; but no quiet probe and no deadline check of the write class (a
  dry run changes nothing, so a retry is safe), and a request that was
  not sent says so (`the request was not sent: ...`, exit 6). The waits
  are still the write class's.
- **The answer.** Only a 200 whose body is a JSON object beginning with
  `"dry_run":true` is a dry run's. Any other 2xx but a 204 (the write's
  201 or 202, whole, or cut off once its three digits came), or a 200
  that is not such an object (the write's 200 envelope, say), is exit 5:
  the server may have taken the request as the write itself, so the
  output says to read what it changes before writing again. A 204 is
  refused as malformed, as every admin response is (no admin route
  answers 204): exit 6. A dry run's body is
  then parsed strictly (`dry_run::Expected`), else exit 6: the members of
  the applied or the pending preview exactly and in order; `mode` of the
  vocabulary (`success`, `success_widening`, `success_single_actor`,
  `pending`); `events` non-empty, each an audit action; `not_shown` the
  write's own list; `generated` sorted, each path at a `null`, none in a
  `before` (read before the write generated anything), a create's
  generated ID named both as `changes.I.id` and `changes.I.after.id`
  (the service nulls every string of a generated ID); each
  change exactly `kind`, `id`, `before` and `after` (in any order: the
  service sorts them), of the kinds and the count the write changes, its
  `id` the path's object (the policy's, the instance ID), a create's
  `before` and a delete's `after` `null`, an update's two sides the same
  non-empty member names; a pending preview's `operation` exactly
  `tenant_id`, `kind`, `expected_revision`, `expires_at` and `plan`, of
  the write's kind, tenant and revision, its plan an object (the policy
  toggle's exactly its two members, `widening_second_approver` the value
  written: `toggle_plan`, as the write's own 202 is checked); and
  `acknowledgement_required` the toggle's for the policy update, else
  `mode` other than `success`. A pending preview is allowed only where
  the write can be left pending (never a disable, a short disable, a
  removal from a grant's set, a dormant grant create or a write that is
  never gated). The body's bound is
  `MAX_DRY_RUN_BODY_BYTES` (twice a write's answer and 64 KiB), since a
  preview carries an object before and after.
- **The output.** The first line, `result: dry run, not applied: nothing
  was changed; the write would apply now` (or `would be left pending for
  a distinct security_admin's approval`), then each member as `NAME:
  value`, the values escaped as every other output is: `changes: N`, then
  `changes[I].kind`, `id`, `before` and `after`; a pending preview's
  `operation.NAME` per member. `--json` prints the answer's members and
  `"result":"dry_run"`. Exit 0, pending included.
- **The errors.** A refusal is exit 1, as the write's (without the
  write's reconcile hints, since nothing was attempted); a 503
  `auth_unavailable` adds that nothing was changed and that the dry run
  may be run again. Every other failure, a 200 lost or cut off included,
  is exit 6 (nothing was changed), never the write's "outcome unknown":
  the only exit 5 is the answer that is not a dry run's.
- **One way to the server.** Every write runner of the binary reaches the
  server through one function, `sent` (`cmd_remote_status.rs`), given both
  the dry run and the write: it alone reads `--dry-run`. A dry run's output
  that cannot be written is exit 3 without the write's "committed" or
  "queued" line (`Command::is_dry_run`), whether or not standard error can
  be written: nothing was changed.
- **Tests.** The library's unit tests (`remote/dry_run/tests.rs`: the
  path, each shape, a write's answer refused, a create's generated ID
  named twice and none in a `before`, the toggle's plan the value written;
  `remote/client/tests.rs`: a dry run over 64 KiB sent in turns, sent or
  not, a cut-off 201 or 202 a write's) and the binary's
  (`operator/tests/cli/remote_dry_run.rs`: every write takes the switch,
  every other command refuses it, the two tables are exactly the help's
  54 write commands and the others; against the canned TLS server, every
  one of the 54 sends its request to its dry-run path, one preview per
  family of runner taken, the requests, the previews, the exits, a
  keyset version body of 65,537 and 131,072 bytes received whole, an
  output that cannot be written). A run against the real service is not in this package: the
  binary tests of a served instance live in the root `tests/security`
  harness.

## S9c, the signer seam

**Built** (2026-12-27; the owner's decision that a hardware signer is an
interface only in M1a). The seam is `ClientTls::with_signer`, which takes a
`rustls` `SigningKey`; the key file goes through the same configuration.
`--key-source file|pkcs11` is on every remote command, and any other value
is a usage error before any file is read. Until 2026-12-29 `pkcs11` exited
2 with `pkcs11 is not supported in M1a on Linux`; the PKCS#11 adapter is now
built, with its SoftHSM2 tests (T13.7;
[the PKCS#11 proposal](operator-cli-pkcs11.md)): `ClientTls::with_pkcs11`
takes its key through the same seam.

(lead, 2026-12-03, item 15) A real OS or hardware signer needs a foreign
function interface (`unsafe` calls into PKCS#11, Security.framework or
CNG) or new crates; either is a **user decision**.

**Proposed for M1a:** S9c builds the seam only. The library takes a client
signer through rustls's `ResolvesClientCert` and `SigningKey` traits,
behind one `--key-source` flag **(pick)**: `file` (S9a, the default) and
the names of the adapters (`pkcs11`, `macos-keychain`, `windows-cng`),
each of which is **unsupported in M1a**: parsed, then exit 2 with the fixed
text `<source> is not supported in M1a on <platform>`, before any file is
read. Never a fallback to a file, never an export of a key (ADR-013 item 6;
T13.7 allows an unsupported adapter that fails explicitly). The seam is
tested with an in-test signer over the test fixtures' key. The names
`macos-keychain` and `windows-cng` are deferred with macOS and Windows
support: S9c does not parse them in the first release (lead, 2026-12-11,
D6 of [the Linux-only first release proposal](linux-only-first-release.md#decisions)),
and they are kept here for when that support returns; `pkcs11` is
unaffected.

**The alternative**, if the user wants real adapters in M1a: one proposal
and PR per adapter, each naming its crate or FFI surface (for example
`cryptoki` for PKCS#11, `security-framework` on macOS, `windows-sys` CNG
bindings on Windows), its closure growth, its `unsafe` review and its
per-platform test leg (a software token such as SoftHSM on Linux; macOS and
Windows keystores in CI need their own setup, deferred with that support).

## Platforms

The first release is Linux only; the macOS and Windows entries below are
deferred with that support and kept for when it returns (Who decided
what).

- Linux: the file key source with the Unix owner and mode check. macOS
  (deferred): the same, with the ACL residual.
- **Windows** (lead, 2026-12-03, item 13; deferred with macOS and
  Windows support, and S9a writes no non-Unix `--key` branch in the first
  release: D6 of
  [the Linux-only first release proposal](linux-only-first-release.md#decisions)):
  no ACL check is claimed; the
  permission bits have no equivalent `std` reads, as for D1's seed file.
  The user accepted the file key source on Windows with no protection
  checked until S9c (open question 2, decided 2026-12-04; option (b),
  confirmed by the user, 2026-12-11, relayed by the lead): the residual is
  documented and the help warns of it, as D1 does for the seed file. The
  lead's earlier recommendation, to refuse the file key source on Windows
  in S9a (exit 2 with fixed text before any file is read, as D2's online
  commands do), is not taken. When that support returns, the binary and
  its TLS stack build and are tested there; until then no CI leg runs on
  Windows, and the `Operator (ubuntu)` job only checks and lints the
  operator crate for a Windows target, linking and running nothing
  (#323; its REVISIT note in `.github/workflows/ci.yml` applies when S9a
  lands).

## Tests

**As built at the close of S9b** (2026-12-19). The bullets below are the
plan; what exists now:

- **Library tests**: the unit tests of each module under
  `operator/src/remote/` (`body`, `client`, `credential`, `decide`,
  `http`, `json`, `output`, `reads`, `tls` and the write modules), and
  the integration tests of `operator/tests/remote/` (`exchange.rs`,
  `reads.rs`, `decisions.rs`, and one file per write family), which run the client
  against an in-process `rustls` acceptor on 127.0.0.1 at the fixture's
  clock, answering scripted bytes; `operator/tests/remote/mod.rs` holds
  the pin test.
- **CLI tests with a scripted server**: `operator/tests/cli/remote*.rs`,
  one file per family or kind of write, run the built binary against a
  TLS server in the test that answers scripted bytes, and check its exit
  codes, standard output and standard error.
- **Fixtures shared with the service's serializer**:
  `operator/tests/fixtures/admin_bodies.v1.json` (25 bodies: operations,
  a trust source, keyset versions, the policy, egress entries,
  operators, credentials, role bindings, pending operations of each
  write kind, an enrolment and an added credential), compared byte for
  byte with the service's serializer in
  `the_shared_bodies_are_the_serializers_output`
  (`service/src/admin_http/operations.rs`) and read by the operator's
  tests; and the TLS fixture `_tls/tls.test-key.json` (below).
- **Against the real listener**: A22 with the built binary
  (`tests/security/a22_binary.rs`, #418 and #420) runs the reads only.
  Every other real-router or real-listener test of a `remote` command
  is TEST's, in its tasks §13 rows ([S9b as built,
  overview](#s9b-as-built-overview), "Open rows by owner").

The bullets below say their outcome where a ruling fixed them.

- **A local rustls acceptor in the test**, `rustls::ServerConnection` over
  a `std` socket (no new dependency), that requires and records the client
  certificate, checks the SNI, and records every byte received.
- **Fixtures, one form** (the lead's rulings of 2026-12-03 on the fixture
  convention, N9): a JSON envelope holding the PEM, committed as a
  test-only key file named by the `*.test-key.json` convention under
  `tests/conformance/fixtures/` (the convention and the anchor any future
  secret-scanning allow-list must use,
  `tests/conformance/fixtures/**/*.test-key.json`, are in
  [the conformance layout](../testing/conformance-layout.md)), in
  `_tls/` **(pick: `_tls/tls.test-key.json`)**, shared with the D6 audit
  sink forwarder ([audit-sink-forwarder.md](audit-sink-forwarder.md),
  "Test certificates", amended in this change to the same form). It holds
  the CA, the server and client chains and their keys (Ed25519 and P-256),
  the wrong-CA, wrong-name, P-384 and RSA variants, and these **validity
  windows**: the CA and every good leaf from 2026-01-01T00:00:00Z to
  2126-01-01T00:00:00Z; the expired leaf from 2026-01-01T00:00:00Z to
  2026-02-01T00:00:00Z; the not-yet-valid leaf from 2125-01-01T00:00:00Z to
  2126-01-01T00:00:00Z. Tests fix the time at 2026-06-01T00:00:00Z through
  rustls's `time_provider` (the client's and the test acceptor's), so no
  result depends on the day a test runs. No `rcgen`. **Outcome:** built,
  `tests/conformance/fixtures/_tls/tls.test-key.json`, read by the
  operator's tests and by the service's audit sink and admin listener
  tests.
- **TLS:** wrong CA, wrong name, an expired and a not-yet-valid server
  certificate, a server that asks for no client certificate, an ALPN other
  than `http/1.1` and none: each exit 6 with no request byte received. A
  TLS 1.1 server cannot be built with rustls, so that case replays canned
  bytes (a recorded TLS 1.1 ServerHello) from a plain socket (N14): exit
  6 (**outcome:** built, a canned ServerHello of TLS 1.1 and of 1.2,
  `operator/tests/remote/exchange.rs`). A server offering a ticket: the second connection
  of an `approve` sends no resumption and no early data. A different
  end-entity certificate on the second connection: exit 6, no write byte
  received. A server alert after the client's handshake flight: exit 6.
- **Instance binding:** the write is received only after the instance read
  was answered, on the same connection, never pipelined; a mismatch is
  exit 1 with no write byte received; `Connection: close` on the read's
  response is exit 6.
- **Key loading:** the fixture's PEM is copied to a temporary file of mode
  0600 (git does not keep the mode) before each case (N14). Modes 0644,
  0640, 0400 and 0700, another owner, a symbolic link, over 4 KiB: exit 3
  with no connection. An RSA key, a P-384 key (`any_ecdsa_type` loads it,
  so this case turns red if the byte comparison of step 4 is replaced by
  `public_identity_of_spki` or dropped), an `EC PRIVATE KEY` section, two
  sections, text outside the section, a key not matching the certificate:
  exit 1 with no connection. The key buffer and the owned DER wiped (a
  unit test over the wrapper, as for the seed). The "another owner" case
  needs root: the test session must add it to the `ci-root` filterset of
  `.github/workflows/ci.yml` (and the list in `.config/nextest.toml`'s
  comment), as `cli::sign::seed_file_protection_on_unix` is; this proposal
  does not edit CI. **Outcome:** built: the copy of mode 0600 (N14) in
  `operator/src/remote/credential/tests.rs` and the CLI tests, and
  `cli::remote::unix::a_key_file_of_another_owner_is_exit_3` in the
  `ci-root` filterset (#414, #416).
- **HTTP grammar:** each cap; a chunked response; `Content-Encoding`; a
  duplicate and a missing `Content-Length`; a duplicate `Content-Type`; a
  `text/plain` type; obs-fold; a bare LF; a 100, a 101, a 204, a 302 and a
  304; a truncated body; bytes after the body; header names in mixed case
  accepted; `Connection: close` on the instance read of either connection
  of a decision (exit 6, the decision not sent), and on the operation
  read, the first connection's last request, taken (lead, 2026-12-17,
  amending "and on approve's operation read"); a server that keeps the
  connection open after a complete write response (the command ends at
  once with the response's exit code, without waiting for the end of the
  stream); no `limit`
  on either list family (the request line of a first page has no query,
  and `--after` adds only the `after` cursor). **Outcome** of the lead's
  amendment (2026-12-17): built, the operation read may close the first
  connection ([S9b PR 1b-a, the writes, as
  built](#s9b-pr-1b-a-the-writes-as-built), "The flow"); no `limit`
  (lead ruling, 2026-12-18) on any list.
- **Body files:** a create and an update `--body` file naming
  `acknowledge_widening` at its top level (`true`, `false`, any value) is
  exit 2 with nothing sent, both without `--acknowledge-widening` (the
  flag absent) and with it (the duplicate); a file naming
  `expected_revision` with `--expected-revision` is exit 2, and without the
  flag is forwarded as given; the flag's member appended exactly once.
- **Codec:** every golden response of the shared fixture parses to its
  value; a 2xx write body with an unknown member exits 5, a read's exits 6;
  every catalogue code with its status exits 1; a code outside the
  catalogue and a mismatched pair exit 5 after a write and 6 after a read;
  after a read 500 and 503 exit 1, whatever their `Retry-After` (none,
  `1`, a duplicate, `2`); after a write 500 exits 5 with or without
  `Retry-After`; a write 503 `auth_unavailable` exits 1 with "not
  applied, retry later" for exactly one `Retry-After: 1` (the name in
  any case, OWS around the value), and exits 5 with the reconcile hint
  for each of: no `Retry-After`, two `Retry-After: 1` fields, `0`, `2`,
  `01`, `1.0`, `+1`, `1 1`, `1,1`, an HTTP-date, an empty value, a
  non-numeric value (lead, 2026-12-12; review of PR #362); in each case
  the write is not sent again. **Outcome** of that ruling: built, each
  value in `operator/src/remote/client/tests.rs`.
- **Timeouts and phases:** a hung resolver (a test hook), a hung connect,
  a stalled handshake, a server silent after the write: each within the
  total deadline, with the table's exit code. Exactly one write per
  invocation, whatever the outcome. Preliminary reads slow enough that the
  time left is below the write's class idle wait: exit 6, "not sent", and
  the server receives no write.
- **Gated writes:** the pending line and `"result":"pending"`; no
  "granted", "enrolled", "created" or "applied" in a pending output;
  `--acknowledge-widening` sent only when given; an approve whose
  recomputed digest, read digest or revision differs exits 1 with no
  approve received.
- **Redaction:** the key bytes appear in no output, standard error,
  `Debug` or panic message. Needles, as D2's journey and extended: the key
  file's bytes, the PKCS#8 DER, the private scalar or seed, and a PEM
  error built from the key file; each raw, in lowercase and uppercase
  hexadecimal (whole and its first 8 bytes), as the start of the `Debug`
  of its bytes (decimal and hexadecimal), and in **base64**, standard and
  URL-safe, padded and unpadded (the PEM body is the standard form); also
  the endpoint, `--server-name` and every path given.
- **Per platform:** the `operator` job has one leg, ubuntu (`Operator
  (ubuntu)`, leg `operator/ubuntu`); the legs `operator/macos` and
  `operator/windows` are deferred with macOS and Windows support (Who
  decided what;
  [conformance layout §1.1](../testing/conformance-layout.md#11-execution-environments)).
  The owner and mode refusal is Unix only. Deferred with that support,
  kept for when it returns: the job runs on macOS and Windows too, and the
  Windows leg runs the `remote` commands against the test acceptor with
  the file key source (option (b), decided 2026-12-11): the key file is
  read with no protection check, the help's residual warning is asserted
  (pick), and the TLS client builds and passes its in-memory tests; the
  owner and mode cases do not run there. **Outcome:** one leg,
  `operator/ubuntu`, as decided (D2, D4 and D6 of the Linux-only first
  release proposal); the Windows leg stays deferred with open question 2.
- **Pin test** of the `rustls` line and lock entry (above). **Outcome:**
  built, `operator/tests/remote/mod.rs`.

## Not in S9

- The listener (S7), its handshake and chain check (S7b, S6 folded in), the routes (S4,
  S5), the D6 forwarder.
- Generating keys, CSRs or certificates, or obtaining a certificate for
  an enrolled key. (Enrolling an operator and adding a credential are in
  S9 since S9b PR 5d, through the service's `POST`s of an existing public
  key: [S9b PR 5d, enrollment and credential add, as
  built](#s9b-pr-5d-enrollment-and-credential-add-as-built).)
- Automatic retry and automatic reconcile; HTTP/2; a proxy.

## Open questions

The first four go to the user (the lead takes them; lead, 2026-12-03).

**Outcomes at the close of S9b** (2026-12-19; each item says its own):
decided or closed, 1, 2 (not applicable until Windows support returns),
7 and 11, and 6 but for keep-alive in the contract; ruled with its
follow-up not built, 10; settled by what was built, with no further
ruling recorded, 5 and 9; still open, 3 and 4 (the user's decisions) and
8 (not ruled). The open ones are indexed in tasks §13, "S9b closing",
and in [S9b as built, overview](#s9b-as-built-overview).

1. **User decision: the `rustls` edge** of `operator/` (the exact line,
   one lock edge, no new package; 11 packages on x86_64 Linux, and over
   every target 11 plus 10 Windows crates). It widens the trust surface;
   the lead recommends approval. **Decided** (the user, 2026-12-04,
   relayed by the lead): approved for S9a. **Outcome:** built in S9a PR
   B (#406), the line pinned by the operator's pin test (Tests).
2. **User decision: Windows key-file protection until S9c** (deferred with
   macOS and Windows support, below). **Decided,
   option (b)** (the user, 2026-12-04, relayed by the lead: accepted until
   S9c; option (b) confirmed by the user, 2026-12-11, relayed by the
   lead): the file key source on Windows with no protection checked until
   S9c, the residual documented and the help warning of it. Its
   consequences, once Windows support returns: no `remote` command exits 2
   on Windows for its platform
   (Exit codes), and the Windows `operator` CI leg runs the `remote`
   commands (Tests, "Per platform"). The options as put to the user:
   (a) refuse the file key source on Windows in S9a (exit 2, as D2's online
   commands) until a Windows adapter exists; (b) accept it with no
   protection checked, the residual documented and the help warning of it,
   as D1 does for the seed file; (c) check the file's ACL and owner, which
   needs Windows API calls (FFI or a new crate). The lead recommended (a)
   unless the user accepted the residual of (b); the user did. With (a)
   and S9c's adapters unsupported, Windows would have had no working
   `remote` command in M1a (ADR-013 item 6, T13.7's Windows rehearsal).
   **Not applicable until macOS and Windows support returns** (the user,
   2026-12-11, relayed by the lead: "skip macOS and Windows support
   altogether for the first release"): the ruling is kept, not withdrawn,
   and applies again when Windows support returns. **Outcome:** decided;
   nothing built for Windows (S9a writes no non-Unix `--key` branch, D6
   of [the Linux-only first release
   proposal](linux-only-first-release.md#decisions)).
3. **User decision: S9c adapters.** The seam with every OS and hardware
   adapter unsupported in M1a (proposed), or real adapters, each with its
   FFI or new crate ([S9c](#s9c-the-signer-seam)). The macOS Keychain and
   Windows CNG adapters are deferred with macOS and Windows support (S9c
   does not parse their names in the first release, D6 of
   [the Linux-only first release proposal](linux-only-first-release.md#decisions)).
   **Decided** (the owner, 2026-12-27, relayed by the lead): a hardware
   signer is an interface only in M1a; the PKCS#11 adapter, with its
   SoftHSM2 test leg, comes before the first release (T13.7).
   **Outcome:** the seam and `--key-source` are built
   ([S9c](#s9c-the-signer-seam)), and the PKCS#11 adapter after them
   (2026-12-29, [its proposal](operator-cli-pkcs11.md)); no other adapter
   is.
4. **User decision on the lead interim: the exit code of a pending gated
   write.** Interim: 0, with `result: pending, not applied: ...` and
   `"result":"pending"`. The trade-off (lead, 2026-12-03, N8): with 0, a
   script that checks only `$?` treats a pending role grant or credential
   enrollment as done, although nothing changed until a distinct
   `security_admin` approves; the alternative, a code of its own, needs a
   new code (the D1/D2 table has no free meaning for it) and breaks D2's
   "every exit code within 0 to 6" assertion in the `operator` target and
   the binary journey, which would have to move to 0 to 7.
   **Decided** (the owner, 2026-12-27, relayed by the lead): exit 0, for
   now. Every S9b gated write is built on it (`result: pending, not
   applied`, `"result":"pending"`; [D3 gated writes](#d3-gated-writes)),
   so a later change of the code changes all of them and their tests.
5. **A hand-written HTTP client versus a crate** (the lead's call; a crate
   is a new dependency and goes to the user). **Outcome:** built as the
   pick, a hand-written client with no HTTP crate (S9a PR B, #406,
   `operator/src/remote/http.rs`; [HTTP](#http), "(pick, kept)"), so
   nothing went to the user; no separate ruling is recorded.
6. **Contract and S4 to S7 gaps S9b needs:**
   - **done** (S4): the instance-identity route served, in a read table
     of its own (`IDENTITY_READ_ROUTES`), not in `ADMIN_ROUTES`, so
     `tests/security/a22_wire.rs`'s `targets()`, which asserts three
     targets per path from `ADMIN_ROUTES` (a list and two single reads),
     is unchanged; its "any enabled role binding" authorization (a
     binding on a disabled tenant not counting) is the registry's
     `authorize_any_binding` (N5);
   - **decided** (S4-0, public-api API-158 to API-160): the shape of a
     gated write's pending response, 202 with
     `{"result":"pending","operation":{...}}` (API-159), beside the
     applied `{"result":"applied","object":{...}}` (API-158);
   - **done** (S4-1, #283): a contract row for the operation cancel route
     (public-api §7.1 had the approve rows only; it now has the cancel and
     reject rows, instance and tenant, and the admin router has them:
     [The S9b routes today](#the-s9b-routes-today));
   - **decided** (API-160): where each write route carries its expected
     revision, the body member `expected_revision`, never `If-Match`;
   - the list parameters (`limit`, `after`, inferred in S4) and the list
     cap (N3): **ruled** (lead, 2026-12-17): the client sends no `limit`
     and caps every list page at 1 MiB; the operations list has the
     trust sources list's 1 MiB page budget and `next` only when an
     operation follows, and its public-api rows (#411; [The S9b routes
     today](#the-s9b-routes-today));
   - **decided** (lead, 2026-12-17; public-api API-157): `--body FILE` is
     checked for syntax only and sent verbatim, the server's schema the
     one check (N7; [HTTP](#http), JSON bodies);
   - **decided** (lead, 2026-12-17): the operation single read's rows in
     public-api §7.1, the approve's echo of the read's `expected_revision`
     (not its `revision`), the approve's `object` (the direct write's for
     the kind), no `acknowledge_widening` on an approve, and the digest's
     preimage with two vectors in OQ-API-14;
   - **decided** (lead, 2026-12-11): the router's cancel and reject take
     exactly `{}` (the module docs of `service/src/admin_http/mod.rs`,
     "Approve, cancel and reject"), so `remote operations cancel` and
     `remote operations reject` require no `--request-digest` and no
     `--expected-revision`; they read the operation first, may print its
     digest and revision, and send the body `{}`, nothing extra;
     `approve` is unchanged ([D3 gated writes](#d3-gated-writes));
   - S7's guarantees: `Content-Length` on every response, HTTP/1.1 only,
     ALPN `http/1.1`, keep-alive after a request without `Connection:
     close`, the listener's deadlines (which replace the placeholder wait
     defaults), and that S4 and S7 never answer 204 or 304 (N11; for the
     admin writes, decided by API-158). **Decided** (lead, 2026-12-17):
     the framing, `application/json` without a parameter, no
     `Content-Encoding` and no 204 or 304, in public-api §7.1 (the
     paragraph before the rows); keep-alive is still not in the contract.
     **Outcome:** the listener is served (S7b-4b, #399) and the reads of
     A22 with the built binary (#418, #420) run the client's instance
     read and its request on one connection against it; keep-alive in
     the contract **stays open** (no ruling recorded).

   **Outcome of item 6:** every gap is done or decided but keep-alive in
   the contract (above).
7. **Decided** (lead, 2026-12-03): **the role requirement of the
   instance-identity read** is a usable credential plus any enabled role
   binding, instance or tenant; a binding on a disabled tenant does not
   count; API-002's role check still runs, so an operator with no counting
   binding gets 403 (public-api OQ-API-16). **Outcome:** served (S4) and
   read by every command (S9a and S9b).
8. **The identity the `remote` commands show** (`adm_*`, credential ID)
   after the instance check: follows the route set, waits for S4.
   **Still open** (not ruled): the S4 routes are served, but the instance
   read answers `instance_id` alone and no command shows the caller's
   operator or credential ID; nothing in this note or tasks §13 rules
   whether one should.
9. **Whether S9a may land before S7** against a test acceptor only. It
   proves nothing about the real listener, and the conformance row for
   M1a-1 (demo walkthroughs) needs S7 and S9b. **Outcome:** overtaken,
   with no ruling recorded: S9a landed after the listener was served
   (S7b-4b, #399; S9a PR A #403 and PR B #406), and A22 with the built
   binary (#418, #420) runs the reads against the real listener. The
   served M1a-1 journey is built since (`demo::m1a_1`; [the demo
   walk-throughs
   proposal](demo-walkthroughs.md#m1a-workload-authority-the-operator-and-recovery)).
10. **The `--`-leading `next` cursor.** **Ruled** (lead, 2026-12-18): the
    refusal (exit 6) is kept in S9b PR 1a and 1b, and is to be lifted in a
    follow-up PR: accept such a `next` and print the next line in the
    `--after=<cursor>` form. Low priority: generated operation and source
    IDs are `oper_`/`tsrc_` base32, so current paging does not meet such a
    cursor; the lift is opaque-cursor future-proofing. **Outcome:** ruled;
    the lift is **not built** (every list still refuses such a `next`,
    exit 6), a coding task: tasks §13, "Operator remote trust-source
    writes: what 1b-b left open" (b), and "Operator remote keyset-version
    reads: open" (e).
11. **The keyset version create's body cap.** **Decided**, for the
    keyset-version writes PR (not S9b PR 2a, which reads only): the
    create's `--body` cap is 128 KiB, the route's own
    (`KEYSET_UPLOAD_BODY_LIMIT`, `service/src/admin_http/write.rs`), and
    the enable or disable `PATCH`'s 64 KiB, as every other write's; each
    counted on the raw bytes sent, after the client appends any flag
    member. **Closed** by S9b PR 2b: [HTTP](#http) states the per-route
    caps, and the create sends at most 131,072 bytes ([S9b PR 2b, the
    keyset-version writes, as
    built](#s9b-pr-2b-the-keyset-version-writes-as-built)).

## Not verified

- Nothing was built or run for this proposal but the docs check and an
  offline `cargo tree` in a scratch copy of the workspace (the closure
  figures for x86_64 Linux and every target, and the feature sets above,
  `zeroize`'s `alloc` included).
- The two accepted public key forms of key loading step 4 were taken from
  the lead's ruling and the DER of the two algorithm identifiers, not
  checked against rustls's output for a real key.
- That `aws-lc-rs` builds in the macOS and Windows legs: not tried
  (deferred with that support).
- rustls API names (`Resumption::disabled`, `enable_early_data`,
  `CertifiedKey::keys_match`, `pki_types::pem`'s slice parser and its
  `b64_buf`) were read from the locked sources, not exercised.
- How S7 frames responses (`Content-Length` on every response, keep-alive)
  was a requirement here. The framing (`Content-Length`, the one
  `Content-Type`, no `Content-Encoding`, no 204 or 304) was read in the
  router's code and the locked `hyper` and `axum` sources for the contract
  paragraph of 2026-12-17, not observed on the wire; keep-alive was not
  checked. The listener closes a connection after its 1,000th request
  (that answer carries `Connection: close`; `service/src/admin_http/serve.rs`,
  a limit no deployment setting changes), far above the client's two.
