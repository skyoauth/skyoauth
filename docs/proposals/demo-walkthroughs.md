# Proposal: demo walk-throughs of the critical user journeys, one video per milestone

Status: Draft; the pipeline and the journey runner are implemented, eight
journeys are. Implemented
(`scripts/demo/`, see its README): the static player, the Playwright and
`ffmpeg` renderer with its WebVTT sidecar, the transcript format and its
check (schema, timestamps, secret shapes and the committed test-key seeds),
an invented sample transcript and sample milestone, the chapters and the
milestone render (section 6, all four PRs of 6.11), the `demo-transcripts`
job of `ci.yml` (in `CI passed`, with `check-milestone`), the separate
`demo.yml` workflow that renders the sample transcript and every golden
milestone directory into run artifacts, and the Dependabot entry for its
one npm dependency, `playwright`; the journey runner and the redaction at
the source (section 2, items 1 and 2, "As built" there), and eight
journeys, M1a-9, M1a-6 (at library level and on the admin read router
with a verified peer), M1a-8 (at library level on the replica
harness), M1a-5 (the deployment-local socket as raw JSON lines, with
the `skyoauth-operator` library as the workstation), M1a-3 (at
library level: the S3b grant writes and grant selection), M1a-4 (at
library level: the second-approver flow of the toggle, a keyset version
and a trust source, with the operation and policy reads on the admin
router with a verified peer), M1a-2 (at library level: the audited
workload and grant writes and the bare binding writer, two tenants with
the same names and their crossed references) and M1a-1 (at library
level: an empty installation provisioned with no SQL, from the bootstrap
to a grant, each object read back and the chain verified), with their golden
transcripts in
`tests/demo/golden/m1a/`. Not
implemented: every other journey of section 1, and the release assets of
section 5. The rest of this text is the plan as
proposed. It answers a request
of the user (2026-11-27): "a demo walk-through video for the CUJs (no need to
show every permutation) of each milestone". Each choice is labelled **lead
pick** (an implementation choice open to ordinary review) or **open user
question** (listed under "Decisions requested"). State claims about the code
are as of `main` at `a6a75e5`, read against the repository for this revision
(see "Not verified": no journey, workflow or pipeline was run). Revised after
the lead's review: the Needs and status tables are corrected against tasks
§8, §9 and §13 and the scenario registry; the consistency rule, the delivery
rule and the dependencies are rewritten.

A walk-through shows one journey end to end, with a caption for every step, and
leaves out the permutations: the conformance scenarios of
[tasks §8](../skyoauth-tasks.md) stay the proof, a walk-through is a guided
tour of the same behaviour for a person who will not read the tests.

## What a walk-through is, and is not

- **Is:** a scripted, deterministic run against the service code and a private
  PostgreSQL, whose commands (or captioned
  library calls, where no command exists yet or a journey does not run the
  command yet; §4 and open question 6 (Decisions requested)), redacted outputs and captions are played back as a video.
- **Is not:** evidence. A conformance scenario (`tests/conformance/scenarios.toml`)
  is the only thing that gates a release; a demo that passes proves nothing the
  scenarios do not. A demo script that diverges from its scenarios is a bug in
  the demo.
- **Is not committed as video:** the video is a retained artifact of a gate
  run or a release asset (section 5), never in git (size). The scripts, the
  renderer and the small text **golden transcripts** are in git.

## 1. The critical user journeys per milestone

Each journey lists the conformance IDs it maps to (tasks §8), the slices that
must have landed (S-numbers as tasks §13 "Plan splits" and the lead's slice
plan name them; T-numbers as tasks §9 and §13 name them), and what the viewer
sees. **Lead pick**: the list is the smallest set that covers the journeys of
each milestone; it does not claim to cover each milestone's gate (Gate M1a
also names the audit sink, replay and public-key metadata, which M1a-7 and
the optional rows add only in part), and a journey that needs a later
milestone is placed in that later milestone. "Library level" means the
journey can be driven through the service and operator libraries (the
scenarios' bare registry writers, the admin read router with an
already-verified peer, the local transport codec), with captioned library
calls instead of commands, because the surface that would serve it is not
built or, where it is built, because the journey does not run the command yet
(§4 and open question 6 (Decisions requested)).

### M1a: workload authority, the operator and recovery

| # | Journey | Maps to | Needs | The viewer sees |
| --- | --- | --- | --- | --- |
| M1a-1 | Provision an empty installation with no SQL: bootstrap the first `security_admin`, then tenant, audience, principal, trust source and grant through the operator | A48 (workload chain), A32, A64 | built at library level (`demo::m1a_1`): the bootstrap's library call (`registry::bootstrap_instance`), the S2a egress write, the audited S3a and S3b writes (`admin::*`; D3 ruled by the user, 2026-11-27, relayed by the lead; recorded in tasks §13 (#195); with `widening_second_approver` on a widening grant write is refused, as no grant operation kind exists yet, so the journey runs with it off), the source create (`trust::submit_create_source`), and the bare tenant writer (the IR-034 interim rule (lead decision, 2026-11-24) kept `create_tenant` off every HTTP surface until the `secret_namespace` generator was ruled; S10a-6 serves `POST /admin/v1/tenants` with it, and the journey still uses the bare writer), operator writers (the audited S5 enrollment and role binding writes and their routes exist, but the journey's `trust_admin` comes from the bare writers; roles do not inherit) and binding writer (no audited binding write exists); served: the routes of its tenant, principal, service, binding, grant, resource server, assignment and egress writes (S4; the source, keyset and operator write handlers exist), S7b (S6 is folded into it) and S3c (not merged); S7 (the key algorithm set ruled by the user, 2026-11-27, relayed by the lead; recorded in tasks §13 (#195); the algorithm, form and key validity check is U6, merged as #198); S9 (the remote mTLS client; complete as of 2026-12-19: S9a #403 and #406, S9b #412 to #432 and its hardening #435 to #443; S9c, the signer seam, is not built and not needed here) and the T13.3 workstation binary (its `remote` commands exist for every served route; the workload writes get theirs in S10b); the local-transport binding path (served by `serve()` since slice 1 of the binding slice); S10a and S10b, the T13.8 chain ([the workload admin routes proposal](workload-admin-routes.md)). Over the wire (can be, not built; see "Over the wire" below the table): the steps with a served route can be driven through `skyoauth-operator remote ...` against the served admin listener: `remote status`, `remote egress-allowlist create` and `get`, `remote operators enroll` and `remote operator-roles create` (the tenant's `trust_admin`, with `--tenant`) with their `get`s, and `remote trust-sources create` and `get`; the bootstrap stays `skyoauth-operator bootstrap` on the local socket, and the tenant, principal, service, resource server, assignment, binding and grant writes have no served route and so no command | an empty database, then each object created with a generated ID and a revision; a final read of the chain; no `psql` anywhere |
| M1a-2 | Two tenants, the same labels, crossed references | A49, A29, A43 (the write side; the exchange side is M2) | built at library level (`demo::m1a_2`): the audited workload, service and grant writes (`admin::*`), the gated source create and the bare binding writer; served: the routes of its tenant, principal, binding, grant, resource server, assignment and egress writes (S4; the source, keyset and operator write handlers exist) and S7b (S6 is folded into it) | identical names in two tenants get distinct IDs; a write that names the other tenant's object is denied and reveals nothing |
| M1a-3 | Several grants for one audience: the generated selector picks the actor, an override or the wrong tenant denies | A25, A50 (A45 is M2) | built at library level (`demo::m1a_3`): grant selection (`registry::select_grant` and `policy::match_binding`) after the S3b grant writes (`admin::create_service_grant`); served: S4 routes for those writes and S7b (S6 is folded into it), and selection itself is served by the M2 exchange | the selector the server generated, the authorized choice, and the denials |
| M1a-4 | A widening write needs a second approver: the toggle, a gated keyset version and a gated trust source | A48, A04, A05 (not A37, which is the predicate row) | built at library level (`demo::m1a_4`): the gated requests and the approve, cancel and reject (#114 to #118, #136, #161), with the S4a operation reads and the policy read on the admin router with an already-verified peer; on the wire: the approve, cancel, reject and write routes are on the admin router (S4-1 to S4-3) but not driven yet, and no listener serves it until S7b (S6 is folded into it); not S8. Over the wire (can be, not built; see "Over the wire" below the table): the admin listener serves these routes since S7b-4, so the journey can be driven through `remote instance-security-policy get` and `update` (the toggle), `remote operations list`, `get`, `approve`, `cancel` and `reject`, `remote keyset-versions create` and `list` (a keyset parent still has no writer or route), `remote trust-sources create` and `get`, and `remote egress-allowlist create` and `disable`, each widening write with `--acknowledge-widening` | the first actor's write returns a pending operation and changes nothing; a distinct `security_admin` approves; one transaction applies it; the audit event |
| M1a-5 | Recovery: the operator signs a challenge offline, the registry verifies, a replacement credential is enrolled, a replay is refused | A32, A64 (the Linux leg) | built (`demo::m1a_5`): the service's local transport on a private socket as raw JSON lines, the `skyoauth-operator` library as the workstation; the `skyoauth-operator` binary (its offline `verify-challenge`, `sign`, `verify-response` and its socket subcommands) is not shown yet; served: S7 (the socket itself is served by `serve()` since slice 1 of the binding slice; there is no binding subcommand) | the instance-bound challenge on one side, the signature produced on the workstation (the private key never shown), the restore, the same response refused a second time |
| M1a-6 | Fail closed: a missing role, a token or claim in place of a registered credential, a closed bootstrap | A22, A32, A48 (partial) | library level and the admin read router now; the roles of S4 to S7 on the wire. Over the wire (can be, not built; see "Over the wire" below the table): a missing role as any `remote` command of an operator without it (403, exit 1), an unregistered client certificate (401, exit 1) and a chain the listener does not trust (the handshake refused, exit 6), and the closed bootstrap as `skyoauth-operator bootstrap` on the local socket; the CLI sends no token or claim header, so that lever stays a harness request (`security::a22_wire`). A22 with the built binary (`security::a22_binary`, #418, #420) already runs the reads' refusals against the real listener, as a test, not as this journey | each denial with its typed error and the same 401 or 403 for every lever; no write left behind |
| M1a-7 | The audit trail (partial): an admin write leaves an event; the audit sink fields cannot be written online; no public key is enrolled without a sink | A48 (the M1a negative: an online write to the audit sink fields; no test is listed for it yet), A19 (the M2 negative: refusing to enrol a public key without a sink), as partial evidence; Gate M1a text, T13.3, OQ-TM-12 | the D6 forwarder (ruled by the user, 2026-11-27, relayed by the lead; recorded in tasks §13 (#195); not yet built) and its configuration check at startup. The admin router (served on the admin listener since S7b-4) has no audit read (`service/src/admin_http/mod.rs`), so an event is shown only through library calls; an admin write can now be made through a `remote` command (`remote egress-allowlist create`, say), but the journey stays blocked on the forwarder and an audit read | one write and its event (library level), the refused online write to the sink fields, and a sink outage raising an alert and a local record once the forwarder exists |
| M1a-8 | Optional: the replay primitive: one single-use proof, two replicas, one committed consumption | A24 | the replica harness (merged, library) | two replicas, one winner, the loser refused |
| M1a-9 | Optional: `single_use` refused (A54, partial) | A54 (the M1a stage `single_use rejection`; the renewal with a reused then a rotated token is the M2 stage, T21.6, T23.1, T23.5 and T23.6, and there is no workload library in M1a) | the registry writes (library) | a reusable TokenReview source accepted, a `single_use` enrollment or import refused |
| M1a-10 | Optional: the local socket refuses another UID | T13.4 (the root-only local transport tests, #178) | the local transport (merged, library); it needs root and a second local user, so it runs in the root step of `service-nextest` (profile `ci-root`), not in `scenarios-pg` | a second UID refused at the socket; the service UID served |

**Over the wire, through the remote CLI (can be; not built).** Since
S7b-4 (S7b-4b, #399) the service serves the admin router on its admin
listener over mutual TLS, and every family of the remote client is
merged (S9b PR 1a to 5d, the first #412, the last #432; [the remote client proposal's
overview](operator-cli-remote.md#s9b-as-built-overview)), so the parts
of M1a-1, M1a-4 and M1a-6 that have a served route can be driven through
`skyoauth-operator remote ...` against that listener, as commands in
place of library calls (the commands each journey would use are in its
row). No journey does so yet: the journeys are built at library level,
as their rows and the "as built" texts below say, and the wire form is
the test session's to write (§4); no conformance stage counts it. M1a-7
stays blocked (no audit read, no forwarder) and M1a-10 stays in the root
step, unchanged. A wire journey needs:

- the built `skyoauth-operator` binary, as A22 with the built binary
  runs it (`SKYOAUTH_OPERATOR_BIN`, `tests/security/a22_binary.rs`);
- a served listener stage on a fresh database, as the A22 TLS stages
  start one (`ServedListener`, `tests/security/tls_fixture.rs`), with
  deterministic IDs (its `start_with_ids`) so the golden transcript is
  stable;
- per operator, a client certificate and key of the TLS fixture
  (`tests/conformance/fixtures/_tls/tls.test-key.json`), a private key
  file of mode 0600, and the operator enrolled with a canonical public
  identity (the bare bootstrap input's other forms are refused by the
  client);
- the bootstrap on the deployment-local socket (`skyoauth-operator
  bootstrap`), since no remote command bootstraps;
- the transcript's redaction of the endpoint, the server name and every
  workstation path (the binary prints none of them; the transcript check
  should hold it);
- for the steps with no served route (M1a-1's tenant, principal,
  service, resource server, assignment, binding and grant writes; a
  keyset parent in M1a-4), the library calls kept, captioned as such.

M1a-1 as built (`demo::m1a_1`): a fresh test database with no recovery
state, an empty audit chain and rows only in the four tables the
migrations fill; the bootstrap's library call writes the first
`security_admin` (identity, credential, role binding) and the committed
TEST-ONLY recovery key's public key; the `security_admin` adds the egress
allowlist entry of the source's discovery document
(`admin::create_egress_entry`, applied at once with
`widening_second_approver` off); a tenant comes from the bare tenant
writer (IR-034) and its `trust_admin` from the bare operator writers; the
`security_admin` creates a resource server and assigns it to the tenant,
and the `trust_admin` a workload principal, a service principal with its
identity on that audience, the trust source (`trust::submit_create_source`),
a binding through the bare binding writer and a delegation grant through
the S3b grant write (`admin::create_service_grant`). Each object shows its
generated ID (from the request's generator for the audited writes, from
the journey's calls of the same `SequentialIds` for the bare writers, the
bootstrap and the source) and its revision, and each audited write its
event. Every object is then read back with its `get_*` reader and equals
the row its write returned and the values written, and the audit chain is
verified intact through the shared ledger helper
(`registry::verify_audit_chain`), with one event per audited write (nine)
and none for the bare writers. One missing role (A48's "missing roles
deny"): the `security_admin`, which holds no `trust_admin` binding in the
tenant, writing the source is `SourceWriteError::Unauthorized`, with every
table and the chain unchanged (M1a-6 shows the full set of refusals).
Against the row: "no `psql` anywhere" holds (every row comes from a
service library writer), but "through the operator" does not yet: the
calls are library calls, the bootstrap is not shown on the
deployment-local socket, and "a final read of the chain" is a library
check, not a served or listed audit read (none exists; the served audit
read blocks M1a-7), so the journey reads each object back with its `get_*`
reader, not from an audit event list. Of A32 and A64 only the stored
recovery key is shown (the signed recovery is M1a-5's). Not shown: a
keyset (the trust source alone is shown), an audited tenant write
(IR-034), an audited binding write (none exists) and the audited operator
enrollment (`admin::enroll_operator`, which A48 drives). Not served: the
admin router registers write handlers for trust sources (create and
update), keyset versions and operators (enrollment, disable, credentials
and role bindings), but no route yet for the tenant, workload principal,
service principal, binding, grant, resource server, audience assignment or
egress entry writes the journey makes, and no listener serves the router
until S7b (into which S6 is folded); the served form of this journey needs
those remaining S4 write routes, S7b, the remote mTLS client (S9) and the
workstation binary's admin commands (T13.3). Since then (2026-12-19): the
listener serves the router (S7b-4b, #399), the instance egress allowlist
writes are served, and the remote client's commands exist (S9b), so the
journey's egress entry, operator enrollment and role binding, and trust
source can be driven through `remote` commands ("Over the wire" above);
the tenant, principal, service, resource server, assignment, binding and
grant writes still have no route, and no journey drives the wire yet.
Since then, the admin router serves the resource server (S10a-1),
assignment (S10a-2), tenant (S10a-5 and S10a-6), and workload principal
and service identity (S10a-7) writes of
[the workload admin routes proposal](workload-admin-routes.md); the
binding and grant writes still have no route, the `remote` commands for
the new routes are S10b's, and no journey drives the wire yet.

M1a-2 as built (`demo::m1a_2`): two tenants, and two resource servers
both named `api`, each assigned to one tenant only (an audience is unique
in the instance, so each tenant's is its own). Each tenant's
`trust_admin` writes the same names: a workload `release-pipeline`, a
service `deploy-api` on its tenant's audience, a source `ci`, a binding
`release-deploy` and a grant `release-to-deploy`; the ten objects get ten
distinct generated IDs, none holding a name (A49's positive). Each ID
reads back under its own tenant and is `NotFound` under the other, as an
ID of its kind never written (A29's and A49's reads). A duplicate name in
one tenant is refused with the unique key alone, naming no tenant, ID or
label. The crossed references are each set beside the same write naming
an ID never written, and each gives the very same error (its `Debug` and
`Display` compared): tenant B's grant write naming tenant A's workload as
actor, tenant A's service as target or tenant A's binding, and tenant B's
binding naming tenant A's source or workload, are refused by their `0004`
composite foreign key (A29); a principal update (at its revision and at
another, never `StaleRevision`), a grant disable and an audience added to
a service identity, addressed to tenant A's object through tenant B, are
`NotFound` (A49's probe); tenant B's `trust_admin` writing in tenant A is
`Unauthorized`, a different error from that `NotFound` (it says this key
may not write there), but the same for tenant A as for a tenant never
written and for tenant A's principal as for one never written. A43's
write side: tenant B's `trust_admin` registering tenant A's audience
again or updating its resource server is the `Unauthorized` an audience
never registered or a resource server never written gives (instance
authority, refused before any lookup); tenant B's grant, service
principal and service audience naming tenant A's audience are refused by
the assignment foreign key, as for a resource server never written; tenant
A's own service and direct grant on it apply (the control). After each
class of denial the ledger of every table and the audit chain is
unchanged. Against the row: "reveals nothing" holds for every refusal
shown, compared with an ID (or audience, or tenant) never written; no case
the journey drives gives the other tenant's object a distinct error. The
refusals are typed errors at library level, not wire responses. Not
shown: the `0005` operation guards of A29 (reached only through the
registry's test-support operation insert; the second-approver flow refuses
another tenant's operation as not found first), export and reapply (A49,
not built), and the exchange side (M2). The operators are written with the
bare writers, the tenants with the bare tenant writer (IR-034) and the
bindings with the bare binding writer (no audited binding write exists).
Not served: the admin router registers write handlers for trust sources
(create and update), keyset versions and operators (enrollment, disable,
credentials and role bindings), but no route yet for the tenant, workload
principal, service principal, binding, grant, resource server, audience
assignment or egress entry writes the journey makes, and no listener
serves the router until S7b (into which S6 is folded); the served form of
this journey needs those remaining S4 write routes and S7b.

M1a-3 as built (`demo::m1a_3`): two tenants assigned one resource server
(the audience); in tenant A two workloads (`release-pipeline`,
`audit-pipeline`), two services and one partner CI source through the
audited writes, and four grants of that audience through the S3b grant
write, each with the ID the write generated: direct of `release-pipeline`,
its delegations to `deploy-api` and to `audit-api`, and the delegation of
`audit-pipeline` to `deploy-api`; tenant B has its own workload, source,
binding and direct grant under the same names. Evidence of a production
deployment (simulated: no proof is verified, a note says so) fits the
bindings of both actors, and without a grant the lowest ID,
`audit-pipeline`'s, would be picked. Each generated grant ID, in its own
mode, selects exactly its stored grant, actor, target and audience and
only its own actor's eligible binding, which `match_binding` then picks
(A25's and A50's positives); evidence that fits only `audit-pipeline`'s
binding gives the direct grant of `release-pipeline` no binding, with no
fallback. A grant asked for in another mode and a grant's name in place of
its ID select nothing (the override), and so do tenant B's grant under
tenant A, tenant A's grant under tenant B and tenant A's grant on tenant
B's source (the wrong tenant): each is the one
`SelectionError::NotSelectable`, the value a never-written grant ID gives,
with one text and no source error, and the ledger of every table and the
audit chain is unchanged. A grant of `release-pipeline` that lists
`audit-pipeline`'s binding, and one that lists tenant B's binding, are each
refused at create by the `0004` foreign key
(`service_grant_binding_binding_id_fkey`), nothing written. Against the
row: "the selector the server generated" is the grant ID the S3b write
takes from the request's generator (T10.2; the deterministic
`SequentialIds` here, so the transcript is stable); handing that selector
to a client is not built. The override shown is the mode
and the name: `select_grant` takes no subject or target, so a subject or
target override is M2's, as are the proof verification at the selected
source and the wire `invalid_grant` (ERR-020). The bindings are written
with the bare binding writer (`registry::test_support`), since no audited
binding write exists, the two tenants' `trust_admin`s with the bare admin
writers (identity, credential, role binding; set up directly, not through
an audited write), and the tenants with the bare tenant writer (the
journey predates the served tenant create of S10a-6, IR-034). Not
served: the S4 grant routes and the admin listener (S7b, into which S6
is folded); the served form of this journey needs both, and selection on
the wire needs the M2 exchange.

M1a-4 as built (`demo::m1a_4`): one instance with two `security_admin`s
and a tenant's `trust_admin`; while `widening_second_approver` is off, two
egress allowlist entries and the tenant keyset's first version
(`signing-a`, day 0 to day 30) apply at once (`success_widening`). The
toggle (A48): the first `security_admin`'s request to turn it on returns a
pending `instance_security_policy_update` and changes no table but
`administrative_operation`, `audit_event` and `audit_chain_head` (the
journey compares every table's rows before and after); the second
`security_admin` reads the operation on the admin router with a verified
peer; the requester's own approval is `SelfApproval` and the
`trust_admin`'s `Unauthorized`, nothing written; the second
`security_admin`'s `prepare_approval` and `approve_operation`, echoing the
digest and revision the read showed, apply it in the caller's
transaction: before the commit another connection still reads the old
policy and a pending operation, after it the policy is on at revision 2,
the operation `applied`, and `administrative_operation.approve` (the
approver) and `instance_security_policy.update` (the requester) are in the
chain; a second approval is `NotApprovable(Consumed)`. Turning the setting
off (acknowledged as widening) goes pending too and the second
`security_admin` rejects it. A gated keyset version (A04, A05): an upload
with a private member `d` is refused at Stage A before any transaction;
the rotation key `signing-b` (from day 20) goes pending with no version
written, and its plan, read on the wire by the requesting `trust_admin`,
holds the public projection only (`crv`, `kid`, `kty`, `x`, `y`, the
upload's `use` dropped); the
`trust_admin` cannot approve it (`Unauthorized`), the first
`security_admin` does, and the keyset keeps its ID and first version and
has both, whose windows overlap from day 20 to day 30 (A04's overlap as
windows: no token is verified). A gated trust source (A05): a request
goes pending, its egress entry is then disabled (not widening, applied at
once), and the approval is refused with
`ApprovalError::Source(EgressNotAllowed)` naming `discovery_url`, nothing
written and the operation still pending, which its requester then
cancels; a second source on a listed destination goes pending and the
second `security_admin`'s approval writes it, the stored row equal to the
request's in every column (its policy included), its operation then
`applied`. Against the row: every step
is shown at library level; the approve, cancel and reject are library
calls, not the S4-1 routes, which exist on the admin router but no
listener serves until S7b (S6 is folded into it). Since S7b-4b (#399)
the listener serves them, and the journey can be driven through the
`remote` commands its row names ("Over the wire" above), the gated
egress writes included; no journey does so yet. Not shown:
`single_actor_mode` (a deployment setting mirrored at start;
`security::a48` covers it), the operators' enrollment through the S5
operator writes (the bare writers write them here, as every scenario
fixture does), a keyset parent's create (no writer exists for it), and
the egress allowlist writes under the gate (an egress create or enable
goes pending there as the operation kinds `egress_allowlist_entry_create`
and `egress_allowlist_entry_enable`,
[egress-gated-operation-kinds](egress-gated-operation-kinds.md); the
journey adds its entries with the gate off).

M1a-8 as built (`demo::m1a_8`): the order that names a winner is staged
with one waiter (the first replica consumes in an open transaction, the
second is seen blocked behind it, then the first commits or rolls back);
the free races are symmetric (both replicas present the same proof with
the same values) and show only the outcomes, never the winner. A holder
with two queued `INSERT ... ON CONFLICT DO NOTHING` waiters does not name a
winner: both wait on the holder's transaction, not on each other, wake
together when it rolls back and race again, so which one consumes is not
deterministic (measured; the journey's module docs give the counts).

M1a-5 as built (`demo::m1a_5`): every recovery operation (bootstrap,
`issue_challenge`, the wrong-key restore, the preview, the restore and its
replay) is one raw JSON line on the service's `LocalTransport`, bound in a
private directory on a fixed clock, and each reply is shown byte for byte;
who authorizes and the recovery state are library reads, and the audit
events a read-only query; the workstation side is the
`skyoauth-operator` library (`parse_challenge`, `check_challenge`,
`sign_challenge` with a `SoftwareSigner` on the committed test key). The
challenge is checked against its instance and expiry (another instance and
the expiry are refused on the workstation), a response signed with another
key is refused with `not_restorable` and no write, the preview enrols
nothing, the restore revokes the old credential and rotates the recovery
key, and the same response bytes sent again are refused with
`not_restorable`, the ledger unchanged. The signature is never shown
(only its length), nor `M` in hexadecimal (its length and members are).
Not shown: the operator binary, a
hardware signer, the macOS and Windows legs of A64 (deferred: the first
release is Linux only, tasks §8, "Platforms of the first release") and the
bootstrap half of A32.

### M1b: human authority and state

Before any M1b slice starts, the lead decides OQ-GW-15 and the schema gains
`RouteBundle.kind` (Gate M1b, tasks §9). The human tables do not exist yet, and
no M1b test exists.

| # | Journey | Maps to | Needs | The viewer sees |
| --- | --- | --- | --- | --- |
| M1b-1 | Initial human provider through a staged plan: dry run, approval, guarded commit | A47, A48 (human chain) | the human registry and the provider transition (T13.9, M1b) | the plan text, the diff, the approval, the one commit that advances the pointer and the epochs |
| M1b-2 | A generic write to the active provider is refused atomically | A47 | as above | PATCH, import and reload each rejected; epochs unchanged |
| M1b-3 | Two origins, two tenants, two providers | A46 (resolution only; the redirect is M3) | versioned origins (T14.7, M1b) | each registered origin resolves its own provider and tenant; a spoofed Host or forwarded header denies |
| M1b-4 | Route bundle approval | A58 (the registry-only part) | route bundles and the controller identity (T14.9, M1b) | a prepared bundle, the exact mode-bound approval, a stale approval denied |

### M2: usable WIF and the bearer gateway

| # | Journey | Maps to | Needs | The viewer sees |
| --- | --- | --- | --- | --- |
| M2-1 | A GitHub Actions push gets a scoped token | A01, A02, A30 | T20, T21, T22 with the mock GitHub issuer (planned, layout §1.2) or `envoy_k3s`; real GitHub only in the live push-to-main leg | a simulated push proof (captioned "simulated"), the token's audience and scope, the PR, dispatch and wrong-ref contexts denied |
| M2-2 | A k3s workload gets a scoped token through TokenReview | A06, A07, A28 | T20, T21, T23 with the mock TokenReview (planned) or `envoy_k3s` | the service-account proof (simulated), the token for the selected tenant and cluster, a wrong cluster denied |
| M2-3 | The same token through Envoy to a backend; spoofed and direct paths denied | A36, A13 | T20 to T23, T25, T26, the test-only reference backend, `envoy_k3s` | the positive bearer path, then the spoof, the outage and the direct-backend attacks |
| M2-4 | Issuer key rotation without a client change | A19, A04 | T20, T24 | the overlap window, the same client config before and after |
| M2-5 | Disable a grant with a token outstanding | A21, A23 | T20, T21, T26 | no new issuance, the residual TTL stated, a live check denying where one is committed |

### M3: browser sessions and the TypeScript SPA

M3 has no transcript source: the SPA is recorded with Playwright (section 2).

| # | Journey | Maps to | Needs | The viewer sees |
| --- | --- | --- | --- | --- |
| M3-1 | Sign in to the SPA and call a backend through the browser gateway | A08, A46, A51 | T30 to T33 | the redirect, the callback bound to the browser flow, the cookie never readable by script, the backend call with typed human-session evidence |
| M3-2 | Unsafe calls without the right Origin or CSRF header, mixed credentials | A09, A10, A40 | T32, T33 | each denial before any credential is forwarded |
| M3-3 | An attacker-initiated callback in a victim's browser | A51 | T30 | no victim session created, replaced or linked |
| M3-4 | A session ends: idle, absolute, revoked, store unavailable | A11, A33 | T31 | 401 or 503 as specified, never fail-open |
| M3-5 | The human IdP is down; workloads and the operator still work | A20 | T30, M2 | the fresh login fails closed, a WIF exchange and an operator recovery succeed |
| M3-6 | A long stream outlives its credential and reconnects | A12, A56 | T32 | the close at the lease, the reconnect with a fresh credential, no restarted mutation |
| M3-7 | First login policy: default denies, opt-in creates one zero-privilege principal (moved from M1b: A60 has no M1b stage) | A60 (the M3 browser stage) | T30.4, T30.8, and the enrolment and client policy of M1b | the default denial, the opt-in write, the single principal that results |
| M3-8 | Cookie containment: no Cookie or CSRF header reaches a backend, no Set-Cookie leaves one | A18 (the M3 stage) | T25.4, T32.3, T32.4, `envoy_k3s` raw capture | the capture at a billing, a public and a no-Check backend; the fixed SkyOAuth cookie flows still working |

### M4: native OAuth and the reusable Rust CLI

| # | Journey | Maps to | Needs | The viewer sees |
| --- | --- | --- | --- | --- |
| M4-1 | Native login with an explicit confirmation | A27, A52, A59 | T40 | the CLI showing a port and a code, the page asking for the matching acknowledgement, the token |
| M4-2 | A malicious concurrent native request | A59, A27 | T40 | the legitimate CLI unaffected; no silent replacement |
| M4-3 | Refresh rotation, a replay revokes, the opt-in exact retry | A34, A57 | T40 | the rotated successor, the replay and the revoked family, the retry inside 30 s returning one successor |
| M4-4 | The CLI with no server dependency, walked through on one OS (Linux; the user said there is "no need to show every permutation", section 6.2) | A41 | T40; `native-3os` covers the three OSes | the run on Linux, no plaintext keychain fallback |
| M4-5 | A human CLI token accepted by a backend, a forged one refused | A44, A55 | T40, T41 | the explicit human profile accepted, a WIF token in a human shape denied |

### M5: deployment, migration and v0.1

| # | Journey | Maps to | Needs | The viewer sees |
| --- | --- | --- | --- | --- |
| M5-1 | A provider switch with unchanged artifacts | A14, A42 | T51 | the same SPA and CLI artifact hashes and endpoints before and after, human re-authentication only |
| M5-2 | Migration keeps IDs, modes and revisions | A15, A16 | T51 | the before and after of the preserved objects, dormant impersonation still disabled |
| M5-3 | A rollback after an independent change | A17, A35 | T51, T21.8 | the independent policy change untouched, no resurrected state, consumed proofs still consumed |
| M5-4 | Signer compromise and standby promotion | A62 (the M3 and M5 stages), A19 | T32.14, T50.3, T52.5 | the audited promotion, the denial of unpromoted-standby evidence |
| M5-5 | Rotate a provider secret versus change the issuer | A63 (the M1b, M3 and M4 stages) | T13.9, T30.9, T52.5 | the credential-only revision keeping sessions, the semantic change needing the guarded transition |

## 2. The mechanism

**Lead pick**, in four parts, each replaceable without the others.

1. **A journey runner** drives the service and a private PostgreSQL with the
   conventions of the existing scenarios crate and harness (an environment
   variable for the database, per-test databases from the template-database
   isolation, the deterministic ID generator under `test-support`, the
   cross-UID conventions of the root step where a journey needs them). Each
   journey is a script of steps; a step is a command or a library call, a
   caption, and what to show. It emits a **typed transcript** as JSON lines:
   `caption`, `command`, `output`, `note`, with a monotonic step index and no
   wall-clock time, and writes the journey's `chapter` record at step 0
   (section 6.1). M1a journeys run through libraries today; a journey moves
   to commands against a served binary as the surfaces of section 3 land.
2. **Redaction at the source.** The runner redacts before it writes: private
   keys never reach the transcript (the operator signs in its own process and
   the transcript shows the public result), **signatures** are not shown
   either (a captured recovery response can restore an operator against an
   old database backup, the residual of TM-15), tokens and cookies are shown
   as their type, audience and scope with the value replaced, generated IDs
   are kept (they are opaque) but are stable only with the deterministic
   generator. A redaction test fails the run when a known secret pattern, or
   any value taken from a secret-holding variable, appears in a transcript.

   **As built (the runner PR), items 1 and 2** (layout §1.2, "Demo
   journeys"): the runner is the module `demo::runner` of the `pg` target,
   in the layer directory `tests/demo/`, with one module per journey
   (`demo::m1a_9`). A journey's library calls are `command` records, each
   after its caption; IDs come from `SequentialIds` (seed 0) and times from
   a fixed clock. The emitter accepts only printable ASCII (a line feed only
   in `output` and `note`, lines of at most 120 characters, records of at
   most 16,384 bytes as serialized) and panics otherwise, and writes the
   checker's canonical form; every transcript passes a format check and
   the redaction check before anything is written or printed. With
   `SKYOAUTH_DEMO_OUT` (an existing directory; an empty value fails) the
   transcript is also written to `<dir>/<m>/<journey>.jsonl`, through a
   fresh staging file renamed into place (created exclusively under a name
   no entry holds, as the operator creates its `--out` file, so never
   opened through a symlink or hard link planted there nor shared by two
   exports; written, synchronized, renamed, and removed if a step fails);
   a directory that, resolved (symlinks,
   `..`, a relative path), is, lies in or holds the golden tree, or whose
   copy would resolve into it (a dangling symlink at the copy's file
   included, its target resolved as far as it exists) or be a hard link of
   the golden, is refused before anything is written. The golden test always compares with
   `tests/demo/golden/<m>/<journey>.jsonl`, which it reads and checks like
   a transcript (format and redaction, against the run's secrets) before
   anything is written, and fails with a line diff of the two checked texts
   on a mismatch, or on a missing golden; a golden that fails the checks
   is reported by line or step and rule, with no diff (a step number read
   from it is not printed: the message gives the step expected).
   `SKYOAUTH_DEMO_BLESS=1` writes the golden instead, for review with `git
   diff` (any other value fails, and so does blessing where `CI` or
   `GITHUB_ACTIONS` is present, even empty). A second test runs the journey
   twice on two databases and requires byte-identical transcripts; it
   checks both against both runs' secrets before any diff. Redaction: no
   journey handles a private key or a signature (M1a-9 shows public
   results only); `redaction::token` shows a token or cookie as its type,
   audience and scope with the value `<redacted>`, and registers the value
   as a secret. The redaction check refuses the checker's secret shapes and
   timestamp shapes (mirrored in Rust, since `scenarios-pg` runs no Node
   before its tests, and pinned to `scripts/demo/transcript.mjs` by a
   digest of each mirrored declaration and of its limits, so any change to
   their source text fails the pin test until the mirror is reviewed; the
   boundary cases of `tests/demo/agreement.v1.json` run through both
   checks), every value of the committed `*.test-key.json` files in the
   checker's variants, each also in its printed form (`<U+0009>` for a
   TAB, as the checker's `printableName` prints it; the mirror prints every
   character that is not printable ASCII so, a superset) (a file with a
   key repeated in one object is rejected: the checker keeps both values,
   a plain JSON reader would drop one; a file name or key path that holds
   a configured value is shown by its place, `test-key file #N`,
   `property #N`, or `<secret N>` in a refusal, as the checker shows one),
   and the run's machine-specific values: the database URL as
   written, and, each alone as the harness's connection parser decodes it
   (percent-decoding included), its user, password, database name and
   host, and a Unix socket's directory and socket file
   (`<dir>/.s.PGSQL.<port>`), its host and port, the test database's and template's names, the
   workspace, test binary, temporary and home paths and the host name
   (values shorter than 8 characters, such as a port alone or a PID, are
   not checked).
3. **A player** is a small static HTML page (no framework, no network) that
   plays a transcript as a terminal: typed commands, output, caption bar. A
   browser journey (M3) is recorded directly with Playwright against the real
   SPA instead, with the same caption bar overlaid; it has no transcript, so
   the rules that name a transcript (section 5) need a different rule there,
   and so does frame redaction (open to the lead).
4. **Rendering.** Playwright records the player (`recordVideo`) and `ffmpeg`
   transcodes it to mp4, with the captions burnt in by the page, not by `ffmpeg`
   (no font handling in the pipeline), plus a WebVTT sidecar. No `asciinema` or
   `vhs` is needed. Recording is real time: about five minutes per milestone
   plus setup.

**Determinism and its hazards.** Fixed seeds, the deterministic ID generator,
a fixed terminal size, a fixed typing speed derived from the step index, and
no wall-clock value in the transcript. "Test clock" means each test's own
fixed clock (`FixedClock` in the harness and the wire fixture); the
injected-clock builder of layout §1.2 is only planned. Two runs of a journey
must give byte-identical transcripts, which the golden comparison below
checks; the video is only as stable as the encoder, so the transcript, not the
mp4, is what is compared. The hazards to name before any journey is written:

- CI installs the unpinned `stable` toolchain (no `rust-toolchain` file), so a
  transcript holds only fields the project formats itself, never a `Debug` or
  `Display` of a std or third-party type.
- Several tables have `created_at ... DEFAULT now()` columns (migrations 0001,
  0002 and 0005): those columns never appear in a transcript.
- The PostgreSQL image digest pin must be the same in any release or demo job
  as in `rust-coverage`, `service-nextest` and `scenarios-pg`. The pin check
  step reads `ci.yml` only, so a job in another workflow file is not covered
  by it.
- nextest runs tests in parallel processes: one transcript file per journey,
  joined in a fixed order by the render script, never one shared file.
- Journeys that are not deterministic by nature: real GitHub tokens (M2, so
  those journeys are simulated by default); a tag-triggered run, which is not
  the push-to-main run the live push leg needs (layout §4 and open question
  7b: whether its test-only binding accepts another ref is unresolved); the
  M3 Playwright recordings (no transcript); and M4-4, whose video shows one
  OS (section 6.2) while its conformance leg runs three.

**Where it lives.** **Lead pick**: the journeys are harness modules of the
existing `pg` target of `skyoauth-scenarios` (layout §1.2 allows up to four
targets, so no `demo` target is added), in a new layer directory declared with
`#[path]` like the existing ones. They always run in the `scenarios-pg` job
(except a journey that needs root, below) and compare their transcript with the committed **golden transcript**; when
`SKYOAUTH_DEMO_OUT` names a directory they also write the transcript there. **Required-check effect:** `scenarios-pg` is in `ci-passed`, so a golden-transcript
mismatch blocks a merge. That is intended (a changed transcript is a reviewed
change); it does not block a release. M1a-10 needs root and a second user, which
`scenarios-pg` does not have: it runs in the root step of `service-nextest`
(profile `ci-root`, which a separate root-step CI PR extends), not in
`scenarios-pg`. The runner PR amended `docs/testing/conformance-layout.md`
§1.2 ("Demo journeys") for the new directory and modules. A
`SKYOAUTH_DEMO_OUT`-gated silent skip is ruled out: the targets "never pass
vacuously" (layout §1.2). Test names must not match `a\d\d_` (the "no
orphans" rule of the registry check would otherwise demand that a stage claim
them), and the runner must not live in `tests/src`: that library compiles
against the service with `test-support` on, and
`service/tests/ungated_writes_private.rs` keeps `test-support` out of the
workspace's libraries. The golden transcripts are committed text (small,
reviewable diffs); a changed transcript is a reviewed change. The player and
the render script are under `scripts/demo/` (Node, as `scripts/ci/`). Not
committed: the mp4 files.

**Extra dependencies (need the lead's approval at implementation time).** The
statement "no new crate" holds only for this PR. Implementing the plan needs:

- `skyoauth-operator` as a dev-dependency of `skyoauth-scenarios` (approved by
  the lead and landed with #214; the operator crate does not depend on the
  service, so the direction is allowed);
- npm `playwright` in a new `scripts/demo/package.json` and lockfile, with a
  new Dependabot entry for it (`.github/dependabot.yml` has none for it);
- a browser and `ffmpeg` on the runner.

## 3. What is demoable now

"Nothing end to end" is true only for **served** surfaces: the service binary
does health, `migrate` and the deployment-local socket (served by `serve()`
since slice 1 of [the binding slice](local-socket-binding.md)) and nothing
else, the admin router is served nowhere
until S7b (into which S6 is folded; tasks §13, D5). The operator binary has its online commands (D2:
`bootstrap`, `issue-challenge`, `preview`, `restore` and `status`, which reach
only that socket; `--socket` defaults to the service's path since slice 2 of
the binding slice) and its offline `verify-challenge`, `sign` and
`verify-response`, and no admin commands yet; no journey runs the binary yet.
Since then (2026-12-19): the admin listener serves the admin router
(S7b-4b, #399), and the operator binary has its `remote` commands over
mutual TLS to it (S9a and S9b; S9c, the signer seam, is not built); the
table's "S7b" entries and its "S9" (the remote client) are met, and the
journeys that can be driven through those commands are in §1, "Over
the wire". No journey runs the binary yet. At library level
several M1a journeys run today in the scenarios, as follows (a stage marked
`planned` lists partial tests that count for nothing in the report).

| Journey | Library level today | Served or on the wire | Unblocked by |
| --- | --- | --- | --- |
| M1a-1 | built at library level (`demo::m1a_1`): the bootstrap's library call, the egress writer, the audited workload writes (the S3b service identity and grant writes included) and the source create, each object read back with its `get_*` reader, the chain verified at library level; the tenant, its `trust_admin` and the binding through the bare writers | the bootstrap, on the deployment-local socket (served by `serve()` since slice 1 of the binding slice) as raw JSON lines (not driven by `demo::m1a_1`); the rest of the journey is not served | the remaining S4 write routes (tenant, principal, binding, grant, resource server, assignment, egress; the source, keyset and operator write handlers exist), S7b (S6 is folded into it), S3c, S7 and the workstation binary's admin commands for the workload routes, S10b (S9, the remote client, is complete: S9b #412 to #432, hardening #435 to #443; its online socket commands exist; `--socket` defaults to the service's path since slice 2 of the binding slice) |
| M1a-2 | write side: A29 (implemented), A49 and A43 (partial), the `a49_wire` reads; built at library level (`demo::m1a_2`) | the admin read router with an already-verified peer (not driven by `demo::m1a_2`) | the remaining S4 write routes (tenant, principal, binding, grant, resource server, assignment, egress; the source, keyset and operator write handlers exist), S7b (S6 is folded into it) |
| M1a-3 | A25 and A50 (implemented); the S3b grant writes; built at library level (`demo::m1a_3`) | none | S4 routes for the grant writes, S7b (S6 is folded into it); the M2 exchange for selection on the wire |
| M1a-4 | A48, A04, A05 (partial tests); the gated requests and their approve, cancel and reject; built at library level (`demo::m1a_4`) | the S4a operation reads and the policy read, on the admin router with an already-verified peer (in `demo::m1a_4`) | S7b for a served admin listener (S6 is folded into it); the journey driving the S4-1 to S4-3 routes, which exist on the router |
| M1a-5 | A32 (implemented), the operator signer, the local transport codec and library | built on the deployment-local socket (served by `serve()` since slice 1 of the binding slice) as raw JSON lines (`demo::m1a_5`); the operator binary's online commands (`--socket` defaults to the service's path since slice 2) exist but are not shown | S7 for the served deployment; none for the binary form beyond the journey script |
| M1a-6 (partial) | A22 (and `a22_wire`), A32 and A48 negatives | the admin read router with a verified peer | S4 to S7 |
| M1a-7 (partial) | audit events written at library level (A29, A32); no audit read exists | no sink; the router (served since S7b-4) has no audit read | the D6 forwarder, an audit read |
| M1a-8 | A24 (implemented) | none | none beyond the journey script |
| M1a-9 | A54 `single_use` rejection (partial) | none | none beyond the journey script (renewal is M2) |
| M1a-10 | the root-only local transport tests (#178) | none | the root-step CI PR that extends the root run |

| Milestone | Today | Unblocked by |
| --- | --- | --- |
| M1b | No human tables and no M1b test (the earlier "registry state tests only" was wrong) | OQ-GW-15, `RouteBundle.kind`, the M1b slices |
| M2 | None | T20 to T26 |
| M3 | None | T30 to T33 |
| M4 | None | T40, T41 |
| M5 | None | T50 to T52 |

**Order to build**: the runner, redaction check and player first (they need no
milestone), then M1a-5 and M1a-3 at library level, M1a-4, M1a-2 and M1a-6, and
each journey's served form as its slices land, then the other milestones'
journeys as the slices of their column land. The runner and the player are
built once, against M1a-5. Built so far: the runner, the redaction check
and the player, and M1a-9, M1a-6, M1a-8, M1a-5, M1a-3, M1a-4, M1a-2 and
M1a-1 (each at library level; M1a-6 and M1a-4 also on the admin read router,
M1a-5 on the deployment-local socket).

## 4. Who owns what

- **Test session:** the runner, the transcript format, the golden transcripts,
  the redaction check, the player, the render script, the workflows, the
  journey scripts and their captions, and the determinism check.
- **Coding session:** the command layer a journey needs. T13.3 requires a
  portable workstation operator binary in M1a, and it now exists for the
  recovery path: offline `verify-challenge`, `sign` and `verify-response`,
  and `bootstrap`, `issue-challenge`, `preview`, `restore` and `status` on the
  deployment-local socket. What the M1a video shows today is the library, not
  the binary: M1a-5 drives every recovery operation through the real socket as
  raw JSON lines (who authorizes and the recovery state are library reads, the
  audit events a read-only query), with the operator library (`parse_challenge`, `check_challenge`,
  `sign_challenge`) as the workstation signer, and captioned library calls
  elsewhere; the binary is not shown. A binary form of a journey (its
  commands typed at the prompt instead of captioned calls) needs a runner that
  runs the built binary against the served socket and a transcript that
  redacts its output; it is a follow-up per journey, not a gap in the
  mechanism, and the admin commands the later journeys need (no admin
  commands exist yet) are still the coding session's.
- **Lead:** the review of this proposal, the journey lists, the approval of the
  extra dependencies and of the workflows.

## 5. The videos: gate artifacts and release assets

The user asked (2026-11-27) that the videos be part of the release artifacts
(Decision 3). **Lead pick** for the details; the instruction is the user's.

- **Two deliveries.** (a) For a gate that is not a tag, the videos are a
  retained artifact of the gate run (`retention-days` set): gates are commits on
  `main` listed in `gates_passed`, not tags, and the first tagged release is
  the first beta (OQ-ADR024-1 is open). (b) On a tagged release they are
  release assets.
- **Retention.** `retention-days` is capped at 90 days on public repositories (unverified), so gate artifacts may expire before the first beta; hence the golden transcripts are also kept in git.
- **What is published:** one mp4 per milestone that the release contains (a
  release without M3 has no M3 video), the joined transcript each was
  rendered from (section 6.5: derived from the committed per-journey golden
  transcripts at render time, published but **not committed**; its opening
  commit caption is generated and is not in it), for M3 whatever rule replaces
  them, and a SHA-256 checksum file over the published files. They are not files in
  git. GitHub's limit for a release asset (2 GiB each) is no constraint at the
  expected size. The repository is public, so release assets are
  world-downloadable: the redaction rule below applies to every video.
- **The asset list is separate from the conformance release manifest.** That
  manifest is T50's committed list of shipped conditional features (layout §6,
  item 6); the demo asset list is a different file, owned by the demo job.
- **How they are built:** the demo job re-runs the journeys at the commit (the
  gate commit, or the tagged commit), the harness modules compare each
  transcript with its golden file, and the job renders from the goldens. The
  release job re-runs and compares against the goldens at the tag.
- **A difference fails the demo job loudly but does not block a release.**
  Only conformance gates a release. A transcript or demo failure makes the demo
  job red and visible, publishes no video for that milestone, and leaves the
  release otherwise unaffected.
- **Redaction still applies:** no key, signature or credential bytes in a
  transcript, a caption or a video frame, with the same redaction check, which
  runs on every run.
- **Characters refused in transcript text** (every record type, chapter
  titles included), never stripped: CR and the other C0 controls but LF,
  DEL and the C1 controls; every format character (`Cf`: the
  bidirectional marks, embeddings, overrides and isolates, the zero width
  characters, U+FEFF, the tag characters, ...); every
  `Default_Ignorable_Code_Point` (also the variation selectors and the
  Hangul fillers U+3164 and U+FFA0); a lone surrogate (`Cs`, as a JSON
  escape); and U+2028, U+2029, U+2800, U+FFFC and U+1D159. They show
  nothing or reorder the line, and can split a secret so that no rule sees
  it whole. A record holding any of them is refused with one message
  naming the first by its whole code point (`U+E0001`, `U+D800`). Accepted
  costs: emoji with variation selector 16, zero width joiner sequences and
  subdivision flags are refused, and so are ZWNJ, ZWJ, RLM and LRM in
  non-English text. Not found: a character a font draws with no ink
  (U+A948 under Unifont), because the class is defined by Unicode
  properties and the listed code points, not by rendering. A printed name
  has the same characters escaped (`<U+200B>`, `<U+E0001>`). The Bearer
  rule's blanks are a fixed list, not a regular expression's `\s`: space,
  tab, U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F and U+3000
  (`scripts/demo/README.md`).
- **Open questions of the release job** (not 7a to 7d, which are about the gate
  job of layout §6):
  - the trigger: `release: published` or a tag push;
  - `contents: write`: today only the badge job has it, so the release job
    needs its own permission block;
  - draft-release handling if immutable releases are on (unverified: the
    repository setting was not read);
  - whether the runner image carries Chrome and `ffmpeg`, or the job installs
    them (unverified).
- **Not built yet:** the release job and release assets, which wait for
  these questions. Built: the pipeline, the journey runner and the first
  journey (the status line above): `demo.yml` renders the sample transcript
  and every golden milestone directory (today `m1a`) into run artifacts (`demo-videos-N`, 7 days on a pull request, 90 otherwise; the raw
  recordings of a failed render, `demo-raw-recordings-N`, 3 days) and is not in
  `CI passed`; the `demo-transcripts` job of `ci.yml` checks the committed
  transcripts and is.

## 6. Chapters and one video per milestone

**Lead pick** (the lead's design and rulings; written down here for review
before any code). Built: all four items of 6.11, the checker (the `chapter`
record, the milestone mode, `check-milestone` and the sample milestone),
the timing, player and VTT side (the title card, the chapters VTT,
`OPENING_MS`), the renderer (`render.mjs --milestone`, `--commit`, the
mp4 chapters, staged publication and the deadlines; "As built" in 6.5) and
the CI steps ("As built" in 6.7); see `scripts/demo/README.md`. The first
golden milestone, `m1a` with M1a-9, came with the runner PR (6.11, item 5). The checks of
`scripts/demo/transcript.mjs` stay as they are; this section adds to them.

**6.1 The `chapter` record.** A fifth record type,
`{"step":N,"type":"chapter","text":S}`, canonical like the others. The
journey runner writes it (section 2, item 1). Rules, on top of every
existing rule:

- `text` is one line of 1 to 80 code points, `<journey id>: <title>`
  (`M1a-2: Recover the operator`), that does not end in a backslash (as
  built, PR 3: ffmpeg's chapter metadata reader joins the next line to a
  line that ends in one, 6.5); no `allow` field. It is transcript text:
  the character, timestamp and secret rules and the `--secret-file` and
  `--secret-env` values apply to it as to a caption. It is the only source of
  a chapter title (the chapters VTT and the mp4 chapters come from the
  checked record, never from the manifest or a file name).
- **A single journey file** (`check <file>`, and each file alone in
  `check-milestone`): at most one chapter, and only as step 0. In
  `check-milestone` every journey file must have it, and its journey id must
  equal the file's id (6.2). The sample transcript holds none (a test pins
  that).
- **The joined milestone stream** (6.3) has one chapter per journey, at the
  first step of each journey: the *milestone mode* of `validateTranscript`
  (`{ milestone: true }`) allows a chapter at a later step, and only there.
  `check` never uses that mode.

The player shows a chapter as a title card: it clears the terminal and the
caption bar and shows the title, for a duration derived from the title by
the caption timing rule, floored at 1200 ms and capped at 3000 ms (6.10).
After the card the caption bar stays empty until the journey's first
caption. A chapter is not a caption: it is not in the captions VTT, and a
caption cue ends at the next caption's start or the next chapter's start,
whichever comes first. The e2e test's cue-boundary check follows that rule:
the bar changes (to empty) at each chapter start, and a caption cue that a
chapter cuts short is checked against its shortened end.

**6.2 Names, layout and manifest.**

```text
tests/demo/golden/<m>/milestone.json   order of the journeys (committed by hand)
tests/demo/golden/<m>/<journey>.jsonl  one golden transcript per journey (written by the runner)
```

- The milestone id matches `^M[1-5][ab]?$`; `<m>` is exactly its lower case
  (`m1a`). `milestone.json` holds exactly
  `{"milestone":"M1a","journeys":["M1a-1","M1a-2",...]}`: no other key, a
  non-empty list, each id once, each matching `^M[1-5][ab]?-[1-9][0-9]*$` and
  starting with `<milestone id>-`. The array order is the video's order. The
  manifest is owned by whoever owns the journey list of section 1 (the
  lead), not by the runner.
- Each journey's file is named exactly `<lower-case journey id>.jsonl`. Every
  listed id has its file, and the directory holds nothing else: an unlisted
  file, a nested directory or a symlink (checked with `lstat`, also for the
  manifest and the journey files) is an error.
- Every output name derives from the validated milestone id, never from a
  path.
- **M4-4** (the CLI on Linux, macOS and Windows) is walked through on **one**
  OS in the video, Linux: the user said there is no need to show every
  permutation. The other OSes stay covered by the conformance legs, not by
  the video. (The alternative, three manifest entries `M4-4-linux`,
  `M4-4-macos`, `M4-4-windows` with a chapter each, is not taken.) For the
  first release macOS and Windows are deferred (the user, 2026-12-11,
  relayed by the lead; tasks §8, "Platforms of the first release"), so
  their conformance legs return with that support.

**6.3 `check-milestone`, the join and the extra windows.**
`transcript.mjs check-milestone <dir>...` checks, for each directory:

1. the names and the manifest (6.2);
2. each journey file alone, with every rule (as `check` does) plus the
   chapter at step 0 with the matching journey id;
3. the **joined stream**: the journey files in manifest order, each record
   with `step` = (records in the earlier journeys) + (its step in its file).
   As built (PR 1, after the lead's review of #219): when every journey file
   is valid, the joined stream is serialized and validated in milestone
   mode with every rule and the secret values, so a rule that depends on the
   renumbered step is applied (a record at the 16 KiB cap in its file can
   exceed it once its step has more digits), and each error is mapped back
   to its file and line. When a file has errors, its records are not all
   valid, so the stream is not serialized: the pair windows across each
   journey boundary (the last record of one journey with the next chapter)
   are checked over **every parsed record** of every file, never only the
   valid ones, so a record that fails a rule in its file still takes part.
   Every other window of the joined stream is one file's (the chapter with
   its journey's first record included), already checked in step 2.
   "Every parsed record" includes a record refused for its fields (an
   unknown key, a missing `step` or `type`) whose `text` is a string: it is
   never a valid record, but it keeps its place in every window;
4. a **chapter-stripped pass** over the same records without the chapters,
   so a value split over the last record of one journey and the first of the
   next is found. It does not renumber: each record keeps its file and line,
   and its messages end `(chapters removed)` where the joined pass's end
   `(texts joined)`. Chapters stay hard boundaries for the runs of `output`
   and `note` records, so a run window never spans a journey boundary; only
   the pair windows do;
5. one window over all the chapter titles joined (direct and with a space),
   in manifest order, reported as `(titles joined)`.

**Known gap (accepted by the lead):** a value split over three or more
records across a journey boundary is not found: the last record of one
journey, the next chapter and the next journey's first record, or two
records on one side and one on the other. Only pairs cross a boundary. The
title card clears the terminal and the caption bar, so the pieces are never
on screen together.

**Known gap (the opening caption, as built in PR 3):** `render.mjs` checks
the opening caption alone and in one pair window with the played stream's
first record (`checkOpening(opening, records[0])`). When that record is a
chapter at step 0 (every milestone, and a single transcript that starts
with one), the pair is the opening and the chapter's title; the opening is
never windowed with the record after the chapter (the first journey's step
1), nor with both at once. So a value split over the opening (`<milestone
id> at commit <sha>`: fixed text and 7 to 12 hex digits) and the first
journey record is not found. As for the journey boundaries, the title card
empties the caption bar and the terminal between them, so the two are never
on screen together; and the opening is a caption, so no run window of
`output` and `note` records includes it.

Errors are reported at a file and line, never at a joined line
(`m1a-2.jsonl:1: JWT-shaped string across the records on m1a-1.jsonl:14 -
m1a-2.jsonl:1 (texts joined)`). An error already reported for a file alone
is not repeated, and allow markers carry over unchanged. The command carries
on across directories: a bad manifest is reported, and every `.jsonl` file
of that directory is still checked alone (steps 1 and 2) before the next
directory. Exit status 1 when anything failed. With no directory at all it
is a usage error (exit 2), like `check` with no file, so a glob that matched
nothing fails.

Limits and names, as built: the directory is looked up as given, with only
trailing `/` and `/.` removed (a `..` is resolved by the file system, after
any link before it); its own name is its last segment, or for `.` and `..`
that of its real path as the OS resolves it (`a/link/..` is the parent of
the link's target). A manifest over 64 KiB is refused unread, and no more
than 64 KiB and one byte of it is ever read; a
manifest, a journey line or a `--secret-file` too deeply nested to read is
reported as such; at most 20 bad `journeys` entries, 20 listed journeys
with no file, 20 listed journey files that are not regular files or cannot
be read, and 20 other bad directory entries (entries that cannot be read,
symlinks, nested directories, other non-regular files and unlisted
entries, one count) are reported, then `... and N more`, counted after the
journey files are read; `milestone.json`'s own entry message is never
capped. The checks of each `.jsonl` file alone (every regular `.jsonl`
file of the directory, listed or not) are not capped: an unlisted one
left out of the count is still read and all its errors reported. In
the joined stream a record over the byte cap keeps its step and its place
in the windows. A file is read after an `lstat` and must be the same file
(device and inode) once open; `O_NOFOLLOW` is added where Node has it (not
on Windows, where a link swapped in that leads to the same file is not
noticed). No name is echoed as given: a directory entry is printed only
when it is `milestone.json` or a journey file name and matches no secret
rule or value (else `<entry N>`), a journey id only when neither it nor its
file name matches one (else its place, `journeys[2]`), a path argument that
matches one is `<argument N>` (also from `checkMilestone()` called
directly, and for the transcript of `render.mjs`), a secret's label (a
`--secret-env` name, a `--secret-file` base name and key path) that
matches one is `<secret N>`, a printed path is
joined as text and never normalized, and every printed name has the
characters section 5 refuses in transcript text escaped as their whole
code point (`<U+001B>`, `<U+E0001>`). Two
`--secret-env` names that print the same keep both values (`#2`). A usage
error about the options names a `--secret-env` that matches any configured
value (every value is read, and every `--secret-file` loaded, before a
`--secret-env` error is raised), or a `--secret-file` that matches a value
configured before it, or a secret rule, by its place (`--secret-file #2`),
and such a key path as `field #3`; `render.mjs` configures its secrets the
same way.

**Accepted limit (the directory race):** the directory and its entries are
checked for links once, with `lstat`, and the entries are then read
through the directory's path. A directory (or a directory above it)
replaced by a link after that check is not noticed, so the files read could
be another directory's. The checker runs on a CI checkout that nothing else
writes to during the check; a guard would need directory file descriptors
(`openat`), which Node does not offer.

**Accepted limit (aggregate size, deferred):** no limit is put on the total
size of a milestone. Each journey file is checked alone, but when every one
is valid the joined pass serializes all the journeys of the milestone into
one string before it validates it, so a very large milestone can exceed
the longest string the runtime allows, or its memory, and abort the run,
and the directories after it in the same `check-milestone` call are then
not checked. That is a failed check, not a leak: nothing of the records is
printed.

Both accepted limits apply to `render.mjs --milestone` too: it reads a
milestone only through `checkMilestone` (one read, then the joined stream
it validated and the manifest bytes it parsed are played and published),
so a render inherits the directory race and the aggregate size limit. A
milestone too large to join fails its own render like any other failure
(the next directories are still rendered, exit 1 at the end), unless the
process runs out of memory and aborts.

**Follow-ups to 6.3 (not built):**

- incremental validation of the joined stream, or a per-milestone cap, so
  that a large milestone fails alone instead of aborting the later
  directories' checks.
- the placeholders printed in place of a name (`<secret N>`, `#N`,
  `field #N`, `<argument N>`) are not themselves checked against the secret
  rules and values. They are fixed text and a number, so they repeat no
  configured text, but a configured value that spells one out (8
  characters or more, such as `<secret 1>`) is not detected in a message
  that prints it.
- journey files are not byte-capped: only the manifest is
  (`MAX_MANIFEST_BYTES`, with a bounded read). A journey file is read whole
  (`readNoFollow` without a cap) and then checked line by line
  (`MAX_RECORD_BYTES` per record), so a very large journey file is in
  memory before any check rejects it.
- two names that `render.mjs` prints are not checked against the secret
  rules and values, only escaped (the paragraph on printed names above
  lists those that are): the `--out` directory, in the success line
  (`render: wrote <out>/m1a.mp4, ...`) and in the `--out` errors, and the
  `DEMO_KEEP_RAW` directory. The output names themselves are covered: a
  single transcript's name must match no secret rule or value (the render
  fails before any tool), and a milestone's is its validated id.
- a `--secret-file` error is raised as its file loads (`configuredSecrets`),
  so its path, or a key path in it, is checked against the values
  configured before it but not those of a later `--secret-file`, which is
  not loaded yet: a path that holds a value only a later file configures is
  printed. Closing it is optional: defer the file errors, as the
  `--secret-env` errors are, until every file is loaded.

**6.4 Timing and the opening commit caption.** The milestone video plays
the joined stream: every time comes from `timing.buildTimeline(joined
records)`, so a journey types differently inside its milestone than alone,
and only the joined form is rendered.

The opening caption names the milestone and the commit. It **never shifts a
step and never enters a golden file.** `render.mjs` takes `--commit <short
sha>`, validated as `^[0-9a-f]{7,12}$` (anything else is a usage error), and
plays it as a fixed-length lead-in (`OPENING_MS`, in `timing.js`) *before*
step 0: a caption record with no step number, `<milestone id> at commit
<sha>`. Every later time moves by `OPENING_MS`; no step changes. Without
`--commit` there is no lead-in. `render.mjs` validates the final stream as
played, the lead-in included: the lead-in caption alone and in a pair window
with the stream's first record, with every rule and the secret values. In
`demo.yml` the value is the first 12 characters of
`github.event.pull_request.head.sha` on a `pull_request` run (where
`GITHUB_SHA` is the merge commit, not the PR's head) and of `github.sha`
otherwise. **The rendered tree is the named commit** (lead condition on
#212, a PR 4 item): on a `pull_request` run `demo.yml` checks out
`github.event.pull_request.head.sha` (`actions/checkout` with `ref:`), not
the default merge commit, so the caption never names a commit other than
the one rendered. The alternative, naming the merge commit, is not taken: a
`pull_request` merge commit is temporary and is not on any branch after the
run. The head is the same pull request's code as the merge commit, so the
job's trust is unchanged (`pull_request`, not `pull_request_target`,
read-only token, `persist-credentials: false`).

In the single-transcript mode (`render.mjs <file> --commit <sha>`) there is
no milestone id, and the lead-in text never comes from a path: it is the
fixed `Demo walk-through at commit <sha>`, validated and timed like the
milestone lead-in, with the same `opening` cue.

Chapter *k* starts at its chapter record's `startMs`, except chapter 1,
which starts at 0 and covers the lead-in; chapter *k* ends where *k+1*
starts, and the last at `totalMs`. The chapters VTT (`kind="chapters"`)
has one cue per journey, contiguous from 0 to `totalMs`, ids `chapter-<n>`
(1-based, manifest order), texts escaped with `escapeCueText`:

```text
WEBVTT

chapter-1
00:00:00.000 --> 00:01:12.340
M1a-1: Bootstrap the operator
```

The captions VTT keeps its format (`step-<joined step>` ids), plus an
`opening` cue for the lead-in when there is one. That cue always ends at
`OPENING_MS`, the end of the lead-in: when step 0 is neither a caption nor
a chapter, the player empties the caption bar there.

**6.5 Outputs, chapters in the mp4, staged publication.**
`render.mjs --milestone <dir>... [--commit <sha>] --out <dir>` writes per
milestone `<m>`: `<m>.mp4`, `<m>.vtt`, `<m>.chapters.vtt`,
`<m>.transcript.jsonl` and `<m>.milestone.json` (a byte copy of the
manifest). `<m>.transcript.jsonl` is the joined golden stream exactly (no
lead-in record); the README and the release notes state that the opening
lead-in is generated at render time from `--commit` and is not in it.

**mp4 chapters.** An ffmpeg `FFMETADATA1` file of `[CHAPTER]` blocks
(`TIMEBASE=1/1000`, `START`, `END`, `title`) is a second input, mapped with
`-map_chapters 1` and **`-map_metadata 1`, replacing today's
`-map_metadata -1`**: with `-1` the chapter titles are dropped (checked
locally with ffmpeg 6.1.1: empty titles and "Referenced QT chapter track not
found"). The file holds no global tag, and, as built, `-map_metadata:s -1`
drops every stream's metadata (with `-map_metadata 1` alone, a stream
title and handler name of the recording reached the mp4's track, checked
with ffmpeg 6.1.1), so no metadata other than the chapters reaches the
mp4. In a title, `\`, `=`, `;` and `#` are escaped with
a backslash. Checked locally on a test clip: the titles come back
unescaped, `moov` stays before `mdat`, and two encodes with the bitexact
flags are byte-identical. The mp4 gains a data stream (the QuickTime chapter
text track) beside a Nero `chpl` box, so the e2e "one stream" check becomes
"one video stream, one data stream, no audio".

**Staged publication.** For each milestone:

1. **Pre-check**, on this milestone's output names only: none exists in the
   output directory, and `SHA256SUMS`, if present, parses strictly
   (`<64 hex>  <name>` lines sorted by name) and lists none of them. Other
   files there are not looked at.
2. **Render** into a fresh staging directory (`mkdtemp` inside the output
   directory, so a rename stays on one file system). On any failure the
   staging directory is deleted and nothing is published.
3. **Publish**: move each file in without replacing (link, then unlink the
   staged copy; a name that appeared since the pre-check fails), then rewrite
   `SHA256SUMS` as the old lines plus the new ones, sorted (temporary file,
   then rename). If a step fails, the files already moved in are removed
   again, `SHA256SUMS` is left as it was, and the staging directory is
   deleted. A failed milestone therefore never leaves a file in the output
   directory, so it cannot make a later pre-check fail.

The single-transcript mode (`render.mjs <file>`) uses the same path.
`DEMO_KEEP_RAW` keeps each failed milestone's raw recording in its own
subdirectory (`<DEMO_KEEP_RAW>/<m>/`).

**Deadlines.** Each render has a deadline: the playback `page.evaluate` is
raced (`Promise.race`) against a timer of the timeline's length plus 60 s,
and on expiry the browser is closed; each ffmpeg call is spawned with a
timeout and a hard kill (`SIGKILL`). The job's `timeout-minutes` is 15 (setup
and the e2e test) plus, for each milestone, twice its video length in minutes
plus 2, rounded up; the PR that adds a milestone raises it. As built (PR 4):
15 at PR 4, with no golden milestone then (down from 30; the 15 also covers the
sample transcript's render, 26 s with the lead-in), and `workflows.test.mjs`
computes the value from the committed golden directories (the length is
the timeline of the stream as played with `--commit`, from `timing.js`) and
fails until `timeout-minutes` equals it. For scale, the sample milestone
plays 28 s and would add 3. The runner PR's golden milestone `m1a` raised
it to 21.

**As built (PR 3)**, where the text above left a choice or was silent:

- **The chapters move with the cut.** The lead-in cut is an output `-ss`,
  and ffmpeg 6.1.1 moves the chapters it copies from an input by the
  output's start, so without a correction every chapter came out early by
  the cut. The metadata input carries `-itsoffset <cut>` (the same seconds
  as `-ss`), and the mp4 chapters then equal the chapters VTT to the
  millisecond. **Only ffmpeg 6.1.1 is verified** (Ubuntu 24.04's
  `6.1.1-3ubuntu5`, locally and on the runner, where `demo.yml` installs it
  with apt, as the log of #236's `demo.yml` run shows): another version may
  shift the chapters or read the metadata file differently, and the
  per-render chapter check of the next item turns such a difference into a
  failed render instead of a published one.
- **The mp4 chapters are checked on every render** (6.6), not only in the
  e2e test: after the encode, `ffprobe -show_chapters` must give exactly
  `timing.chapterCues` of the played stream (as many chapters, each start
  and end to the millisecond, each title), or the render fails and nothing
  is published. A shifted chapter (the correction above wrong for the
  ffmpeg in use), a dropped one or a changed title is caught.
- **No title ends in a backslash.** ffmpeg 6.1.1's `FFMETADATA1` reader
  joins the next line to a line that ends in `\`, even an escaped one
  (`title=x\\`): the render exited 0 with the first title lost, or the last
  title ending in a line feed. The checker refuses such a chapter (6.1), so
  `check-milestone` catches it in CI, and `escapeFfmetadata` refuses it as a
  backstop. A backslash anywhere else is escaped and comes back as written.
- **The chapters VTT whenever there is a chapter.** A milestone always has
  one; a single transcript with a chapter record at step 0 has one chapter
  and writes `<name>.chapters.vtt` too, so the check of 6.6 applies to it.
  A single transcript with no chapter has no chapter in its mp4, no data
  stream (one video stream, as before) and no chapters VTT.
- **Outputs are never replaced.** ffmpeg runs with `-n`, not `-y`, and the
  single-transcript render goes through the same staged publication, so
  rendering into a `--out` that already holds the outputs fails the
  pre-check (the README's example renders into `"$(mktemp -d)"`). A single
  transcript's output name must be plain (letters, digits, `.`, `_`, `-`,
  not first `.` or `-`, so `SHA256SUMS` can list it) and match no secret
  rule or value.
- **`SHA256SUMS`, strictly:** each line `<64 lower-case hex>  <name>` (two
  spaces, text mode, no `*`), the name plain, the names strictly ascending
  (so none twice), a final line feed, at most 1 MiB; an empty file is
  accepted. A link or a non-regular file is refused (`readNoFollow`). A
  parse error names the line number only. One writer at a time: two
  renders into one `--out` at once are not supported, since the later
  rename would drop the other's new lines (a lock is a follow-up if CI
  ever runs them in parallel).
- **The staging directory** is `<out>/.staging-XXXXXX`; the pre-check
  reports the output names before it reads `SHA256SUMS`, and `SHA256SUMS`
  is read again strictly just before it is rewritten (a name listed since
  the pre-check fails the render, and nothing is published).
- **The tool timeouts:** `TOOL_TIMEOUT_MS` (120 s) for a call that does not
  read the recording, and 120 s plus four times the timeline's length for
  one that does (the duration probe, blackdetect, the frame checks, the
  encode), each with `SIGKILL`.
- **Signals are not handled.** `render.mjs` installs no signal handler, so a
  render killed by a signal (a cancelled CI job, Ctrl-C) cleans nothing up:
  its `<out>/.staging-XXXXXX` directory and its raw recording directory
  (`$TMPDIR/skyoauth-demo-raw-XXXXXX`) are left behind (a file already
  linked into `--out` stays too, without its `SHA256SUMS` line, if the
  signal came during the publication). Nor are the child processes
  stopped: a signal during the encode leaves ffmpeg running to the end of
  the encode, writing into the staging directory (checked in PR 4: ffmpeg
  lived on 3.7 s after a SIGTERM and 5.9 s after a SIGKILL of the render,
  and left its mp4 there); a kill during the playback can leave Chromium
  and the Playwright recorder running: an earlier review run on `main` saw about 15–20 s; two later checks
  did not reproduce it (≤0.2 s after SIGINT or SIGTERM, ≤2 s after
  SIGKILL); how long they outlive a kill is not bounded here. A leftover
  staging directory does no harm to a later render: the pre-check looks only at its own
  output names and `SHA256SUMS` (a pure test renders next to a leftover
  one), and `demo.yml`'s upload globs (`$RUNNER_TEMP/demo/*.mp4`, `*.vtt`,
  `*.transcript.jsonl`, `*.milestone.json` and `SHA256SUMS`) match only
  files directly in the output directory, never inside `.staging-*/`
  (`mkdtemp`'s six random letters and digits cannot end that directory's
  name in `.mp4`, `.vtt` or `.json`; checked in PR 4 with bash globs over a
  leftover directory, not with the upload action's own matcher).
  On a CI runner both directories go with the job.

**6.6 Determinism.** Unchanged rule: the transcripts are compared, never the
mp4. Compared byte for byte between two runs: each journey file (the harness
against its golden) and the derived joined stream, captions VTT, chapters
VTT and their `SHA256SUMS` lines. The mp4 chapters (`ffprobe -show_chapters`)
must equal the chapters VTT to the millisecond, titles included; the e2e
sample's titles contain each of `\ = ; #`. As built, every render checks it
after the encode and fails otherwise (6.5, "As built").

**6.7 CI.**

- `demo-transcripts` (`ci.yml`, in `CI passed`): `check` over every `.jsonl`
  under `tests/demo` and `scripts/demo/sample` (each file alone, as today),
  and `check-milestone` over the sample milestone and every
  `tests/demo/golden/*/` directory, all with the test keys. The sample
  milestone is always passed, so the list is never empty. A `.jsonl` under
  `tests/demo/golden/` that is not in a milestone directory is an error.
- **The sample milestone is never published** (lead condition on #212). It
  is invented but its id is `M1a`, so a render of it would publish an
  invented `m1a.mp4`. It is rendered only by the e2e test, into the test's
  own temporary directory; `demo.yml` passes only `tests/demo/golden/*/` to
  `render.mjs --milestone`, never `scripts/demo/sample/`, and
  `workflows.test.mjs` pins that. (The other option, a reserved sample id
  accepted only on the sample path, is not taken: it would add an id rule
  that depends on a path, against "every output name derives from the
  validated milestone id, never from a path", and a second code path to
  test; the e2e-only rule adds no rule to `transcript.mjs`.)
- `demo.yml` (not in `CI passed`):
  - The e2e test stays its own step. The render steps are separate and run
    with `if: ${{ !cancelled() }}`, so a failed e2e run does not stop them.
  - The renders write into `$RUNNER_TEMP/demo`; then
    `sha256sum --strict -c`, also `if: ${{ !cancelled() }}`.
  - The upload runs `if: ${{ !cancelled() }}`. Its globs add
    `*.milestone.json` (the chapters VTT is under `*.vtt`), so a downloaded
    `demo-videos-N` passes `sha256sum -c`.
  - The raw recordings are uploaded on failure, as today, in per-milestone
    subdirectories.
  - `timeout-minutes` follows the 6.5 formula.

**As built (PR 4).**

- `ci.yml`, `demo-transcripts`: a step "Check the milestones" (`if:
  success() || failure()`, so it runs after a failed transcript check too)
  runs `transcript.mjs check-milestone "${secret_files[@]}"
  scripts/demo/sample/m1a "${milestones[@]}"`, the keys built as the
  transcript check builds them (every `*.test-key.json` under
  `tests/conformance/fixtures`; none fails the step), and
  `milestones=(tests/demo/golden/*/)` under `shopt -s nullglob dotglob`:
  with no golden directory the glob passes nothing, not the pattern, and
  the sample keeps the list non-empty; a hidden directory is passed too
  and refused for its name. A `.jsonl` under `tests/demo/golden/` that is
  not inside a directory there (`find tests/demo/golden -name '*.jsonl' !
  -path 'tests/demo/golden/*/*'`) fails the step, by count: its name is not
  printed, as the checker never echoes one. One nested deeper is refused by
  `check-milestone` (a nested directory), and every `.jsonl` under
  `tests/demo` is still checked alone by the transcript check.
- `demo.yml`: the checkout has `ref: ${{ github.event_name ==
  'pull_request' && github.event.pull_request.head.sha || github.sha }}`
  and `persist-credentials: false`. A step "Name the rendered commit" takes
  the same expression through `env:` (never spliced into the script),
  fails unless `git rev-parse HEAD` equals it, takes its first 12
  characters, validates them as `^[0-9a-f]{7,12}$` (in the C locale) and
  writes them to `$RUNNER_TEMP/demo-commit`. Both render steps read that
  file and pass `--commit`: the sample transcript too, so the commit wiring
  runs on every run before any golden exists (its lead-in is the fixed
  `Demo walk-through at commit <sha>`). "Render the milestones" passes
  `milestones=(tests/demo/golden/*/)`, under the same `shopt`, to
  `render.mjs --milestone`, and with no directory says so and renders
  nothing. The render and verify steps run `if: ${{ !cancelled() }}`; the
  verify step has `id: verify` and no `continue-on-error` (so a failed
  check fails the job; the upload's gate does not need that, since a
  step's `outcome` is its result before `continue-on-error` applies), and
  the upload runs `if: ${{ !cancelled() && steps.verify.outcome ==
  'success' }}`, so
  an artifact is uploaded only after a passing `sha256sum --strict -c`
  (`!cancelled()` keeps it after a failed render or e2e test, whose
  verified outputs are still uploaded); the upload adds `*.milestone.json`.
- **The release job must take videos only from a successful run** (or
  verify `SHA256SUMS` itself): a `demo.yml` run that is red because one
  milestone failed still uploads the milestones that rendered and passed
  the checksum check, and the run's own result is the only sign that
  something is missing.
- `workflows.test.mjs` pins, each with mutants it must catch: no CR, NEL,
  LS or PS anywhere in `ci.yml` or `demo.yml` (YAML reads each as a line
  break, the line patterns do not; one finding, CRLF line ends included),
  and, outside block scripts, no anchor, alias or tag, no `?` key and no
  double-quoted scalar with a backslash or over several lines (YAML the
  line patterns do not read: `"u\x73es":`, `"\x24{{ ... }}"`, `run: *a`);
  the `check-milestone` step's shape, glob, keys, stray-file failure and
  exact command; the scripts of that step and of the two render steps
  exactly, command for command against one approved text per step (the
  finding names its constant and the first differing line, expected and
  found),
  read as bash reads them: only comments, blank lines, indentation, the
  blanks between words outside quotes and where a command is split over
  continuation lines may differ (a backslash-newline in single quotes, a
  backslash in a comment and a `#` glued to a word, after a `)` too, are
  compared), so no command can be added, dropped, moved or changed (an
  `exit 0` or `set +e` before the command, a removed `shopt` or `test -d`,
  two lines swapped, a word of an echo); in `demo.yml` the checkout and
  the commit step exactly, no `${{ }}` inside any script, comment lines
  included (GitHub substitutes it in the whole run string before bash
  starts), no `defaults:`, `render.mjs` only in the two render
  steps, each in one shape (`if: ${{ !cancelled() }}`, `shell: bash`, only
  `DEMO_KEEP_RAW` in `env:`, a `run: |` block: no `working-directory`,
  folded block or other shell), with one exact whole command (nothing
  chained to it: no `|| true`, `; true` or trailing `&`), which is also
  the script's last command, after none ending in `||`, `&&` or `|` (so no
  `true ||` line before it, no `if false; then ... fi` or uncalled
  function around it), no here-document (`<<`) in the script, no `cd`,
  `pushd` or `popd`, and positive allow-lists on its variables (`milestones` is
  only ever the one glob and its expansions, so `--milestone` names only
  `tests/demo/golden/*/`); `scripts/demo/sample` named nowhere in
  `demo.yml` but as the sample transcript; the verify step exactly and the
  upload gated on its outcome; the upload globs exactly; the triggers with
  nothing under or after `workflow_dispatch:`, blank lines or not; every
  `uses` key written `uses: <action>` (not `-   uses:`, `uses :`,
  `"uses":` or `{ uses: ... }`), and every action GitHub's own at a major
  tag, `actions/<name>@v<N>` (so a Dependabot bump passes; `@main`, a
  SHA, `@v7.1`, no ref, another owner, a local or a docker action fails);
  and the timeout of 6.5, computed when the test runs, so a golden
  directory that cannot be timed fails those tests, not the whole file.
- **A milestone PR** adds `tests/demo/golden/<m>/` (its `milestone.json`
  and one golden file per journey, 6.2) and raises `demo.yml`'s
  `timeout-minutes` to the value `workflows.test.mjs` names; no other
  workflow line changes.
- Not pinned: a write into `tests/demo/golden/` by another step at run
  time (only naming `scripts/demo/sample` in `demo.yml` is refused); an
  environment set where the render steps' `env:` pin does not reach:
  `BASH_ENV` or `NODE_OPTIONS` (or another variable bash or node reads)
  one level up, in the job's or the workflow's `env:`, or through
  `$GITHUB_ENV`; and anything hidden behind `eval` or an indirect
  expansion in a step whose script is not pinned exactly.

**6.8 Size and retention.** Measured on the sample (23.2 s, mostly a still
terminal): 518 kB, about 180 kbit/s or 1.3 MB a minute. A five-minute
milestone would be about 7 MB and six milestones about 40 MB per run. The
real journeys' size is to be measured on the first demo runs. Retention as
today: `demo-videos-N` 7 days on a pull request and 90 otherwise (the
public-repository cap, unverified), `demo-raw-recordings-N` 3 days. Release
assets are kept with the release.

**6.9 Failure modes and the tests of the implementation PRs.** Each with a
test, and a mutant the test kills:

- the record: a chapter in a single file that is not step 0, a second
  chapter, a chapter in the sample, a multi-line or over-long or id-less
  title, a title whose id is not its file's, `allow` on a chapter, a secret,
  timestamp or `--secret-file` seed in a title, a value split over two titles;
- names and manifest: a bad milestone or journey id, an id of another
  milestone, an empty or duplicated list, an unknown key, a file whose name
  is not its id's, a missing or unlisted file, a nested directory, a symlink;
  `check-milestone` going on after a bad manifest and across directories, and
  failing with no directory;
- the join: renumbering, a record invalid in its file still in the joined
  pass, a value split over a journey boundary (with and without the chapter
  between) found at the right file:line, no run window across a chapter, no
  repeated error;
- timing: chapter 1 covering the lead-in, cues contiguous to `totalMs`, a
  caption cue cut at the next chapter, the title card and empty caption bar
  in the VM test;
- `--commit`: a non-hex, too short or too long value refused; no step
  shifted; the published transcript equal to the joined golden stream; a
  secret in the lead-in refused;
- outputs: the mp4 chapters equal to the chapters VTT with escaped titles
  (e2e); the pre-check ignoring other milestones' files; a failed render
  publishing nothing and deleting its staging directory; a failed publication
  rolled back; `SHA256SUMS` merged, never half written, refusing a re-render
  and a malformed line; the playback and ffmpeg deadlines;
- CI: `workflows.test.mjs` pins the `check-milestone` step, the separate
  `!cancelled()` render, verify and upload steps, the `*.milestone.json` glob
  and the `--commit` source.

**6.10 Decisions on the open questions** (the lead's picks, not user rulings).

1. When one milestone fails to render, every milestone is still rendered and
   what rendered is published and uploaded; the step fails at the end and
   lists the failures.
2. A title card is shown at each chapter start, kept short.
3. Its duration is derived from the title like a caption, with a floor of
   1200 ms and a ceiling of 3000 ms.
4. A milestone video opens with the commit caption of 6.4, a render-time
   lead-in that is in no golden file and shifts no step.
5. M3 (browser recordings, no transcript) is deferred: nothing is built for
   it now. It is expected to get its chapters from a small `chapters.json`
   beside its recordings (a title and a page-clock offset); the format is
   decided when M3 is scheduled.
6. M4-4 shows one OS (6.2).

**6.11 Implementation breakdown.** Four PRs, each with its tests. No golden
transcript lands before PR 4, which puts `check-milestone` in CI.

1. (built) `transcript.mjs`: the `chapter` type, the milestone mode, the
   names and the manifest, `check-milestone`, the join, the stripped pass,
   the title window and the error mapping; an invented sample milestone
   under `scripts/demo/sample/m1a/` (two short journeys, captions marked
   `SAMPLE`) so the milestone path runs in CI before any real journey.
2. (built) `timing.js`, `player.html`, `vtt.mjs`: the title card and its
   duration, the empty caption bar after it, caption cues cut at a chapter,
   the chapters VTT, `OPENING_MS`.
3. (built) `render.mjs`: `--milestone`, `--commit` and the lead-in with the
   final-stream validation, the ffmpeg chapter metadata (`-map_metadata 1`),
   staged publication with rollback, the deadlines, the merged `SHA256SUMS`,
   the single-transcript lead-in text (6.4), the e2e test, which is the only
   place the sample milestone is rendered (6.7).
4. (built) CI: the `ci.yml` `check-milestone` step, the `demo.yml`
   render, verify and upload steps, the `--commit` value and the head-SHA
   checkout on `pull_request` (6.4), no render of the sample milestone
   (6.7), the timeout, the wiring tests and the docs. The journeys and their
   golden files are separate later PRs, as in section 2.
5. (built, after the four) The journey runner and the redaction at the
   source (section 2, "As built" under items 1 and 2), the first journey,
   M1a-9, its golden `tests/demo/golden/m1a/m1a-9.jsonl` and a draft
   `milestone.json` listing it, and `demo.yml`'s timeout raised to 21.

## Decisions requested

Open user questions:

1. Captions and voice-over: captions only, or also a voice-over (and in which
   language)? **Lead pick:** captions only, no audio, in English, burnt in with
   a WebVTT sidecar, so that a video can be regenerated from a transcript.
2. Length: one video per milestone of about five minutes, or one per journey?
   **Lead pick:** one per milestone, with chapter markers per journey.
3. Where the videos are published: the user's instruction (2026-11-27) is
   "include the videos as part of the release artifacts". **Lead picks** for
   how: on each tagged release, a milestone-by-milestone selection of the
   milestones the release contains, the transcripts and the checksums beside
   the videos, and GitHub release assets as the place. The retained-artifact
   delivery of the non-tagged gates is also a lead pick. An external host
   stays open only if the user wants a second copy.
4. Simulated or real GitHub, k3s and IdP: **default** simulated, captioned
   "simulated", using the layout §1.2 mocks; real GitHub only in the live
   push-to-main leg.
5. Player style: **default** terminal player at 1280x720.

Open to the lead (defaults given):

6. Whether M1a-5 and the later journeys move from the operator library to the
   operator binary (section 4: the binary exists for recovery, its admin
   commands do not yet): **default** no; library calls and raw socket lines
   stay captioned until the admin commands exist, then each journey that can
   gets a binary form as its slice lands.
7. Whether a demo failure blocks a release: **default** no, it fails loudly
   (section 5).
8. The extra dependencies of section 2 (approval at implementation time) and
   the rule for the M3 recordings that have no transcript.
9. The release job's open questions (section 5).

Cost: recording is real time, about five minutes per milestone plus setup.

## Not verified

- When this text was first written, no journey was run and no part of the
  mechanism was built: the availability
  of Playwright, a browser and `ffmpeg` on the runner is not checked (the
  CI runner image was not read), and the repository's immutable-release
  setting was not read.
- Checked against the repository for this revision: tasks §8 (A-IDs and their
  expected results), §9 and §13 (slice splits, D5 "served nowhere between S4
  and S6"), the stage tables and test lists of `tests/conformance/scenarios.toml`,
  `docs/testing/conformance-layout.md` §1.2 (up to four targets, "never pass
  vacuously", the orphans rule `(^|::)a\d\d_`), `service/src/main.rs` (serve
  and `migrate` only), `operator/` (a library, no binary), the PR numbers
  #114 to #118, #136, #139, #161, #170 and #188 in `git log`, and `ci.yml`
  (unpinned `stable`, the PostgreSQL pin check, `contents: write` only on the
  badge job).
- Recorded: D6 and the key algorithm set (S7) are recorded in tasks §13 (#195); D3 is the widening rule there. The `secret_namespace` generator ruling is in the repository since S10a-6 (IR-034: the prefix `tns`, lead 2026-12-24; it ends the interim rule of 2026-11-24 in `service/src/admin/mod.rs`). The slice names S3b to S10b beyond the splits tasks §13 states are now defined in [the workload admin routes proposal](workload-admin-routes.md#slice-names) (2026-12-19). Also not found: the slices C2 (#191), C3 (#192) and C4. This text depends on these being recorded in tasks §13.
- The 90-day cap of `retention-days` on public repositories is from memory, not read.
- The CI wiring of PR 4 (6.7, "As built") was run locally step by step,
  with bash as the runner calls it. #243's runs at `48ff336` (`demo.yml`
  run 47036795545, `ci.yml` run 47036795518, both green; logs read with
  `gh api`) verified on GitHub: the checkout of the pull request's head
  from the same repository (`git checkout --force 48ff336...`, and the
  opening caption naming `48ff33651fb2`); the upload with
  `*.milestone.json` matching nothing (4 files uploaded, since
  `if-no-files-found: error` is satisfied by the other globs); ffmpeg
  `6.1.1-3ubuntu5` on the runner; and `check-milestone` over the sample
  alone (0 golden directories). Not verified there: the checkout from a
  fork; the `!cancelled()` paths after a failed step; the upload's gate on
  the verify outcome (added after that run); a golden milestone's render
  on the runner; and the job's timeout.
- Version skew on a `pull_request` run: the workflow file is read from the
  merge commit, but the scripts come from the head checkout. A pull request
  behind `main` therefore runs the merged `demo.yml` (with `main`'s
  changes to it) against its own, older `scripts/demo`; a workflow change
  on `main` that needs a script change fails such a pull request's demo
  run until it merges `main`. `ci.yml` checks out the merge commit, so it
  has no such skew.
- Whether each journey needs exactly the slices listed was not checked slice
  by slice beyond the above.
- The "demoable now" tables list what the repository has at `a6a75e5` as read;
  no test was rerun.
