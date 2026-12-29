# Proposal: three open rulings (S3c, D6d, pod access)

Status: drafted 2026-12-04 for the lead to hand to the user. **Decided**
(the user, 2026-12-04, relayed by the lead): all three items, each as
recommended; the decision is recorded under each item, and the other
text below is the draft as handed over. The contract and tasks
amendments of R2, and the procedure of R3, are made in the documents
they name; this file changes no code, and no task box is ticked. Labels, as in the
[binding slice](local-socket-binding.md) and the
[mirror proposal](mirror-revision-rule.md): **(pick)** a choice this text
makes that no source fixes; **(inferred)** a reading no text states;
**(not verified)** a claim not checked by running anything. Line numbers
refer to `main` at `30cb295`.

| Item | Who rules (per the sources) | Blocks | Decided (the user, 2026-12-04) |
| --- | --- | --- | --- |
| R1. S3c: is adding an audience to a grant gated? | the user, through the lead (it reads the user's D3 ruling, inferred) | the S3c audience-add writer | gated, as a grant update (option 1) |
| R2. D6d: the sink-change handover | the user, through the lead (`audit-sink-forwarder.md`:289-290, :913-914) | any sink change after the first forwarded batch | option (ii) |
| R3. Pod access to the local socket | the user (tasks :1045) | a documented Kubernetes bootstrap and recovery path | exec into the service container (option 1) |

## R1. S3c: an audience addition to a grant

**Decided** (the user, 2026-12-04, relayed by the lead): option 1.
Adding an audience to an existing grant is a grant update, gated as D3
gates every grant update that is not disable-only, and IR-052 names grant
writes; with `widening_second_approver` on it waits for a second
approver. Recorded in tasks §13, D3.

**What is decided.** Whether adding an audience (a resource server) to an
existing grant's audience set is a "grant update that is not disable-only"
(gated while `widening_second_approver` is on) or "an audience or ceiling
raise" (D3's open group, applied directly).

**What exists today.**

- S3c is named only as a split: "S3 splits into S3a, S3b and S3c" (tasks
  :1030); its scope is written nowhere. The write-path table names "later
  list changes are S3c" for `service_grant_binding` and
  `service_grant_resource_server` (`runtime-role-split.md`:273-274); the
  demos list S3c as not merged and needed by M1a-1
  (`demo-walkthroughs.md`:70, :316). Reading S3c as the grant's binding and
  audience set changes is inferred from these.
- The registry writers exist with no caller, under `expect(dead_code)`:
  `add_service_grant_binding`, `remove_service_grant_binding`,
  `add_service_grant_resource_server`,
  `remove_service_grant_resource_server`
  (`service/src/persistence/registry/grant.rs`:618, :655, :696, :728;
  `registry/mod.rs`:388-397).
- The admin layer says what is open: "Not done here: the grant's binding
  and audience set changes (the registry has the writers; whether an
  audience addition is a 'grant update' D3 gates or an 'audience raise' of
  the open group is not ruled)" (`service/src/admin/mod.rs`:458-461). The
  same docs read "audience raise" as an assignment create, enable or update
  (:448).
- D3 (the user's ruling, tasks :1034) settles the rest: "adding an allowed
  binding" is gated; "list removals" are applied directly. IR-052 names
  grant writes among the gated ones (`identity-registry.md`:479-485).

**Options.**

1. **Gated, as a grant update** (D3's "any grant update that is not
   disable-only"). Consequence: with the toggle on, the write needs a
   second approver; as for the other grant writes no grant operation kind
   exists yet, so it is refused with `SecondApproverRequired`, nothing
   written (`admin/mod.rs`:434-437). Effort: small, the S3b gate reused
   (inferred). Unblocks: all of S3c.
2. **Open group, as an audience raise.** Consequence: while the toggle is
   on, a grant gains an audience without a second approver, the residual
   D3 already records for the open group. Effort: smallest. Unblocks: all
   of S3c.
3. **Build S3c without the audience addition** (pick): binding add
   (gated), binding and audience removals (direct) now; the audience add
   waits. Consequence: M1a-1 can still provision a grant with its audiences
   at create (S3b). Unblocks: S3c minus one writer.

**Recommendation: option 1.** By D3's own test, "a write is widening if it
can make some request succeed that failed before", an added audience
widens what the grant can obtain (an exchange for an audience outside the
grant's set fails, `errors-retry.md`:109), and IR-052 names grant writes;
the "audience raise" of the open group is read in the code as an
assignment change, not a grant change (inferred). Option 3 is the fallback
if the ruling is not quick.

**Blocked until ruled.** The audience-add writer of S3c, and through it
S3c's merge as a whole (unless option 3), which M1a-1 lists as needed.

## R2. D6d: the sink-change handover

**Decided** (the user, 2026-12-04, relayed by the lead): option (ii).
The sink-change event is the first event of the new sink's stream; the
old sink is drained best-effort when `SKYOAUTH_AUDIT_SINK_PREVIOUS_*` is
supplied; the forwarder sends heartbeat frames (head sequence and hash).
The contract edits are authorised and made: IR-053
(`docs/contracts/identity-registry.md`), OQ-TM-12
(`docs/threat-model.md`, and its copy in ADR-002), tasks §3 "Instance
security policy", and the forwarder proposal's "Changing the sink". The
question this draft left open, which events E receives first, is settled
by the ruling: the change event; the events before it are not sent to E
and stay in the database chain (inferred).

**Built** in D6d ([forwarder proposal](audit-sink-forwarder.md), "D6d as
implemented"): the cursor is handed over at the earliest mirror
`change_sink` event after it, D is drained best-effort through it when
`SKYOAUTH_AUDIT_SINK_PREVIOUS_*` gives D, and the lease holder sends a
heartbeat every 60 seconds. "What exists today" below describes the code
before D6d.

**What is decided.** When the configured sink changes from D to E between
two starts, what happens to the forwarder's cursor and lease and to the
events D has not yet acknowledged; and whether the contract's "first emits
a sink-changed event to the old sink, plus an audit event" (tasks :469;
IR-053) is kept or amended.

**What exists today.**

- At start the mirror writes E's digest into the policy row and appends
  `instance_security_policy.change_sink`
  (`service/src/persistence/registry/mirror.rs`:36-46, :98).
- The cursor row keeps `config_digest` D and its `acked_sequence`
  (`audit_sink_cursor`, migration `0012`); nothing in the code resets it.
  The trigger allows a decrease of `acked_sequence` only with a digest
  change, reserved for D6d (`0012_audit_sink_cursor.sql`:63-68).
- The lease: the forwarder with E never acquires it, since the acquire's
  `WHERE` requires the cursor's digest to be `NULL` or its own
  (`service/src/audit_sink/cursor.rs`:33-37). The old process released
  it at a clean stop (`forward.rs`:476-490) or it expires after 120 s
  (`forward.rs`:146); then no one holds it.
- Undelivered events: those after D's `acked_sequence`, the change event
  included, reach neither sink. They stay in the database chain, which is
  authoritative (IR-055). The forwarder reports `SinkChanged`
  (`forward.rs`:279-281, :722-726) and alerts `audit_sink.sink_changed`
  at the first cycle and every 60 s (`forward.rs`:58-60). The lag grows.
- Not affected: the first configuration (none to D), and D to none to D,
  which resumes with no gap (`audit-sink-forwarder.md`:341-351).

**Options** (the first two are the proposal's, :298-339).

1. **(i) Keep the previous settings for one restart**
   (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`). The forwarder drains D through the
   change event, then resets the cursor to the change event's predecessor
   under E; E's stream starts at the change event, whose `prev_hash` is its
   anchor; earlier history stays with D (no full replay, lead ruling
   2026-12-03). Consequence: the contract text holds, but the proposal's
   three problems must be solved: a refused drain cannot be recorded in the
   committed change event; the drain must compare with the cursor, not the
   policy row (already E); a refused drain leaves no working sink until
   `SKYOAUTH_AUDIT_SINK_ABANDON_PREVIOUS` is set (:316-330). Effort: the
   larger, a second configuration set and handover state (inferred).
2. **(ii) Amend IR-053, OQ-TM-12 and tasks §3.** The change event is the
   first event of E's stream; a best-effort drain of D when `PREVIOUS_*`
   is supplied; periodic heartbeat frames (head sequence and hash) so a
   receiver notices a sink that stopped. Consequence: the old sink may
   never receive the notice; no handover state. Effort: smaller (inferred),
   plus the contract edits. Which events E receives first, the change event
   or D's whole backlog, is not settled by the sources for this option
   (not verified).
3. **(iii) No handover in M1a** (pick). Today's refusal stays and is
   documented; a sink change after forwarding needs a new instance or a
   manual cursor reset outside the service. Consequence: the contract's
   change event is never sent; no effort now; nothing unblocked.

**Recommendation: option (ii)**, as the forwarder proposal recommends
(:353-354): it removes the self-contradictions of (i) and needs no second
configuration set. The proposal calls it "a lead decision about contract
text, not a narrowing of a user ruling" (:337-338), yet routes the choice
to the user (:913-914); which of the two rules it is not settled.

**Blocked until ruled.** D6d itself (not scheduled, :422-424); any sink
change of a running deployment; the contract and tasks §3 wording; the
reconciliation entries that wait on it (:881-893, :903-908).

## R3. Pod access to the local socket

**Decided** (the user, 2026-12-04, relayed by the lead): option 1, exec
into the service container, as a documented procedure; `--socket`,
`--service-uid` and the peer check do not change. The procedure is in
[the binding slice](local-socket-binding.md#7-pod-access), section 7, and
tasks §13 "Pod access to the local socket" records the ruling.

**What is decided.** How an operator's client reaches the deployment-local
socket when the service runs in a Kubernetes pod, for bootstrap and
recovery in v1.

**What exists today.**

- The user keeps it open (tasks :1045); the binding slice decides only the
  path inside the service's file system, `/run/skyoauth/local.sock`,
  overridable by `SKYOAUTH_LOCAL_SOCKET` (`local-socket-binding.md`:648-668,
  :917-920; `service/src/local_transport/mod.rs`:650, :656).
- OQ-TM-9 (lead, `threat-model.md`:1362-1367): the socket is the service
  UID's, mode 0600; `pods/exec` on the namespace equals channel access.
  D2 assumes a shell where the path is visible (`operator-cli-online.md`
  :65-66) and excludes a bridge (:408-409).
- The peer check serves only the service UID and root, by `SO_PEERCRED`
  (`local_transport/mod.rs`:521-530). The client checks every directory on
  the way and refuses a socket directory with any group or other write bit
  (`local-socket-binding.md`:110-118, :389-392).
- The operator: `--socket` defaults to the service's default path;
  `--service-uid` is required, ruling 4
  (`operator/src/bin/skyoauth-operator/args.rs`:420, :790-805).

**Options.**

1. **Exec into the service container** (`pods/exec`), with the operator
   binary in the image or copied in. `--socket`: the default works.
   `--service-uid`: the container's UID (as `id -u` prints it; under an
   arbitrary-UID platform not the image's, `local-socket-binding.md`
   :437-443). Peer check: the exec'd process runs as the service UID, so
   it passes unchanged. Effort: packaging and docs only (no image exists
   in the repository). Unblocks: a Kubernetes bootstrap and recovery
   procedure, with no new trust principal beyond OQ-TM-9.
2. **A sidecar or ephemeral debug container sharing the socket's
   directory** (an `emptyDir`). The client's container must run as the
   service UID or root, or the peer check refuses it; the volume needs an
   init step setting owner and mode 0700 or 0755, since `emptyDir` and
   `fsGroup` add write bits both sides refuse (:428-436, not verified).
   `--socket` default works if both mount `/run/skyoauth`. Effort: manifests,
   an init step, tests of the shared volume. Unblocks: access without the
   operator binary in the service image.
3. **A `hostPath` socket on the node.** The client runs on the node as root
   or the service UID; two pods on one node need distinct paths, or the
   second refuses to start (`InUse`). Consequence: node access becomes
   channel access, a widening of OQ-TM-9 that the lead would revisit.
   Effort: as 2, plus per-pod paths. Unblocks: access without `pods/exec`.
4. **No pod access in v1.** Only host or VM deployments are documented.
   Consequence: no Kubernetes deployment can bootstrap. No effort.

A relay over another channel stays excluded (D2; the peer check would see
the relay's UID, not the operator's, inferred).

**Recommendation: option 1.** It is what D2 and OQ-TM-9 already assume,
keeps both operator defaults and the peer check as they are, and adds no
channel principal; option 2 can follow as a documented variant. A default
for `--service-uid` (the caller's own UID, say) would fit option 1 but
amends ruling 4; it is not proposed here.

**Blocked until ruled.** A deployment guide and manifests, the image's
contents (whether it carries the operator binary), and the init-step
requirement for `/run/skyoauth`. The binding slice does not wait on it
(`local-socket-binding.md`:917-920).

## Not verified

- Nothing was built or run for this text but the docs check.
- S3c's scope beyond the lines quoted; whether `secret_namespace`'s
  pending generator (IR-034, `admin/mod.rs`:486-492) belongs to S3c or
  S4: no source says.
- Whether R1 reads D3 (the user's) or is a lead interpretation: inferred
  as the user's, since D3 is "not changeable through ordinary review"
  (tasks :1020).
- Kubernetes `emptyDir`, `fsGroup`, ephemeral containers' volume mounts
  and arbitrary-UID behaviour: from documentation as remembered.
