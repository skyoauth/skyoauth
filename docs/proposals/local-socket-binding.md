# Proposal: serving the deployment-local socket (the binding slice)

Status: Slice 0 (#266) and Slice 1 (#268) are merged, as of 2026-12-04;
slice 2 is in review; slices 1-root and 3 are open. Proposal, reviewed by the
lead on 2026-12-03: Q1 to Q7 are decided (see [Questions](#questions))
and the rulings of that review are applied here; pod access, the user's
open question, is decided (the user, 2026-12-04: exec into the service
container, section 7). This PR changes no code and no contract: the
contract text the slices need is proposed below, for their PRs, which
may edit `docs/contracts/` on the lead's recommendation (Q7). It is
"the binding slice" that the
[online operator commands](operator-cli-online.md) leave out ("Not in D2",
:364-365: "The binding subcommand and any service-side change: the
service's socket path setting and its startup or subcommand path") and
whose path their ruling 5 waits for (:483-484: "`--socket` required, no
default, until the binding slice fixes a path"); the
[demo walkthroughs](demo-walkthroughs.md) list "the binding subcommand" as
what unblocks the served form of M1a-5 (:69, :244). Labels: **(pick)** a
choice made here that a source does not fix; **(inferred)** a reading of
the sources that no text states; **(not verified)** a claim not checked by
running anything. Line numbers refer to `main` at `7a582cb`; a line marked
**#261** refers to the S8 writer PR, read at its head `ea34b9e` before it
merged, and no claim here depends on it unless so marked. #261 has since
merged (`8663ed7`): the `RandomIds` entry of section 1 and the order in
`serve()` of section 3 are corrected to `main` at `8663ed7`, and their
line numbers refer to it.

Slice 2 (the operator) is implemented in its own PR, 2026-12-03: the
binary's `--socket` defaults to `/run/skyoauth/local.sock`, its help
states it and the `root-only` limit, and the shared fixture's new member
`default_socket_path` is checked on the parse by the `operator` target.
The `pg` target's `socket_path_fixture` harness checks the same member
against the service's `DEFAULT_SOCKET_PATH` in this PR (the test
session's commit, since that harness is a protected file).

## Who decided what

- **User rulings that stay as they are** (2026-11-27, relayed by the
  lead; [tasks §13](../skyoauth-tasks.md#13-m1a-lead-decisions-2026-11-24),
  "Other rulings of the user"): "Pod access to the local socket" (:1045:
  how a client reaches a socket inside a pod stayed open; decided by the
  user on 2026-12-04, section 7); "Read-only socket
  operation" (:1040: now `status`); "Restore reply bound" (:1041);
  "Recovery artifacts" (:1043); "Runtime database role" (:1038: R8, the
  server refuses to start); "Operator publication" (:1044). This proposal
  changes none of them and needs none of them changed.
- **Lead decisions it builds on:** OQ-TM-9 (`docs/threat-model.md`
  :1362-1367: the socket is owned by the service UID with mode 0600;
  `pods/exec` on the SkyOAuth namespace equals channel access); "Plan
  splits" (tasks :1030: `operator/` must not depend on
  `skyoauth-service`); D1 IDs (tasks :1022: the production generator
  `RandomIds`, of which it says "no served write path constructs it yet",
  no longer true on `main` since #261; section 1 says what is); the bootstrap
  reconcile, lead rulings F4 and (b) of the
  [status proposal](local-read-operation.md#rulings), which the Q7 slice
  amends (section 6); and rulings 4, 5, 7 and 8 of the
  [online commands](operator-cli-online.md#rulings) (:481-497).
- **Lead decisions on this proposal** (2026-12-03): Q1 to Q7 (see
  [Questions](#questions)), with the review's rulings: Q7 is its own
  slice, ahead of slice 1, built service and operator together; both
  listeners are bound before anything is served; `serve()` refuses a
  socket directory with any group or other write bit; contract edits for
  Q7 are authorised on the lead's recommendation. Its delta review: the
  root-only wrong-owner test moves to slice 1-root, so slice 1 has no
  root-only branch; a slice that adds a test to a root selection raises
  its `MIN_TESTS` line itself; slice 1 depends on slice 0 (section 9).
- **Everything else is proposed here**, each choice marked.

## 1. What exists and what is missing

### The transport library (exists)

- `service/src/local_transport/` is the whole transport: a Unix-domain
  socket, one JSON line each way, five operations (`bootstrap`,
  `issue_challenge`, `preview`, `restore`, `status`), each one transaction
  (`mod.rs`:1-7, :229-235). It is compiled on Unix only (`lib.rs`:13-14;
  `mod.rs`:520-523).
- **Use** (`mod.rs`:46-55): `LocalTransport::new(pool, clock, ids,
  service_uid)` (:735-748; `None` is the process's effective UID),
  `LocalTransport::bind(path)` (:769-783) returns a `LocalListener`, and
  `LocalListener::serve(shutdown)` (:824-865) accepts until the shutdown
  future resolves, then stops accepting, removes the socket and waits for
  the open connections at most `SHUTDOWN_GRACE`, 10 seconds (:620-623),
  cutting the rest (:421-426).
- **The socket file** (`mod.rs`:57-195, eight steps): a path ending in
  `/` or `/.`, or over `MAX_SOCKET_PATH_BYTES` (107 bytes on Linux,
  :614-618), is refused (step 1); the socket's directory is opened without
  following a link and must be a directory, not writable by group or
  others unless sticky, owned by the service UID or root (root alone when
  root binds for another UID), and every directory on the lookup from `/`
  likewise (step 2, :69-106); a lock file `<name>.lock` serializes binds
  across processes, and one held by another transport is `InUse` (step 3,
  :107-133); a socket of the service UID that refuses a connection is
  **stale and removed**, a live one is `InUse`, anything else at the path
  is `PathOccupied` (step 5, :153-161); the socket is bound inside a fresh
  private 0700 directory, set to 0600, given to the service UID, then
  hard-linked to its name and checked again (steps 4, 6 to 8). The
  refusals are `BindError` (`socket.rs`:130-201); its `Display` texts name
  no path.
- **The umask:** the transport does not change it (`mod.rs`:59-63: it is
  process-wide and the crate forbids `unsafe`); mode 0600 comes from the
  private directory and the explicit mode set before the link (steps 4
  and 6).
- **The peer check** (`mod.rs`:499-518): only the service UID and root are
  served; any other UID is `forbidden` before a byte is read.
- **Settings** (`mod.rs`:554-601): idle timeout 10 s, deadline 30 s,
  statement timeout 5 s, transaction timeout 60 s, challenge TTL 5 min,
  32 connections; one request at a time per transport (:352-368).

### The operator side (exists)

- `LocalClient::new` checks the path before every connect with
  `check_socket` (C3, `operator/src/local/path.rs`:333-405): the service's
  rules mirrored decision by decision, plus one stricter rule: the
  socket's own directory may have no group or other write bit at all,
  sticky or not (`SharedDirectory`, :365-374, :476-481). A deployment
  therefore gives the socket a private directory, "owned by root or the
  service UID, mode 0755 or narrower" (:371-372). The shared fixture
  `tests/conformance/fixtures/_wire/socket_path.v1.json` pins both sides
  (`path.rs`:17-21).
- `AncestorTrust::ServiceOrRoot` and `RootOnly` (`path.rs`:72-93) and
  `SocketExpectations::owner_uid` (:95-105); `RootOnly` trusts root alone
  with every directory, the socket's own included (`trusts`, :110-114;
  `check_directory`, :488-495).
- The binary's socket flags (`operator/src/bin/skyoauth-operator/args.rs`
  :769-799, help :98-112): `--socket PATH` required with no default
  (:771; the help says "(required, no default)", :101), `--service-uid
  UID` required, `--trust-ancestors service-or-root|root-only` (default
  `service-or-root`), `--total-wait` and `--idle-wait` (defaults 100 and
  10, matching the transport's default settings,
  `operator-cli-online.md`:123-134). `online.rs`:31-41 builds the client
  from them.
- **The bootstrap reconcile** (`operator/src/local/reconcile.rs`:94-149,
  `BootstrapVerdict::of`): `RepeatBootstrap` only when `status` reports
  `instance_id` `null` (:127-129); any reported instance without the
  request's mTLS key enrolled is `DoesNotMatch`, "stop".

### What is missing

- **Nothing binds the socket.** `mod.rs`:25-29, "Served nowhere": `main`
  "neither names this module nor has a socket path setting"; a source
  check, `service/tests/local_transport_private.rs`:1-11, keeps it so.
- **No setting** for the socket path; `main.rs` reads only the database
  variables, `SKYOAUTH_ADDR` (:195) and the audit sink's (:160).
- **No default** for `--socket` (`args.rs`:771, :101; ruling 5).
- **No served construction for the transport** of `RandomIds` or of
  `SystemClock` (`service/src/operation/mod.rs`:446 exists). On `main`,
  since #261 (S8, merged), the start's writes are the only served
  constructions of `RandomIds` (`service/src/ids.rs`:275-286): `serve()`
  constructs one for the mirror's audit event IDs (`main.rs`:199), and the
  sink forwarder one for each validation record it writes
  (`audit_sink/forward.rs`:639). The mirror's new `instance_id` is a
  UUIDv7 drawn from `getrandom` directly
  (`persistence/registry/bootstrap.rs`:427-435, `new_instance_id`), not
  from `RandomIds`. The `ids.rs` module docs say so (:54-63, "Its one
  production caller is the server's start"); tasks :1022 still says "no
  served write path constructs it yet".
- **`status` reads no policy row:** its `instance_id` is the recovery
  state's, `null` before bootstrap (`mod.rs`:302; `READ_STATUS`,
  `service/src/persistence/registry/recovery.rs`:700-737). Once S8 creates
  the policy row, with its `instance_id`, at the first start (#261), the
  operator has no way to learn the ID a bootstrap must name, and the
  reconcile above reads a bootstrap that did not commit as
  `does_not_match` (section 6, Q7).
- **No test of the service process with its socket:** the round trips run
  `LocalTransport` in the test process (`tests/harness/
  local_client_round_trip.rs`:222-240), on the database owner's pool
  (:442), not on the runtime role.

## 2. The setting for the socket path

### Variable

`SKYOAUTH_LOCAL_SOCKET` (Q4, decided by the lead), the absolute path of
the socket. The name follows `SKYOAUTH_ADDR` (one variable for where the
server listens) and the `SKYOAUTH_` prefix of the README table
(`README.md`:69-75, :306-310).

### Default: `/run/skyoauth/local.sock` (Q3, decided by the lead)

Scoped to the default path only: a deployment can name any other path,
which is how whatever the user rules on pod access can be met without a
change here. The reasoning, option by option:

| Location | Why or why not |
| --- | --- |
| `/run/skyoauth/` | `/run` is root's, 0755, on every current Linux (the FHS runtime directory), so it passes both sides' ancestor checks. A directory of the service's own under it, the service UID's with mode 0700 or 0755, passes the service and the client's default `--trust-ancestors service-or-root` (`path.rs`:371-372). It does **not** pass `--trust-ancestors root-only`, which refuses a socket directory the service UID owns (`path.rs`:110-114, :488-495): a service that is not root cannot bind in a directory only root may write, and one that others may write is refused by both sides, so `root-only` cannot reach the socket of a service that runs as a UID other than root (it fits a service that runs as root, UID 0). Picked. |
| `$XDG_RUNTIME_DIR` | Per login session: a system service and a container usually have none, and the root shell that `pods/exec` gives has another one or none, so the client could not derive the same path. Rejected as the default; usable as a value for development. |
| `/tmp` or another sticky directory | The transport alone would bind there, but the client refuses it (`SharedDirectory`, `path.rs`:365-374), and any UID may create an entry at the name while it is vacant. Rejected, and refused at start (section 3, "Bind failure"). |
| A data directory | The service has none: its state is the database (no data directory variable in `README.md`:69-75). Rejected. |
| `/var/run/...` | A link to `/run` on current distributions; the walk follows it (`mod.rs`:83-92), but the link adds a step for nothing. Rejected. |

`local.sock` is the name the tests already use (16 uses under
`service/tests`, `tests` and `operator`), 24 bytes in all, well under the
107-byte limit (inferred: any short name serves).

**Who makes the directory:** the deployment, not the service (pick). The
service never creates, chowns or chmods the socket's directory or one
above it: making `/run/skyoauth` needs root, and a directory the service
makes for itself would be a second rule beside the transport's. A missing
directory refuses the start (section 3). `/run` is a tmpfs, emptied at
every boot (not verified for every distribution), so a directory made
once by hand (`install -d -m 0700 -o <service user> /run/skyoauth`) is
gone after a reboot. Bare metal under systemd: `RuntimeDirectory=skyoauth`
with `RuntimeDirectoryMode=0700` creates it at each start of the unit,
owned by the unit's `User=`, and removes it at the unit's stop (the
default mode is 0755; not verified); without that, a `tmpfiles.d` entry
such as `d /run/skyoauth 0700 skyoauth skyoauth -` recreates it at boot
(not verified). Container: an image layer that creates it owned by the
service UID, mode 0700 (see "Risks" for a read-only root file system).

**Windows:** not supported, as for the whole transport (`lib.rs`:13-14);
see section 3, "Platforms".

### How it is read

- From the process environment, in `serve()` only (`migrate` never reads
  it), **right after the signal handlers and before `open_runtime`**
  (`main.rs`:109, :121-127; lead ruling), so a value refused by its form
  stops the start before any database connection.
- As a native path (`std::env::var_os`, as the audit sink reads its file
  variables, `service/src/audit_sink/config.rs`:242-243), so a path need
  not be Unicode (pick). Unset or empty is the default (pick, as the sink
  treats an empty value, `config.rs`:273).
- **Refused before the database**, exit 1, naming the variable: a
  relative path (pick: the client must give the same path from another
  working directory, the `pods/exec` shell's, and the log line must name
  one place); a path ending in `/` or `/.`, or over 107 bytes (the
  transport's step 1, which the bind checks again).
- **Refused at the bind** (section 3): a socket directory with a group or
  other write bit, sticky or not; any `BindError` (its fixed text, which
  names no path).
- **No value echo of anything secret:** the path is not secret, so the
  INFO line before the bind names it (pick: as the `listening` line names
  the address, `main.rs`:197). Nothing else of the environment is logged.
- **No "off" value** (Q2): see section 3, "Bind failure".
- **No other new setting** (Q4): the transport keeps its default
  `Settings` (`mod.rs`:590-601) and the service UID is the process's
  effective UID (`LocalTransport::new(…, None)`). Making the timeouts
  configurable would let them drift from the client's defaults, which only
  fit a server with the default settings (`operator-cli-online.md`
  :123-128); a service UID other than the effective one needs a root
  service (`BindError::NotRoot`), which no deployment here asks for.

## 3. Where the socket is served

### In `serve()`, not a subcommand (Q1, decided by the lead)

| Option | Trust boundary and R8 | Cost |
| --- | --- | --- |
| **(a) In `serve()`**, a background task beside the sink task and the HTTP listener | The socket lives in the service process, on the runtime pool that has passed the start checks (R8, tasks :1038), as the design's "the service binary retains only the deployment-local bootstrap and recovery transport" (`docs/skyoauth-design.md`:666) reads. One process, one pool, one set of start checks. | The socket exists while the service runs, not only when needed. |
| (b) A subcommand, `skyoauth-service local-socket` | The same checks must run again in that process, and whoever starts it needs the runtime URL, a credential, in the `pods/exec` shell or the pod spec; a second process in the pod, with its own pool. | Two code paths to keep equal; a recovery that first has to start a server process. |
| (c) Both | The union of the two. | Both costs, for no case that (a) does not cover. |

Decided: (a). The socket's exposure is the same either way: only the
service UID and root reach it (`mod.rs`:499-518), and `pods/exec` is
already channel access (OQ-TM-9). `USAGE` (`main.rs`:44-58) gains the
variable; no subcommand is added.

### Order in `serve()` (Q1, as amended by the lead)

Today (`main` at `8663ed7`, with #261's S8 mirror): signal handlers
(`main.rs`:130); the runtime URL, `SKYOAUTH_SINGLE_ACTOR_MODE` and
`SKYOAUTH_ADDR`, read and resolved before any connection (:139-142); the
pool and the start checks (:143-171); the HTTP listener, bound but not yet
served (:173-183: "Bound before the mirror, served only after it: a start
that cannot listen writes nothing to the policy row"), so an address in
use refuses the start before the mirror writes; the sink configuration,
read once, and the policy mirror, committed (:184-231); the sink task
(:232-267); then `axum::serve` on the bound listener (`listen`, :269-271).

Decided order: every listener is bound before anything is served, and
nothing is served before the checks, the mirror and the sink task's start.
Slice 1 adds steps 2, 4 and 8 to today's order and changes the failure
path of step 5; the rest is unchanged.

1. signal handlers (unchanged);
2. **read and validate `SKYOAUTH_LOCAL_SOCKET`** (section 2), before
   `open_runtime`: a refusal exits 1 with no database connection; on a
   platform without the transport, its refusal ("Platforms") comes here
   too;
3. the runtime URL, the pool and the start checks (unchanged);
4. **bind the socket, not yet served:** the INFO line naming the path,
   the socket directory's write bits (Q2), then
   `LocalTransport::new(pool.clone(), Arc::new(SystemClock),
   Arc::new(RandomIds::new()), None)` and `bind`, inside the same
   `select!` on the stop signal as the checks (a stop while binding: drop
   the listener, which removes the socket, close the pool, exit 0); a
   refusal closes the pool and exits 1;
5. bind the HTTP listener, not yet served (`TcpListener::bind`, as
   today); a failure now also drops the bound local listener (which
   removes the socket) before the pool closes and the start exits 1; no
   sink task has started yet;
6. the policy mirror, committed (S8, as today); a refusal or a stop drops
   both bound listeners, which removes the socket, before the pool
   closes;
7. the sink task (unchanged);
8. **spawn `LocalListener::serve`** on the stop signal;
9. `axum::serve` on the listener bound at step 5 (unchanged).

So the transport never serves before the checks or the mirror, and a
socket refusal (`InUse`, an unsafe directory) or an HTTP address that
cannot be listened on stops the start before the mirror writes the row
or its audit event: the reason both are bound before the mirror. The
start's rule that a refusal exits 1 "before the listener is bound"
(`main.rs`:95-97) then holds for every refusal up to step 6, and its text
becomes "before anything is served".

A request sent while the socket is bound but not served (steps 4 to 8;
the mirror is bounded by twice the acquire timeout, `main.rs`:196-206, 20
seconds by default) waits in the listen queue and is served at step 8;
the client's total wait (100 seconds by default) alone bounds its wait
for the first
byte (`operator/src/local/exchange.rs`:59-68), so it outlasts that bound
(inferred). A start refused or stopped in that window drops the listener
and the queued connection with it: for a write, the client sees an
unknown outcome and reconciles (exit 5); nothing was read, so nothing
committed.

Until S8, a bootstrap inserts the policy row with its defaults and the
mirror later writes the deployment's values: the case `bootstrap.rs`
already describes (`service/src/persistence/registry/
bootstrap.rs`:131-138). With S8, the mirror creates the row before any
bootstrap and the bootstrap adopts it (:117-146), which is what Q7 is
about (section 6).

### Shutdown

One stop signal reaches all three (pick): today a `oneshot` carries it to
the sink task (`main.rs`:149-159); the slice fans it out to the local
listener too (a `tokio::sync::watch`, or a second `oneshot`; the `sync`
feature is already on, `service/Cargo.toml`:38). Its sender is dropped
with the HTTP listener's future, so the socket also stops when the
listener fails or ends without a signal, as the sink task does today
(:150-151).

- `LocalListener::serve` stops accepting, removes the socket (only while
  it is still this transport's) and keeps the lock file (`mod.rs`
  :187-195), then waits at most `SHUTDOWN_GRACE` (10 s) for open
  connections, requests queued on the transport's mutex included, and
  cuts the rest: no response, a commit in flight of unknown outcome,
  which the client reconciles (exit 5, `operator-cli-online.md`:228).
- `serve()` awaits the local task, as it awaits the sink task (within
  `SinkTask::STOP_BOUND`, 15 s, `service/src/audit_sink/task.rs`:43),
  **before** `pool.close()` (`main.rs`:187-190), so no request's
  connection is closed under it, the queued ones included. The two waits
  run concurrently (pick), so the stop is bounded by the longer one plus
  the HTTP drain.
- **An early end of the socket task** (lead ruling): the local task ends
  before the stop signal only by a panic of its accept loop (`serve`
  returns only once its shutdown future resolves, :824-865). `serve()`
  watches its handle beside the HTTP listener; an early end logs an error,
  triggers the stop (the HTTP listener drains as on a signal, the sink
  task stops), waits as above, closes the pool and exits 1. A service
  without its socket does not keep serving (Q2's reason).

### Stale socket at start

Handled by the transport (step 5): a socket of the service UID that
refuses a connection is removed and replaced; a live one is `InUse`.
After a `SIGKILL` the next start replaces the stale socket; nothing is
added in `serve()`.

### Permissions

Nothing new in `serve()` for the socket (pick): the transport makes it
0600 and the service UID's (steps 4 to 8) without the umask (`mod.rs`
:59-63), and `serve()` must not set a umask either (no `unsafe`). The
owner is the process's effective UID. The socket's directory gets one
check beyond the transport's, below.

### Bind failure: the start is refused (Q2, decided by the lead)

A `BindError` (a missing or unsafe directory, an unsafe ancestor, a path
held by something else, another instance's socket or lock), and a socket
directory with any group or other write bit, **sticky or not**, log an
error that names the variable and the failure's fixed text, close the
pool and exit 1 without serving, as a start-check refusal does
(`README.md`:131-140).

The reason: the socket is the only path to bootstrap and to recovery
(design :666, "Bootstrap is a deployment-local command/Unix socket
operation"; `docs/contracts/public-api.md`:40, :492; T13.4). A service that
serves without it looks healthy until the day the operator key is lost,
when recovery is the one thing it cannot do. The audit sink's opposite
rule ("Parsing never stops the service", tasks :1026) is for a forwarder
whose absence is alerted every 60 seconds; a missing socket would have no
such alert (the transport logs nothing, `mod.rs`:39-44), so it is not a
precedent here (inferred).

The same reason refuses a shared directory: the transport binds in a
sticky directory such as `/tmp` (step 2 exempts it), but every client
refuses it (`SharedDirectory`, `operator/src/local/path.rs`:476-481), so
a service bound there could not be bootstrapped or recovered either.
`serve()` checks the socket's directory, as `std::fs::symlink_metadata`
reads it, just before the bind: a directory whose mode has a bit of
`0o022` is refused; anything that is not a directory is left to the
transport's own refusal (pick). The transport opens the directory again
and checks it by the open descriptor; a directory loosened between the
two checks is the deployment's own doing, since only its owner, root or
the service UID, can change its mode (inferred).

Consequences, all intended:

- a second instance on one host with the same path exits 1 (`InUse`); one
  per pod in Kubernetes never meets this (each pod has its own file
  system, inferred);
- an overlapping restart on one host (the new process before the old one
  stopped) exits 1 until the old one has removed its socket;
- a development run must name a usable path (`SKYOAUTH_LOCAL_SOCKET=
  $XDG_RUNTIME_DIR/skyoauth.sock`, say, a directory of mode 0700), since
  `/run/skyoauth` rarely exists on a workstation: the README's quick start
  (:23-24) changes.

### Platforms

- **Linux on x86_64, aarch64, riscv64:** served.
- **Linux on any other architecture:** the transport knows no
  `O_NOFOLLOW` and `O_DIRECTORY` values there (`socket.rs`:120-128,
  `OPEN_FLAGS` is `None`), so the bind refuses at the lock file
  (`BindError::Io` of kind `Unsupported`, `mod.rs`:121-125) and the start
  is refused (Q2).
- **Other Unix (macOS, the BSDs):** the same refusal at the lock file, so
  the start is refused there too. The service is a Linux server
  (`mod.rs`:520-523); the operator's macOS leg is a client only. That
  leg, and the operator's Windows leg, are deferred: the first release is
  Linux only (the user, 2026-12-11, relayed by the lead; tasks §8,
  "Platforms of the first release"). The refusals here are the code's and
  stay.
- **Windows (no transport compiled):** `serve()` refuses to start with a
  fixed text, "the service needs the deployment-local Unix socket, which
  this platform does not have" (pick, following Q2), at step 2. No CI job
  runs the service there (`README.md`:435-437).
- **Kubernetes `emptyDir` and `fsGroup`** (not verified): an `emptyDir`
  volume mounted at `/run/skyoauth` is created owned by root with mode
  0777, and a pod's `fsGroup` makes it group-owned by that group with the
  setgid bit and group write; `serve()` refuses a socket directory with
  any group or other write bit (section 3, "Bind failure"), and the client
  does too. So an init step (an init container that may chown) must set
  the directory's owner to the service UID and its mode to 0700 or 0755
  before the service starts; the setgid bit alone is not refused (the
  checks look at the write bits, inferred).
- **An arbitrary UID** (not verified): a platform that runs the container
  as a UID it picks (OpenShift's restricted policy gives a random UID with
  group 0) changes who the service user is. The socket and its directory
  are that UID's, so the operator's `--service-uid` must name it (as `id
  -u` prints it in the pod), not a UID fixed in the image; a directory made
  in the image for a fixed UID fails the owner check, and the usual "group
  0 with group write" layout for such images is refused by both sides.

## 4. What the operations need

| Operation | Reads or writes | Registry call (`mod.rs`:229-235) |
| --- | --- | --- |
| `bootstrap` | the policy row (adopts or inserts it), `recovery_state`, `admin_identity`, `admin_credential`, `admin_role_binding`, the audit chain | `bootstrap_instance` |
| `issue_challenge` | `recovery_state` (read, then `FOR SHARE`), `admin_credential` (the identity lookup), `administrative_operation`, the audit chain | `get_recovery_state`, `issue_recovery_challenge` |
| `preview` | the challenge row and the recovery state; always rolled back | `preview_recovery_response` |
| `restore` | the challenge row, `recovery_state`, `admin_credential`, `admin_identity`, `admin_role_binding`, the audit chain | `restore_operator` |
| `status` | `recovery_state`, the challenge row, `admin_credential`, and, with the Q7 slice, the policy row's `instance_id`; always rolled back | `read_recovery_status` |

- **Pool and role:** the runtime pool `serve()` already holds after the
  checks (`main.rs`:148), shared by `pool.clone()` as the sink task takes
  it (:171); no new role and no new pool (pick). The grants file gives
  the runtime role what the table above names
  (`service/src/persistence/runtime_privileges.sql`:49-52, :68-72; the
  policy row's `select` at :49). Bootstrap as the runtime role is tested
  (`service/tests/registry_bootstrap.rs`:418); `issue_challenge`,
  `restore` and `status` as the runtime role are not found in the tests
  (the transport's own tests and the harness use the owner's pool), so
  slice 1 adds one through the served socket.
- **One connection at a time:** the transport's mutex holds one database
  connection per request (`mod.rs`:352-368), out of the pool's 10 by
  default (`README.md`:74); the acquire counts against the deadline
  (:379-383).
- **Clock and IDs:** `SystemClock` (`operation/mod.rs`:446) and
  `RandomIds::new()` (`ids.rs`:276-283), each in an `Arc`. On `main`,
  since #261, it is the third served construction of `RandomIds`
  (section 1).
- **App state:** none. `app()` takes no state (`main.rs`:185) and stays
  unaware of the socket; the transport needs nothing from the HTTP side.

What `main.rs` wires, in all: the variable's reader (a small function, in
`local_transport` next to `MAX_SOCKET_PATH_BYTES` or in a
`local_transport::config` module, pick), the directory check, the bind in
the `select!`, the local listener dropped when the HTTP bind (already
split from its serve on `main` since #261) fails, the spawned `serve`,
the fanned-out stop signal, the watch on the local task's early end, the
wait before `pool.close()`, the `cfg(not(unix))` refusal, and `USAGE`.

## 5. The operator crate

- **`--socket` gets the default `/run/skyoauth/local.sock`** (Q5, decided
  by the lead) **once slice 2 lands**; until then it stays required with
  no default. `args.rs`: `socket_flags` (:769-799) takes `--socket` as
  optional with the default (:771); the help's "(required, no default)"
  (:101) becomes "default /run/skyoauth/local.sock, the service's
  default"; `--service-uid` stays required (ruling 4,
  `operator-cli-online.md`:481-482, unchanged). This amends ruling 5
  (:483-484), as that ruling foresaw ("until the binding slice fixes a
  path"); its amendment is recorded in this PR, to take effect with
  slice 2.
- **The two constants agree by a test, not a dependency:** the operator
  keeps no dependency on `skyoauth-service` (tasks :1030;
  `operator/Cargo.toml`:14). Pick: a member `default_socket_path` in the
  shared fixture `socket_path.v1.json`, checked against the service's
  constant by the `pg` target's `socket_path_fixture` harness and against
  the operator's by its `operator` target, as the fixture already pins
  `max_socket_path_bytes` for both.
- **`--trust-ancestors root-only`** cannot reach the default socket of a
  service that is not root (section 2's table); the help says so beside
  the default (pick).
- **Windows:** unchanged (ruling 7, :488): the online commands are parsed,
  then exit 2 with their fixed text, before any file is read; the default
  is never used there.
- **From the service:** no new operation and no new member or type on the
  wire; slice 2 changes nothing on the wire. The Q7 slice changes the
  **value** `status` reports for `instance_id` before bootstrap (the
  policy row's in place of `null`), pinned by a new golden reply, and the
  operator's bootstrap verdicts (section 6). The client's path checks
  already accept the default directory (root's `/run`, a private
  `/run/skyoauth` of the service UID, with `service-or-root`).

## 6. The instance ID before bootstrap (Q7, its own slice)

### The problem

Once S8 creates the policy row at start with a generated `instance_id`
(#261; [mirror proposal](mirror-revision-rule.md), "No row yet"), a
bootstrap must name that ID: bootstrap adopts a row it finds and refuses
another ID as `InstanceIdMismatch` (`bootstrap.rs`:117-129), which the
wire answers `conflict` (`service/src/local_transport/error.rs`:136). But
`status` reports `instance_id` from the recovery state only, `null` before
bootstrap (`mod.rs`:302; `READ_STATUS`, `recovery.rs`:700-737, "one plain
statement", :446), so the socket gives the operator no way to learn it.
And the operator's reconcile repeats a bootstrap only when `instance_id`
is `null` (`reconcile.rs`:110-129; the module docs,
`operator/src/local/mod.rs`:137; `docs/proposals/local-read-operation.md`
:122, :295): reporting the stored ID before bootstrap would turn a
lost-reply bootstrap that did not commit into `does_not_match`, "stop",
where it should be repeated.

### The decision (the lead, 2026-12-03)

`status` returns the stored `instance_id` before bootstrap, read-only: the
policy row's when there is no recovery state row. Bootstrap keeps its
equality check; it does not tie the request to an instance the operator
chose independently, since the operator now reads the ID from the same
service, and only catches a policy row that changed between the
operator's `status` and the bootstrap. The bootstrap reconcile keys
`RepeatBootstrap` on "no recovery state" in place of "`instance_id`
`null`", and gains a verdict for a stored instance that differs from the
request while bootstrap is still open. The slice ships service and
operator together, never one without the other, ahead of slice 1.

### Service

- `READ_STATUS` (`recovery.rs`:700-737) also reads the policy row's
  `instance_id`, in the same one statement and snapshot, with no lock (an
  uncorrelated scalar subselect `(SELECT p.instance_id FROM
  instance_security_policy p)`: one row at most,
  `instance_security_policy_single_row`, `0002_foundation.sql`:156; a
  `LEFT JOIN ... ON true` made the planner estimate a cross product and
  pushed the statement over the JIT threshold, which timed out the
  held-lock test);
  `RecoveryStatus` (:1072-1085) gains it (pick: a separate member, say
  `policy_instance_id`, so `state` stays the recovery state row); the
  module docs' "Reading the state" (:428-487) say what it reads.
- `status_reply` (`ops.rs`:588-598) fills `instance_id` from the recovery
  state, else from the policy row, else `null`; the other three state
  members stay the recovery state's, `null` before bootstrap.
- The transport's reply table (`mod.rs`:302) and its finality sentence
  (:316-318) as proposed below.

### Operator

- `BootstrapVerdict::of` (`reconcile.rs`:121-149), in this order:
  1. the four values equal the request's: `Matches`, as today;
  2. no recovery state (`recovery_key_epoch` and `recovery_public_key`
     `null`) and `instance_id` `null` or the request's: `RepeatBootstrap`
     (the bootstrap inserts or adopts the row; the database closes it
     once);
  3. no recovery state and another `instance_id`: a new verdict, say
     `OtherInstance` (pick): this bootstrap did not commit and cannot, as
     its ID is not the stored one; the CLI prints `verdict: other_instance`
     and `next: bootstrap is still open on another instance ID: this
     bootstrap did not commit; check the instance ID status prints, then
     bootstrap with it` (pick);
  4. anything else: `DoesNotMatch`, as today.
- `Status::instance_id`'s docs (`operator/src/local/mod.rs`:824-825), the
  module's "Reconciling" (:126-141), `cmd_status.rs`'s verdict lines
  (:150-166) and the `bootstrap` command's docs, which gain an
  `--instance-id` taken from `status`: `cmd_bootstrap.rs`'s module docs
  (:8-10, "The instance ID is the one given: no randomness or clock here")
  and the help's "for the instance --instance-id (given, never
  generated)" (`args.rs`:116-117).

### Proposed text

The slice's PR makes these edits, on the lead's recommendation (contract
edits authorised for Q7):

- **`docs/contracts/identity-registry.md` §5.2, "Reading the recovery
  state"** (:435-452): "It reports the `RecoveryState` (instance, key
  epoch, revision, current recovery public key)" becomes "It reports the
  `RecoveryState` (instance, key epoch, revision, current recovery public
  key) and, while there is none, the `instance_id` of the
  `InstanceSecurityPolicy` row if there is one (IR-057), with no key
  epoch, revision or key: bootstrap is still open while there is no
  recovery state, whatever instance is reported".
- **IR-057** (:590-594), contradicted by S8, which generates the ID at
  the first start, before any bootstrap; #261 touches no contract, so
  this amendment, part of S8's reconciliation, is a follow-up carried by
  the Q7 slice. It describes the startup mirror that #261 adds, so it
  lands with or after #261: slice 0's PR makes it **only if #261 has
  merged** by then; otherwise the PR that follows #261's merge makes it
  (slice 1, or a docs PR of its own), and until then IR-057 stays as it
  is. The amended text: "`instance_id` is a UUIDv7 in lowercase hyphenated form.
  It is generated once, when the `InstanceSecurityPolicy` row is created,
  and stored immutably on that row: by the startup mirror (IR-053) at the
  first start that finds no row, or, where bootstrap finds no row, taken
  from the bootstrap request. Bootstrap adopts a stored row's
  `instance_id`, and the deployment-local `status` reports it before
  bootstrap. Instance-scope audit events use it as `object_id`.
  Provisional until the maintainer ratifies the ADRs (T00.8–T00.17, Gate
  M0). (lead decision, 2026-11-20, OQ-IR-14; amended 2026-12-03, the
  startup mirror)". The "Adopting the policy row" entry (:253-276) loses
  "The startup path does not exist yet" and the contradiction it states,
  in the same edit and on the same condition.
- **Lead rulings F4 and (b)**, the bootstrap reconcile
  ([status proposal](local-read-operation.md), :277-300; reply table
  :122): "`instance_id` null: repeat the same bootstrap" becomes "no
  recovery state (`recovery_key_epoch` and `recovery_public_key` null)
  and `instance_id` null or the one sent: repeat the same bootstrap, which
  the database closes once; no recovery state and another `instance_id`:
  this bootstrap did not commit and cannot; bootstrap with the reported
  ID" (amended by the lead, 2026-12-03); the `instance_id` row of its
  reply table reads "the recovery state row's, closed or not; else the
  policy row's; null when there is neither".
- **The transport's `status` docs** (`service/src/local_transport/mod.rs`
  :302): `instance_id` "the recovery state row's, closed or not; with no
  recovery state, the policy row's; `null` when there is neither", the
  other three "the recovery state row's, `null` before bootstrap";
  finality (:316-318): a non-null `instance_id` stays final (the policy
  row's is immutable and bootstrap adopts it), and a `null`
  `recovery_key_epoch` is not.
- **The operator's docs:** `operator/src/local/mod.rs`:137 ("No recovery
  state: repeat the same bootstrap" gains the instance condition and the
  new verdict) and :825 ("`None` before the bootstrap" becomes "`None`
  when the service holds no instance yet"); `operator-cli-online.md`
  :142-145 (the `--instance-id` to give is the one `status` prints once
  the service runs S8), :297-301 (the new verdict's lines), :341-343
  (`repeat_bootstrap` stays the only verdict that repeats).

## 7. Pod access

The user's ruling "Pod access to the local socket" (tasks :1045) kept the
question open: how a client reaches a socket inside a pod. **Decided**
(the user, 2026-12-04, relayed by the lead; R3 of
[the open rulings](open-rulings.md)): exec into the service container.

**The procedure.** An operator allowed `pods/exec` on the SkyOAuth
namespace (which equals channel access, OQ-TM-9) opens a shell in the
service's container, for example `kubectl exec -it <pod> -c <container>
-- sh`, with the `skyoauth-operator` binary in the image or copied into
the container, and runs the online commands there as the container's
user. `--socket` keeps its default, the service's path (or the value of
`SKYOAUTH_LOCAL_SOCKET` the service was given); `--service-uid` is the
container's UID as `id -u` prints it in the pod (under an arbitrary-UID
platform not the image's, section 3); the exec'd process runs as the
service UID, so the peer check passes unchanged. Nothing in `--socket`,
`--service-uid` or the peer check changes for it. The challenge and
response files cross between the workstation and the container by
whatever copy the deployment allows (`kubectl cp`, say, inferred); the
recovery private key never enters the pod.

**This proposal decides:** the default path inside the service's file
system, the variable that overrides it, and that the service serves it.
D2 already assumes "a shell where the socket path is visible (`pods/exec`,
OQ-TM-9)" (`operator-cli-online.md`:63-65); that assumption is kept, not
extended.

**It does not decide:** how the operator binary gets there, which
container the shell is in, any volume, any bridge or relay (excluded by
D2, :367-368), or any Kubernetes manifest.

Options, as context when this proposal was written (the ruling took the
first): a shell in the service's container
(`pods/exec`) with the operator binary in or copied into its image; a
sidecar sharing the socket's directory through a volume (that directory
must still pass both sides' checks); an ephemeral debug container in the
pod; a relay of the socket over another channel (the library's
`Connector` allows one later, D2 :367-368); access on the node.

## 8. Tests

### Slice 0, the instance ID before bootstrap (Q7)

Coding side, service and operator in one PR:

- **Service** (`service/tests/local_transport.rs`, beside
  `status_reconciles_a_bootstrap`, :5278): `status` on an empty database
  (every state member `null`); on a policy-only row, with a matching and
  with a mismatched ID (`instance_id` the row's, the other three `null`;
  a bootstrap with the row's ID commits, one with another is `conflict`
  and leaves bootstrap open); after a committed bootstrap (the recovery
  state's, as today).
- **Operator** (`reconcile.rs` tests, :336 on): `BootstrapVerdict::of` on
  an empty reply (`RepeatBootstrap`), a policy-only reply with the
  request's ID (`RepeatBootstrap`) and with another (`OtherInstance`), a
  committed bootstrap (`Matches`, or `DoesNotMatch` for another key or
  anchor, as today); the CLI's verdict lines (`operator/tests/cli/
  online/unix.rs`:805-830) and the binary journey's copy of them
  (`tests/harness/local_client_round_trip.rs`:1118-1132).
- **A new golden reply** in `tests/conformance/fixtures/_wire/
  local_transport.v1.json` (`golden_replies`, :368; say
  `status_policy_only`): a `status` on a database that holds only a policy
  row, checked against the real transport by the `pg` target's wire
  harness (`tests/harness/local_transport_wire.rs`) and parsed by the
  operator's wire tests; the fixture version stays (same members and
  types, pick).
- **A lost-reply bootstrap on a policy-only row**, library round trip:
  the reconcile before it is `repeat_bootstrap`, the bootstrap commits,
  the reconcile after it is `matches`.

The new tests in `service/tests/local_transport.rs` are in a root
selection's source, so the slice's PR raises that selection's `MIN_TESTS`
number by as many (section 9).

### Slice 1, the service (coding side)

These tests assume slice 0: `status` returns the policy row's
`instance_id` before bootstrap. The style of
`service/tests/serve_start.rs` and `shutdown.rs`: the built
binary (`CARGO_BIN_EXE_skyoauth-service`, `runtime_server/mod.rs`:30-47)
on a migrated database with a runtime login, `#[ignore]`d without
`SKYOAUTH_IT_DATABASE_URL`. A new `service/tests/serve_local_socket.rs`
(pick) speaks the wire as raw JSON lines, as `local_transport.rs` does
(the service package has no dependency on the operator crate):

- positive: the server binds the path given, a socket of its UID, mode
  0600, and the INFO line names it; `status` answers before bootstrap,
  every state member `null` but `instance_id`, which is the policy row's
  once S8 is in `serve()` (the mirror's, read with SQL) and `null`
  without S8; a bootstrap, an issue, a test-key signature, a preview and
  a restore through the served socket, **as the runtime role**;
- **the instance ID before bootstrap (Q7), once S8 is in `serve()`:** a
  bootstrap that names the ID `status` reported commits and adopts the
  mirror's row (its mirrored columns unchanged); whichever of #261 and
  slice 1 lands second adds this test;
- **bootstrap closed across a restart:** a second server process on the
  same database answers a second bootstrap `conflict` (T13.4);
- **shutdown removes the socket:** after `SIGTERM` the path holds nothing,
  the lock file stays, exit 0. A first request holds its database
  connection at the signal (a `status` waiting at its barrier on the
  `recovery_state` row the test locks, released after the signal), and a
  second is queued behind it on the transport's mutex, not yet holding a
  connection: both get their normal reply within the grace, the second
  not `auth_unavailable`, so the pool closes only after the local task
  ended;
- **HTTP bind failure:** `SKYOAUTH_ADDR` on an address the test holds:
  exit 1 before the mirror writes, the bound socket listener dropped, the
  path holding nothing (the lock file stays), within the stop bound;
- **stale socket:** a socket file of the test's UID with no listener is
  replaced at start;
- **second instance:** a second server with the same path exits 1
  (`InUse`), and the first still answers;
- **bind before checks:** an unmigrated schema, the owner role and a stop
  signal during the checks each leave nothing at the path (and no lock
  file), so no socket existed before the checks passed;
- **validated before the database:** with a database URL that cannot be
  reached, a relative value exits 1 with the variable's message and no
  connection error;
- **directory refusals**, each exit 1 with a message that names the
  variable and not the path: missing directory, group-writable,
  world-writable, sticky and world-writable (as `/tmp`, which the
  transport alone would accept), a relative value, a path over 107 bytes;
- the reader as a unit test (no database): unset and empty give the
  default; a relative value and a non-Unicode absolute one;
- the existing server tests set `SKYOAUTH_LOCAL_SOCKET` to a private
  temporary directory in `runtime_server/mod.rs`, since a runner has no
  `/run/skyoauth`;
- the source check `local_transport_private.rs` is inverted: `main.rs`
  names the transport, `app()` still does not.

No test makes the accept loop panic (pick: no fault hook in the
transport); the early-end rule is reviewed by reading.

Slice 1 has no root-only test: no branch on running as root (no
`uid() == 0`) and no `NOTICE` text, so the root step's self-test
(`ROOT_ALLOWLIST`, `scripts/ci/root-transport-run.test.mjs`) has nothing
to find in it, and the slice passes CI without slice 1-root (lead
ruling, 2026-12-03).

### Slice 1-root, the wrong-owner test (test session)

The **wrong-owner** test, root only, in the `ci-root` run
(`README.md`:553-571): a socket directory of another UID, or an ancestor
of another UID, exits 1 with the variable's message. It needs root and the
root step's selection, so it goes in one PR with the fifth selection and
any `ROOT_ALLOWLIST` entries the self-test asks for (section 9), after
slice 1.

### Slice 2, the operator

The `operator` target: a parse-level test, no command run, so no
connection is attempted to whatever listens at the default path on the
machine that runs it: `--socket` absent parses to the fixture's
`default_socket_path`, and an explicit `--socket` wins over it; the help
states the default; the fixture member checked against both constants;
Windows unchanged. A new test function in the operator's `local_path`
module or in `harness::socket_path_fixture`, both root selections, means
raising that selection's `MIN_TESTS` number in the same PR (section 9).

### Slice 3, the scenario (test session)

A D2 journey in the `pg` target running **both built binaries**: the
service process with `SKYOAUTH_LOCAL_SOCKET` in a private directory, and
the operator binary against it, as the existing binary journey does
against an in-process transport (`operator-cli-online.md`:417-455). Its
first step, once S8 is in `serve()`: `status` without a selector, which
prints the mirror's `instance_id` before bootstrap; then `status
--reconcile bootstrap` with that ID (`repeat_bootstrap`) and with another
(`other_instance`); then the bootstrap with the printed ID, issue,
`verify-challenge` and `sign` offline, preview, restore, and the
reconciles. The scenarios cannot use `CARGO_BIN_EXE_skyoauth-service`
(another package's binary, as for the operator, :405-408), so the job
passes `SKYOAUTH_SERVICE_BIN` as it passes `SKYOAUTH_OPERATOR_BIN`
(`.github/workflows/ci.yml`:973-986), failing loudly when missing (Q6).
Negative: the server stopped mid-journey leaves no socket and the binary
exits 6; a restart answers the bootstrap's reconcile `matches`.

### Mutants (each must turn a test red)

The bind moved before the checks; the variable validated after
`open_runtime`; a bind failure that only logs; a sticky directory
accepted; an HTTP bind failure that leaves the socket; the stop signal
not reaching the local listener; `pool.close()` before the local task
ends; the default changed on one side only; a relative value accepted;
`RepeatBootstrap` keyed on `instance_id` `null` again; `OtherInstance`
folded into `DoesNotMatch` or `RepeatBootstrap`; `READ_STATUS` without
the policy row.

## 9. Slices, size and risks

| Slice | Files touched | Size (inferred) |
| --- | --- | --- |
| 0. The instance ID before bootstrap (Q7), service and operator in one PR, ahead of slice 1 | `service/src/persistence/registry/recovery.rs` (`READ_STATUS`, `RecoveryStatus`, "Reading the state"); `service/src/local_transport/ops.rs` (`status_reply`); `service/src/local_transport/mod.rs` (:302, :316-318); `service/tests/local_transport.rs`; `scripts/ci/root-transport-run.sh` (its `MIN_TESTS` line for `skyoauth-service::local_transport` only); `operator/src/local/reconcile.rs` and its tests; `operator/src/local/mod.rs` (:126-141, :825); `operator/src/bin/skyoauth-operator/cmd_status.rs`; `operator/src/bin/skyoauth-operator/cmd_bootstrap.rs` (module docs, :8-10); `operator/src/bin/skyoauth-operator/args.rs` (the help's "(given, never generated)", :116-117); `operator/tests/cli/online/unix.rs`; `tests/harness/local_client_round_trip.rs`; `tests/harness/local_transport_wire.rs`; `tests/conformance/fixtures/_wire/local_transport.v1.json`; `docs/contracts/identity-registry.md` (§5.2; IR-057 and "Adopting the policy row" only if #261 has merged); `docs/proposals/local-read-operation.md`; `docs/proposals/operator-cli-online.md` | about 60 lines of code, 250 of tests |
| 1. Setting, default, served in `serve()` | `service/src/main.rs`; `service/src/local_transport/mod.rs` (the constant, the reader, the module docs' "Not done here"); `service/tests/serve_local_socket.rs` (new); `service/tests/runtime_server/mod.rs`; `service/tests/local_transport_private.rs`; `README.md` (variable table, quick start, the start's refusals, CI paragraph) | about 150 lines of code, 400 to 600 of tests |
| 1-root. The wrong-owner test and the fifth root selection (test session) | `service/tests/serve_local_socket.rs` (the wrong-owner test, section 8); `scripts/ci/root-transport-run.sh` (`SELECTIONS` :79-82, `MIN_TESTS` :95-98, `REQUIRED` :107-116); its self-test `scripts/ci/root-transport-run.test.mjs` (the fifth selection, any `ROOT_ALLOWLIST` entries, its cases); `.github/workflows/ci.yml` (:600-667: the selection's packages, targets and filterset, and the comment's "four selections", quoted as it stood before this slice: historical, it now says five); `README.md` (:553-571, "four selections", likewise historical) | about 40 lines of tests, a few of CI, the self-test's cases |
| 2. The operator default and docs | `operator/src/bin/skyoauth-operator/args.rs` (:769-799, help :101); `operator/tests/cli/online/`; `tests/conformance/fixtures/_wire/socket_path.v1.json` and its two readers; `scripts/ci/root-transport-run.sh` (the `MIN_TESTS` line of a root selection that gains a test function, if any); `docs/proposals/operator-cli-online.md`; `README.md` (operator paragraph) | about 30 lines of code, 100 of tests |
| 3. The scenario | `tests/harness/` (a journey through the service binary); `.github/workflows/ci.yml` (`SKYOAUTH_SERVICE_BIN`) | about 300 lines of tests, a few of CI |

**Slice 1-root** is the test session's PR (lead ruling, 2026-12-03): it
adds the wrong-owner test to `service/tests/serve_local_socket.rs`
together with the fifth selection that runs it as root and the
`ROOT_ALLOWLIST` entries the self-test asks for, with the lead's sign-off
at that time. Only this fifth selection touches
`scripts/ci/root-transport-run.test.mjs`.

**`MIN_TESTS` bumps** (authorised by the lead, 2026-12-03): the self-test
keeps each `MIN_TESTS` number equal to its selection's test functions in
the sources (`root-transport-run.sh`:83-94), so a slice that adds a test
function to a selection's source raises that number in its own PR, that
one line of `scripts/ci/root-transport-run.sh` and nothing else of it:
slice 0 for `service/tests/local_transport.rs`
(`skyoauth-service::local_transport`, now 71), slice 2 for the operator's
`local_path` module or `harness::socket_path_fixture` if it adds a test
function there. The self-test reads the count from the sources, so
neither slice touches `scripts/ci/root-transport-run.test.mjs` and
neither needs the test session for the bump.

**Order:** slice 0, then slice 1, then slice 2, then slice 3; slice
1-root at any time after slice 1. Slice 1 depends on slice 0 (its tests
read the policy row's `instance_id` from `status`); slice 1-root on slice
1 (its test is in slice 1's target); slice 2 on slice 1's constant; slice
3 on slices 0 to 2 and on S8 in `serve()`. **No new dependency** in any
slice: tokio's `sync` and `net` are on, and `RandomIds` and
`SystemClock` exist.

### Risks

- **S8 and the instance ID (decided, Q7; section 6).** Without the Q7
  slice, a served S8 leaves the operator no way to learn the ID a
  bootstrap must name, and turns a lost-reply bootstrap that did not
  commit into "stop". Slice 0 builds the service and the operator
  together; neither half alone is shipped.
- **A read-only root file system** (a common container hardening) needs
  a volume for `/run/skyoauth`; a Kubernetes `emptyDir` is created
  writable by all without the sticky bit, and `fsGroup` adds group write
  (not verified), which both sides refuse, so an init step must set its
  owner and mode; an arbitrary UID must be the one `--service-uid` names
  (section 3, "Platforms"). A deployment matter, tied to the
  pod-access question (decided 2026-12-04: exec into the service
  container, section 7).
- **Fail-closed start:** a misplaced directory stops every replica at
  deploy time (intended, Q2), and development runs need the variable.
- **The 10-second grace** cuts a restore whose commit is in flight at
  shutdown; the client sees an unknown outcome and reconciles (designed,
  `mod.rs`:421-426).

## Questions

For the lead unless marked. Q1 to Q7 are decided (2026-12-03).

1. **Q1. Where the socket is served.** Decided by the lead: in `serve()`
   only, no subcommand (section 3), and, amended in review: the
   variable validated before `open_runtime`; the socket bound, not
   served, before the mirror; the HTTP listener bound before anything is
   served; the socket served after the mirror and the sink task start,
   then `axum::serve`. #261, merged, already binds the HTTP listener
   before the mirror (section 3, "Order in `serve()`").
2. **Q2. Bind failure.** Decided by the lead: refuse the start (exit 1,
   before anything is served), with no variable to turn the socket off;
   on a platform without the transport, refuse too; a socket directory
   with any group or other write bit, sticky or not, refused by `serve()`;
   an early end of the socket task stops the service, exit 1.
3. **Q3. The default path.** Decided by the lead:
   `/run/skyoauth/local.sock`; the deployment creates `/run/skyoauth`,
   owned by the service UID, mode 0700 (0755 accepted), at every boot;
   the service creates no directory.
4. **Q4. The variable.** Decided by the lead: `SKYOAUTH_LOCAL_SOCKET`, an
   absolute native path, empty as unset, logged at INFO; no other new
   setting (timeouts, TTL, service UID).
5. **Q5. The operator's default.** Decided by the lead: `--socket`
   defaults to the same path once slice 2 lands, pinned by the shared
   fixture; this amends ruling 5 of the
   [online commands](operator-cli-online.md#rulings) as that ruling
   foresaw (the amendment is recorded there in this PR);
   `--service-uid` stays required.
6. **Q6. CI for the two-binary scenario.** Decided by the lead: the job
   that runs the `pg` target builds the service binary and passes
   `SKYOAUTH_SERVICE_BIN`, failing loudly when it is missing (as ruling 8
   of the online commands did for the operator binary).
7. **Q7. The instance ID after S8** (section 6). Decided by the lead:
   `status` returns the stored `instance_id` before bootstrap, read-only;
   bootstrap's equality check stays; `RepeatBootstrap` keys on "no
   recovery state", and a separate verdict covers another stored instance
   while bootstrap is open. Its own slice, slice 0, ahead of slice 1,
   service and operator together, with the contract amendments (the
   lead's recommendation authorises contract edits for it; the
   implementation PR says so).
8. **Pod access (the user's open question, tasks :1045).** **Decided**
   (the user, 2026-12-04, relayed by the lead): exec into the service
   container, the procedure of section 7. This slice did not wait on it,
   and the path variable fits it unchanged.

## Reconciliation

Docs and contracts the implementation PRs would change (not edited here,
except `operator-cli-online.md`'s ruling 5 and the lines that follow from
it):

- `docs/contracts/identity-registry.md` (slice 0): §5.2 "Reading the
  recovery state" (:435-452), IR-057 (:590-594) and "Adopting the policy
  row" (:253-276), as proposed in section 6, on the lead's
  recommendation; IR-057's amendment is S8's reconciliation, which #261
  does not make (it touches no contract), carried by slice 0 as a
  follow-up if #261 has merged, else by the first PR after #261's merge
  (it and "Adopting the policy row" land with or after #261).
- `docs/proposals/local-read-operation.md` (slice 0): the reply table
  (:122) and the bootstrap reconcile, F4 and (b) (:277-300, :295).
- `operator/src/local/reconcile.rs` (:94-149), `operator/src/local/mod.rs`
  (:137, :825), `service/src/local_transport/mod.rs` (:302, :316-318)
  (slice 0): as proposed in section 6.
- `service/src/local_transport/mod.rs`, "Not done here" (:25-29), and the
  source check's docs (`local_transport_private.rs`:1-11): served by
  `serve()` (slice 1).
- `service/src/main.rs`, `serve()`'s docs (:88-107): the new order and
  "before anything is served" (slice 1).
- `README.md`: the variable table (:69-75) gains `SKYOAUTH_LOCAL_SOCKET`;
  the quick start (:23-24); the start's refusals (:131-147); the
  operator paragraph (:396-404: the default path, slice 2, done); the CI
  paragraph (:553-571: a fifth root selection, slice 1-root; :572-580:
  the server tests that start serving).
- `docs/proposals/operator-cli-online.md`: "Where the commands run"
  (:63-68: no longer "served nowhere"), "Not in D2" (:364-365), "The
  socket flags" (:108-115), the exit-2 row (:225) and ruling 5
  (:483-484), each to say what slice 2 changes (amended in this PR to
  name it; slice 2 made those changes, with the `SOCKET is:` line of
  "Commands" and the `root-only` limit beside `--trust-ancestors`); with
  slice 0, :142-145, :297-301 and :341-343 (section 6).
- `tests/conformance/fixtures/_wire/socket_path.v1.json` (slice 2): the
  member `default_socket_path`, edited in place (version 1), read by
  `operator/tests/local_path` and `operator/tests/cli/online/parse/`;
  `tests/harness/socket_path_fixture.rs` compares it with the service's
  constant.
- `docs/proposals/demo-walkthroughs.md`: M1a-1's "Needs" (:65, "the
  local-transport binding path") and its "Unblocked by" (:240, "the
  binding path"); M1a-5's "Needs" (:69) and its "Unblocked by" (:244);
  "What is demoable now" (:233).
- `docs/skyoauth-tasks.md` §13, D1 (:1022: "no served write path
  constructs it yet", stale on `main` since #261); no T13 box is
  ticked by this slice.
- `docs/testing/conformance-layout.md`: A32's bootstrap row (:219), whose
  "deployment-local bootstrap command and its Unix socket" gains a served
  test; A64 (:198) unchanged.
- `docs/skyoauth-design.md` §7.2 (:666) and `docs/contracts/public-api.md`
  (:40, :492): unchanged in substance; a pointer to the variable at most.

## Not verified

- Nothing was built or run for this proposal but the docs check.
- systemd's `RuntimeDirectory=` and `RuntimeDirectoryMode=` (owner,
  default mode, removal at stop), `tmpfiles.d`'s entry syntax, `/run`
  being a tmpfs on every distribution, Kubernetes' `emptyDir` owner and
  mode, what `fsGroup` does to a volume, and OpenShift's arbitrary UID
  with group 0: from their documentation as remembered.
- That `issue_challenge`, `restore` and `status` run as the runtime role:
  the grants file reads so; no test was found that runs them that way.
- That `/run` is root's with mode 0755 in the service's eventual image:
  no image exists in the repository.
- #261's lines: read on its branch at `ea34b9e`, before it merged; those
  of the `RandomIds` entry of section 1 and of the order in `serve()` of
  section 3 were checked again on `main` at `8663ed7`, the others were not.
- That a request queued while the socket is bound but not served
  outlasts the mirror within the client's default total wait: from the
  bounds, not tried.
