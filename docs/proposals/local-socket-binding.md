# Proposal: serving the deployment-local socket (the binding slice)

Status: Proposal, for the lead's review. It changes no code and no
contract. It is "the binding slice" that the
[online operator commands](operator-cli-online.md) leave out ("Not in D2",
:364-365: "The binding subcommand and any service-side change: the
service's socket path setting and its startup or subcommand path") and
whose path their lead ruling 5 waits for (:483-484: "`--socket` required,
no default, until the binding slice fixes a path"); the
[demo walkthroughs](demo-walkthroughs.md) list "the binding subcommand" as
what unblocks the served form of M1a-5 (:69, :244). Labels: **(pick)** a
choice made here that a source does not fix; **(inferred)** a reading of
the sources that no text states; **(not verified)** a claim not checked by
running anything. Line numbers refer to `main` at `7a582cb`.

## Who decided what

- **User rulings that stay as they are** (2026-11-27, relayed by the
  lead; [tasks §13](../skyoauth-tasks.md#13-m1a-lead-decisions-2026-11-24),
  "Other rulings of the user"): "Pod access to the local socket" (:1045:
  how a client reaches a socket inside a pod stays open); "Read-only socket
  operation" (:1040: now `status`); "Restore reply bound" (:1041);
  "Recovery artifacts" (:1043); "Runtime database role" (:1038: R8, the
  server refuses to start); "Operator publication" (:1044). This proposal
  changes none of them and needs none of them changed.
- **Lead decisions it builds on:** OQ-TM-9 (`docs/threat-model.md`
  :1362-1367: the socket is owned by the service UID with mode 0600;
  `pods/exec` on the SkyOAuth namespace equals channel access); "Plan
  splits" (tasks :1030: `operator/` must not depend on
  `skyoauth-service`); D1 IDs (tasks :1022: the production generator
  `RandomIds`, which "no served write path constructs yet"); the D2
  rulings 4, 5, 7 and 8 ([online commands](operator-cli-online.md),
  :481-497).
- **Everything else is proposed here**, each choice marked; the ones that
  most need a ruling are under [Open questions](#open-questions).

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
  sticky or not (`SharedDirectory`, :365-374). A deployment therefore
  gives the socket a private directory, "owned by root or the service UID,
  mode 0755 or narrower" (:371-372). The shared fixture
  `tests/conformance/fixtures/_wire/socket_path.v1.json` pins both sides
  (`path.rs`:17-21).
- `AncestorTrust::ServiceOrRoot` and `RootOnly` (`path.rs`:72-93) and
  `SocketExpectations::owner_uid` (:95-105).
- The binary's socket flags (`operator/src/bin/skyoauth-operator/args.rs`
  :769-799, help :98-106): `--socket PATH` required with no default,
  `--service-uid UID` required, `--trust-ancestors
  service-or-root|root-only` (default `service-or-root`), `--total-wait`
  and `--idle-wait` (defaults 100 and 10, matching the transport's default
  settings, `operator-cli-online.md`:123-134). `online.rs`:31-41 builds
  the client from them.

### What is missing

- **Nothing binds the socket.** `mod.rs`:25-29, "Served nowhere": `main`
  "neither names this module nor has a socket path setting"; a source
  check, `service/tests/local_transport_private.rs`:1-11, keeps it so.
- **No setting** for the socket path; `main.rs` reads only the database
  variables, `SKYOAUTH_ADDR` (:195) and the audit sink's (:160).
- **No default** for `--socket` (`args.rs`:771, ruling 5).
- **No served construction** of `RandomIds` (`service/src/ids.rs`:264-282;
  tasks :1022) or of `SystemClock` for the transport
  (`service/src/operation/mod.rs`:446 exists).
- **No test of the service process with its socket:** the round trips run
  `LocalTransport` in the test process (`tests/harness/
  local_client_round_trip.rs`:222-240), on the database owner's pool
  (:442), not on the runtime role.

## 2. The setting for the socket path

### Variable

`SKYOAUTH_LOCAL_SOCKET` (pick), the absolute path of the socket. The
name follows `SKYOAUTH_ADDR` (one variable for where the server listens)
and the `SKYOAUTH_` prefix of the README table (`README.md`:69-75,
:306-310).

### Default: `/run/skyoauth/local.sock` (pick)

Scoped to the default path only: a deployment can name any other path,
which is how whatever the user rules on pod access can be met without a
change here. The reasoning, option by option:

| Location | Why or why not |
| --- | --- |
| `/run/skyoauth/` | `/run` is root's, 0755, on every current Linux (the FHS runtime directory), so the ancestors pass both sides' checks with either `--trust-ancestors`; a directory of the service's own under it can be the service UID's with mode 0700 or 0755, which the client accepts (`path.rs`:371-372). Under systemd, `RuntimeDirectory=skyoauth` creates it owned by the unit's user, mode 0755 by default (not verified); in an image, one layer creates it. Picked. |
| `$XDG_RUNTIME_DIR` | Per login session: a system service and a container usually have none, and the root shell that `pods/exec` gives has another one or none, so the client could not derive the same path. Rejected as the default; usable as a value for development. |
| `/tmp` or another sticky directory | The service binds there but the client refuses it (`SharedDirectory`, `path.rs`:365-374), and any UID may create an entry at the name while it is vacant. Rejected. |
| A data directory | The service has none: its state is the database (no data directory variable in `README.md`:69-75). Rejected. |
| `/var/run/...` | A link to `/run` on current distributions; the walk follows it (`mod.rs`:83-92), but the link adds a step for nothing. Rejected. |

`local.sock` is the name the tests already use (16 uses under
`service/tests`, `tests` and `operator`), 24 bytes in all, well under the
107-byte limit (inferred: any short name serves).

**Who makes the directory:** the deployment, not the service (pick). The
service never creates, chowns or chmods the socket's directory or one
above it: making `/run/skyoauth` needs root, and a directory the service
makes for itself would be a second rule beside the transport's. A missing
directory refuses the start (below). Bare metal: the unit's
`RuntimeDirectory=`, or `install -d -m 0700 -o <service user>
/run/skyoauth`. Container: an image layer that creates it owned by the
service UID, mode 0700 (see "Risks" for a read-only root file system).

**Windows:** not supported, as for the whole transport (`lib.rs`:13-14);
see section 3, "Platforms".

### How it is read

- Like the other variables, from the process environment, in `serve()`
  only (`migrate` never reads it), after the start checks (section 3).
- As a native path (`std::env::var_os`, as the audit sink reads its file
  variables, `service/src/audit_sink/config.rs`:242-243), so a path need
  not be Unicode (pick). Unset or empty is the default (pick, as the sink
  treats an empty value, `config.rs`:273).
- **Refused at start**, naming the variable: a relative path (pick: the
  client must give the same path from another working directory, the
  `pods/exec` shell's, and the log line must name one place); a path the
  transport refuses (`BindError`, its fixed text, which names no path).
- **No value echo of anything secret:** the path is not secret, so the
  INFO line before the bind names it (pick: as the `listening` line names
  the address, `main.rs`:197). Nothing else of the environment is logged.
- **No "off" value** (pick): see section 3, "Bind failure".
- **No other new setting** (pick): the transport keeps its default
  `Settings` (`mod.rs`:590-601) and the service UID is the process's
  effective UID (`LocalTransport::new(…, None)`). Making the timeouts
  configurable would let them drift from the client's defaults, which only
  fit a server with the default settings (`operator-cli-online.md`
  :123-128); a service UID other than the effective one needs a root
  service (`BindError::NotRoot`), which no deployment here asks for.

## 3. Where the socket is served

### In `serve()`, not a subcommand (pick; Q1)

| Option | Trust boundary and R8 | Cost |
| --- | --- | --- |
| **(a) In `serve()`**, a background task beside the sink task and the HTTP listener | The socket lives in the service process, on the runtime pool that has passed the start checks (R8, tasks :1038), as the design's "the service binary retains only the deployment-local bootstrap and recovery transport" (`docs/skyoauth-design.md`:666) reads. One process, one pool, one set of start checks. | The socket exists while the service runs, not only when needed. |
| (b) A subcommand, `skyoauth-service local-socket` | The same checks must run again in that process, and whoever starts it needs the runtime URL, a credential, in the `pods/exec` shell or the pod spec; a second process in the pod, with its own pool. | Two code paths to keep equal; a recovery that first has to start a server process. |
| (c) Both | The union of the two. | Both costs, for no case that (a) does not cover. |

Recommendation (a). The socket's exposure is the same either way: only
the service UID and root reach it (`mod.rs`:499-518), and `pods/exec` is
already channel access (OQ-TM-9). `USAGE` (`main.rs`:44-58) gains the
variable; no subcommand is added.

### Order in `serve()`

Today: signal handlers (`main.rs`:109), the runtime URL, the pool and the
start checks (:118-147), then the sink configuration and task (:160-184),
then the HTTP listener (:186, :194-201). The S8 policy mirror is not in
`serve()` yet: its proposal places it at startup, "before serving"
([mirror proposal](mirror-revision-rule.md), O7), and the README says "the
startup mirror (S8) will write" (`README.md`:383-384).

Proposed order (pick):

1. signal handlers, pool, start checks (unchanged);
2. **(S8, when it lands)** the policy mirror, committed;
3. **read `SKYOAUTH_LOCAL_SOCKET` and bind the socket**
   (`LocalTransport::new(pool.clone(), SystemClock, RandomIds, None)` then
   `bind`), inside the same `select!` on the stop signal as the checks
   (a stop signal while binding: drop the listener, which removes the
   socket, close the pool, exit 0);
4. the sink task (unchanged);
5. spawn `LocalListener::serve` on the stop signal;
6. the HTTP listener.

So **the transport never serves before the checks**, and the S8 PR puts
the mirror before step 3, with a test that a bootstrap through the socket
sees the mirrored row. Binding before the HTTP listener keeps the start's
rule that a refusal exits 1 "before the listener is bound" (`main.rs`
:88-90). Until S8, a bootstrap inserts the policy row with its defaults
and the mirror later writes the deployment's values: the case
`bootstrap.rs` already describes (`service/src/persistence/registry/
bootstrap.rs`:131-138).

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
  connections and cuts the rest: no response, a commit in flight of
  unknown outcome, which the client reconciles (exit 5,
  `operator-cli-online.md`:228).
- `serve()` awaits the local task, as it awaits the sink task (within
  `SinkTask::STOP_BOUND`, 15 s, `service/src/audit_sink/task.rs`:43),
  **before** `pool.close()` (`main.rs`:187-190), so no request's
  connection is closed under it. The two waits run concurrently (pick),
  so the stop is bounded by the longer one plus the HTTP drain.

### Stale socket at start

Handled by the transport (step 5): a socket of the service UID that
refuses a connection is removed and replaced; a live one is `InUse`.
After a `SIGKILL` the next start replaces the stale socket; nothing is
added in `serve()`.

### Permissions

Nothing new in `serve()` (pick): the transport makes the socket 0600 and
the service UID's (steps 4 to 8) without the umask (`mod.rs`:59-63), and
`serve()` must not set a umask either (no `unsafe`). The owner is the
process's effective UID.

### Bind failure: the start is refused (pick; Q2)

A `BindError` (a missing or unsafe directory, an unsafe ancestor, a path
held by something else, another instance's socket or lock) logs an error
that names the variable and the `BindError` text, closes the pool and
exits 1 without listening, as a start-check refusal does (`README.md`
:131-140).

The reason: the socket is the only path to bootstrap and to recovery
(design :666, "Bootstrap is a deployment-local command/Unix socket
operation"; `docs/contracts/public-api.md`:40, :492; T13.4). A service that
serves without it looks healthy until the day the operator key is lost,
when recovery is the one thing it cannot do. The audit sink's opposite
rule ("Parsing never stops the service", tasks :1026) is for a forwarder
whose absence is alerted every 60 seconds; a missing socket would have no
such alert (the transport logs nothing, `mod.rs`:39-44), so it is not a
precedent here (inferred).

Consequences, all intended:

- a second instance on one host with the same path exits 1 (`InUse`); one
  per pod in Kubernetes never meets this (each pod has its own file
  system, inferred);
- an overlapping restart on one host (the new process before the old one
  stopped) exits 1 until the old one has removed its socket;
- a development run must name a usable path (`SKYOAUTH_LOCAL_SOCKET=
  $XDG_RUNTIME_DIR/skyoauth.sock`, say), since `/run/skyoauth` rarely
  exists on a workstation: the README's quick start (:23-24) changes.

### Platforms

- **Linux on x86_64, aarch64, riscv64:** served.
- **Other Unix (macOS, the BSDs):** the bind refuses at the lock file
  (`BindError::Io` of kind `Unsupported`, `mod.rs`:121-125), so the start
  is refused there (follows from Q2). The service is a Linux server
  (`mod.rs`:520-523); the operator's macOS leg is a client only.
- **Windows (no transport compiled):** `serve()` refuses to start with a
  fixed text, "the service needs the deployment-local Unix socket, which
  this platform does not have" (pick, following Q2). No CI job runs the
  service there (`README.md`:435-437).

## 4. What the operations need

| Operation | Reads or writes | Registry call (`mod.rs`:229-235) |
| --- | --- | --- |
| `bootstrap` | the policy row (adopts or inserts it), `recovery_state`, `admin_identity`, `admin_credential`, `admin_role_binding`, the audit chain | `bootstrap_instance` |
| `issue_challenge` | `recovery_state` (read, then `FOR SHARE`), `admin_credential` (the identity lookup), `administrative_operation`, the audit chain | `get_recovery_state`, `issue_recovery_challenge` |
| `preview` | the challenge row and the recovery state; always rolled back | `preview_recovery_response` |
| `restore` | the challenge row, `recovery_state`, `admin_credential`, `admin_identity`, `admin_role_binding`, the audit chain | `restore_operator` |
| `status` | `recovery_state`, the challenge row, `admin_credential`; always rolled back | `read_recovery_status` |

- **Pool and role:** the runtime pool `serve()` already holds after the
  checks (`main.rs`:148), shared by `pool.clone()` as the sink task takes
  it (:171); no new role and no new pool (pick). The grants file gives
  the runtime role what the table above names
  (`service/src/persistence/runtime_privileges.sql`:49-52, :68-72).
  Bootstrap as the runtime role is tested
  (`service/tests/registry_bootstrap.rs`:418); `issue_challenge`,
  `restore` and `status` as the runtime role are not found in the tests
  (the transport's own tests and the harness use the owner's pool), so
  slice 1 adds one through the served socket.
- **One connection at a time:** the transport's mutex holds one database
  connection per request (`mod.rs`:352-368), out of the pool's 10 by
  default (`README.md`:74); the acquire counts against the deadline
  (:379-383).
- **Clock and IDs:** `SystemClock` (`operation/mod.rs`:446) and
  `RandomIds::new()` (`ids.rs`:272-282), each in an `Arc`. This is the
  first served path that constructs `RandomIds` (tasks :1022, D1).
- **App state:** none. `app()` takes no state (`main.rs`:185) and stays
  unaware of the socket; the transport needs nothing from the HTTP side.

What `main.rs` wires, in all: the variable's reader (a small function, in
`local_transport` next to `MAX_SOCKET_PATH_BYTES` or in a
`local_transport::config` module, pick), the bind in the `select!`, the
spawned `serve`, the fanned-out stop signal, the wait before
`pool.close()`, the `cfg(not(unix))` refusal, and `USAGE`.

## 5. The operator crate

- **`--socket` gets the default `/run/skyoauth/local.sock`** (pick; Q5).
  `args.rs`: `socket_flags` (:769-799) takes `--socket` as optional with
  the default; the help (:98-106) says "default /run/skyoauth/local.sock,
  the service's default"; `--service-uid` stays required (ruling 4,
  `operator-cli-online.md`:481-482, unchanged). This amends lead ruling 5
  (:483-484), which anticipated it ("until the binding slice fixes a
  path").
- **The two constants agree by a test, not a dependency:** the operator
  keeps no dependency on `skyoauth-service` (tasks :1030;
  `operator/Cargo.toml`:14). Pick: a member `default_socket_path` in the
  shared fixture `socket_path.v1.json`, checked against the service's
  constant by the `pg` target's `socket_path_fixture` harness and against
  the operator's by its `operator` target, as the fixture already pins
  `max_socket_path_bytes` for both.
- **Windows:** unchanged (ruling 7, :488): the online commands are parsed,
  then exit 2 with their fixed text, before any file is read; the default
  is never used there.
- **Nothing new from the service:** no new operation, no wire change, no
  new dependency; the client's checks already accept the default
  directory (root's `/run`, a private `/run/skyoauth`).

## 6. Pod access (the user's open question)

The user's ruling "Pod access to the local socket" (tasks :1045) keeps the
question open: how a client reaches a socket inside a pod.

**This proposal decides:** the default path inside the service's file
system, the variable that overrides it, and that the service serves it.
D2 already assumes "a shell where the socket path is visible (`pods/exec`,
OQ-TM-9)" (`operator-cli-online.md`:63-65); that assumption is kept, not
extended.

**It does not decide:** how the operator binary gets there, which
container the shell is in, any volume, any bridge or relay (excluded by
D2, :367-368), or any Kubernetes manifest.

Options, as context only, none picked: a shell in the service's container
(`pods/exec`) with the operator binary in or copied into its image; a
sidecar sharing the socket's directory through a volume (that directory
must still pass both sides' checks); an ephemeral debug container in the
pod; a relay of the socket over another channel (the library's
`Connector` allows one later, D2 :367-368); access on the node.

## 7. Tests

### Slice 1, the service (coding side unless marked)

The style of `service/tests/serve_start.rs` and `shutdown.rs`: the built
binary (`CARGO_BIN_EXE_skyoauth-service`, `runtime_server/mod.rs`:30-47)
on a migrated database with a runtime login, `#[ignore]`d without
`SKYOAUTH_IT_DATABASE_URL`. A new `service/tests/serve_local_socket.rs`
(pick) speaks the wire as raw JSON lines, as `local_transport.rs` does
(the service package has no dependency on the operator crate):

- positive: the server binds the path given, a socket of its UID, mode
  0600, and the INFO line names it; `status` answers before bootstrap
  (all `null`); a bootstrap, an issue, a test-key signature, a preview and
  a restore through the served socket, **as the runtime role**;
- **bootstrap closed across a restart:** a second server process on the
  same database answers a second bootstrap `conflict` (T13.4);
- **shutdown removes the socket:** after `SIGTERM` the path holds nothing,
  the lock file stays, exit 0; a request in flight at the signal ends
  within the grace;
- **stale socket:** a socket file of the test's UID with no listener is
  replaced at start;
- **second instance:** a second server with the same path exits 1
  (`InUse`), and the first still answers;
- **bind before checks:** an unmigrated schema, the owner role and a stop
  signal during the checks each leave nothing at the path (and no lock
  file), so no socket existed before the checks passed;
- **directory refusals**, each exit 1 with a message that names the
  variable and not the path: missing directory, group-writable,
  world-writable, a relative value, a path over 107 bytes;
- **wrong owner** (root only, in the `ci-root` run, `README.md`:458-473):
  a socket directory of another UID, or an ancestor of another UID, exits
  1; this adds a selection to `scripts/ci/root-transport-run.sh`, a CI
  change (the test session's);
- the reader as a unit test (no database): unset and empty give the
  default; a relative value and a non-Unicode absolute one;
- the existing server tests set `SKYOAUTH_LOCAL_SOCKET` to a private
  temporary directory in `runtime_server/mod.rs`, since a runner has no
  `/run/skyoauth`;
- the source check `local_transport_private.rs` is inverted: `main.rs`
  names the transport, `app()` still does not.

### Slice 2, the operator

The `operator` target: `--socket` absent uses the default (a fake server
cannot bind at `/run/skyoauth`, so the test checks the refusal names
`--socket` and the path problem, exit 6, and that the help states the
default); the fixture member checked against both constants; Windows
unchanged.

### Slice 3, the scenario (test session)

A D2 journey in the `pg` target running **both built binaries**: the
service process with `SKYOAUTH_LOCAL_SOCKET` in a private directory, and
the operator binary against it (bootstrap, issue, `verify-challenge` and
`sign` offline, preview, restore, the reconciles), as the existing binary
journey does against an in-process transport
(`operator-cli-online.md`:417-455). The scenarios cannot use
`CARGO_BIN_EXE_skyoauth-service` (another package's binary, as for the
operator, :405-408), so the job passes `SKYOAUTH_SERVICE_BIN` as it passes
`SKYOAUTH_OPERATOR_BIN` (`.github/workflows/ci.yml`:973-986), failing
loudly when missing (Q6). Negative: the server stopped mid-journey leaves
no socket and the binary exits 6; a restart answers the bootstrap's
reconcile `matches`.

### Mutants (each must turn a test red)

The bind moved before the checks; a bind failure that only logs; the
stop signal not reaching the local listener; `pool.close()` before the
local task ends; the default changed on one side only; a relative value
accepted.

## 8. Slices, size and risks

| Slice | Files touched | Size (inferred) |
| --- | --- | --- |
| 1. Setting, default, served in `serve()`, and `status` returning the stored `instance_id` before bootstrap (Q7) | `service/src/main.rs`; `service/src/local_transport/mod.rs` (the constant, the reader, the module docs' "Not done here"); `service/src/local_transport/ops.rs` (`status`); the contract text of the local `status` reply (public-api, on the lead's recommendation); `service/tests/serve_local_socket.rs` (new); `service/tests/runtime_server/mod.rs`; `service/tests/local_transport_private.rs`; `README.md` (variable table, quick start, CI paragraph) | about 150 lines of code, 400 to 600 of tests |
| 2. The operator default and docs | `operator/src/bin/skyoauth-operator/args.rs`; `operator/tests/cli/online/`; `tests/conformance/fixtures/_wire/socket_path.v1.json` and its two readers; `docs/proposals/operator-cli-online.md`; `README.md` (operator paragraph) | about 30 lines of code, 100 of tests |
| 3. The scenario | `tests/harness/` (a journey through the service binary); `.github/workflows/ci.yml` (`SKYOAUTH_SERVICE_BIN`) | about 300 lines of tests, a few of CI |

Slice 2 depends on slice 1's constant; slice 3 on both. **No new
dependency** in any slice: tokio's `sync` and `net` are on, and
`RandomIds` and `SystemClock` exist.

### Risks

- **S8 and the instance ID (decided, Q7).** Once the mirror creates the
  policy row with a generated UUIDv7 `instance_id` before bootstrap
  (mirror proposal, "No row yet"), the bootstrap request must name that
  ID (`bootstrap.rs`:117-146), but `status` reports `instance_id` from the
  recovery state, `null` before bootstrap (`mod.rs`:302), so the socket
  would give the operator no way to learn it. Decided by the lead
  (2026-12-03): `status` returns the stored `instance_id` before
  bootstrap, read-only; bootstrap keeps its equality check, which binds
  the request to the instance. This is part of slice 1, with the small
  local-transport and contract amendment it needs.
- **A read-only root file system** (a common container hardening) needs
  a volume for `/run/skyoauth`; a Kubernetes `emptyDir` is created
  writable by all without the sticky bit (not verified), which both
  sides refuse, so an init step must set its owner and mode. A deployment
  matter, tied to the open pod-access question.
- **Fail-closed start:** a misplaced directory stops every replica at
  deploy time (intended, Q2), and development runs need the variable.
- **A sticky directory given by value** binds on the service and is
  refused by every client (`SharedDirectory`); the start does not refuse
  it (pick: one rule set, the transport's, pinned by the fixture), so the
  README states the client's rule beside the variable.
- **The 10-second grace** cuts a restore whose commit is in flight at
  shutdown; the client sees an unknown outcome and reconciles (designed,
  `mod.rs`:421-426).

## Open questions

For the lead unless marked; each with a recommendation.

1. **Q1. Where the socket is served.** Recommendation: in `serve()` only,
   no subcommand (section 3).
2. **Q2. Bind failure.** Recommendation: refuse the start (exit 1, before
   the HTTP listener), with no variable to turn the socket off; on a
   platform without the transport, refuse too.
3. **Q3. The default path.** Recommendation: `/run/skyoauth/local.sock`;
   the deployment creates `/run/skyoauth`, owned by the service UID, mode
   0700 (0755 accepted); the service creates no directory.
4. **Q4. The variable.** Recommendation: `SKYOAUTH_LOCAL_SOCKET`, an
   absolute native path, empty as unset, logged at INFO; no other new
   setting (timeouts, TTL, service UID).
5. **Q5. The operator's default.** Confirmed by the lead (2026-12-03):
   `--socket` defaults to the same path, pinned by the shared fixture;
   this amends lead ruling 5 of D2 as that ruling foresaw (pick 5 of
   [operator-cli-online.md](operator-cli-online.md) is amended in this PR);
   `--service-uid` stays required.
6. **Q6. CI for the two-binary scenario.** Recommendation: the job that
   runs the `pg` target builds the service binary and passes
   `SKYOAUTH_SERVICE_BIN`, failing loudly when it is missing (as D2's
   ruling 8 did for the operator binary).
7. **Q7. The instance ID after S8** (see "Risks"). Decided by the lead
   (2026-12-03): option A. `status` returns the stored `instance_id`
   before bootstrap (read-only); bootstrap's equality check stays. It is
   built in slice 1, with the contract amendment (the lead's
   recommendation authorises contract edits for it; the implementation PR
   says so).
8. **Pod access (the user's open question, tasks :1045).** Not decided
   and not recommended on: the options in section 6 are context only. This
   slice does not wait on it, and the path variable leaves any answer
   open.

## Reconciliation

Docs and contracts the implementation PRs would change (not edited here):

- `service/src/local_transport/mod.rs`, "Not done here" (:25-29), and the
  source check's docs (`local_transport_private.rs`:1-11): served by
  `serve()`.
- `README.md`: the variable table (:69-75) gains `SKYOAUTH_LOCAL_SOCKET`;
  the quick start (:23-24); the start's refusals (:131-147); the
  operator paragraph (:396-404: the default path); the CI paragraph
  (:477-481: the server tests that start serving).
- `docs/proposals/operator-cli-online.md`: "Where the commands run"
  (:63-68: no longer "served nowhere"), "Not in D2" (:364-365), "The
  socket flags" (:108-115) and ruling 5 (:483-484).
- `docs/proposals/demo-walkthroughs.md`: M1a-5's "Needs" (:69) and its
  "Unblocked by" (:244); "What is demoable now" (:233).
- `docs/skyoauth-tasks.md` §13, D1 (:1022: "no served write path
  constructs it yet"); no T13 box is ticked by this slice.
- `docs/testing/conformance-layout.md`: A32's bootstrap row (:219), whose
  "deployment-local bootstrap command and its Unix socket" gains a served
  test; A64 (:198) unchanged.
- The local `status` reply's contract text (Q7: the stored `instance_id`
  before bootstrap), by the lead's recommendation.
- `docs/skyoauth-design.md` §7.2 (:666) and `docs/contracts/public-api.md`
  (:40, :492): unchanged in substance; a pointer to the variable at most.
- `docs/contracts/identity-registry.md` (:435): unchanged (the operations
  do not change).

## Not verified

- Nothing was built or run for this proposal but the docs check.
- systemd's `RuntimeDirectory=` owner and default mode, and Kubernetes'
  `emptyDir` mode: from their documentation as remembered.
- That `issue_challenge`, `restore` and `status` run as the runtime role:
  the grants file reads so; no test was found that runs them that way.
- That `/run` is root's with mode 0755 in the service's eventual image:
  no image exists in the repository.
