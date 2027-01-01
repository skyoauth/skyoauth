# Proposal: the D6 audit sink forwarder (syslog over TLS)

Status: proposal, revised twice after review (#237). D6a, D6b, D6c and
D6d are implemented (see "D6a as implemented" to "D6d as implemented");
D6d follows the ruling, option (ii) (the user, 2026-12-04, relayed by the
lead; "Changing the sink"). Written for
the M1a gate's "append-only external audit sink" (tasks section 13, D6,
ruled by the user, 2026-11-27, relayed by the lead).
Every choice not in a ruling or a contract is labelled **(pick)** and is an
implementation choice that the lead or the user may change.

## What is ruled and what is not

Ruled (tasks section 13 D6, identity-registry IR-053 and IR-055 to IR-058,
tasks section 3 "Instance security policy"):

- M1a builds one real forwarder, syslog over TLS.
- It forwards the existing IR-056 event envelope and hash, reads the events
  by `sequence` after they commit, and keeps its position in a stored
  cursor. It keeps no second hash chain.
- Its configuration is deployment configuration, read-only online, validated
  at startup (IR-053). The endpoint, protocol and TLS trust are not stored in
  the database; the policy row holds only `audit_sink_config_digest` and
  `audit_sink_validated_at`. A change takes effect only at restart and
  "first emits a sink-changed event to the old sink, plus an audit event"
  (IR-053; OQ-TM-12; tasks section 3), amended by the D6d ruling of
  2026-12-04 to option (ii) below: the change event is the first event of
  the new sink's stream.
- Delivery failures raise an alert and a local append-only record (OQ-TM-12).
  A missing or failed sink never blocks emergency disable or standby
  promotion (IR-053; A19).
- The trust store is the operator's CA file only: no system roots, no
  `webpki-roots`, no `rustls-pemfile`. Test certificates are committed
  test-only fixtures, a JSON envelope holding the PEM in a
  `*.test-key.json` file under `tests/conformance/fixtures/` (lead
  rulings, 2026-12-03).

Not in this proposal: writing `audit_sink_config_digest` and
`audit_sink_validated_at` (the mirror, S8, O4 of
[mirror-revision-rule.md](mirror-revision-rule.md); "S8: the digest and
the validation time" below says how the forwarder takes part), refusing key enrollment
without a sink (S7, D7), and the OTLP-logs variant.

## Dependencies

None new. `tokio-rustls` 0.26.6 (#231) has the client side; PEM parsing and
the `RootCertStore` come from `rustls` and its re-exported `pki_types`. The
`tokio` dependency gains the `io-util` feature (approved by the lead,
2026-12-03), so `Cargo.lock` changes by that one feature edge, if at all.
`sha2` and `serde_json` are already dependencies; `getrandom` (#230) gives
the lease owner and the backoff jitter. No `libc`, no `unsafe`. The
`operator` crate takes no part (it must not depend on `tokio-rustls`).
The TLS versions are `rustls`'s defaults for a client (1.2 and 1.3) with the
`aws-lc-rs` provider (the `ring` provider until
[the aws-lc-rs plan](aws-lc-rs-migration-plan.md)'s PR 1) and the `tls12`
feature that #231 enabled; the client offers X25519MLKEM768 first.

## Configuration

Read by one function, `audit_sink::SinkConfig::from_lookup`, in the style of
`persistence::config`: a lookup closure, an **empty value counts as unset**,
errors that name the variable and never a value, a hand-written `Debug`.
**(pick)** names:

| Variable | Meaning |
| --- | --- |
| `SKYOAUTH_AUDIT_SINK_ENDPOINT` | `host:port`; a DNS name, an IPv4 literal or a bracketed IPv6 literal (`[::1]:6514`); port required, 1 to 65535 |
| `SKYOAUTH_AUDIT_SINK_CA_FILE` | PEM bundle of the CA certificates that sign the sink; at least one certificate |
| `SKYOAUTH_AUDIT_SINK_SERVER_NAME` | the name the certificate must carry; defaults to the endpoint host (an IP literal then needs an IP SAN) |
| `SKYOAUTH_AUDIT_SINK_CLIENT_CERT_FILE`, `SKYOAUTH_AUDIT_SINK_CLIENT_KEY_FILE` | optional mutual TLS; both or neither |
| `SKYOAUTH_AUDIT_SINK_PREVIOUS_*` | the same variables, for the previous sink (see "Changing the sink") |

Partial configuration is an error: the endpoint without the CA file, a CA
file, server name or client file without the endpoint, one of the client
pair. No variable at all means no sink is configured: not an error here
(S7 decides what that blocks). An unreadable, empty or unparsable PEM is an
error. No plaintext fallback exists. The key file is read once, never
logged, hashed or digested. Its buffer is not wiped: that would need
`zeroize` as a direct dependency (already locked; an `operator` precedent),
which D6 does not add, so it is a residual for M1a.

**Parsing never stops the service.** A configuration or validation error
leaves the sink "not configured" with an alert; the service still starts, so
emergency disable and standby promotion are never refused (IR-053; A19).
D6c follows this for a configuration error too (the lead's ruling, open
question 5): a partial or invalid configuration does not stop the start;
the server serves, alerts naming the variable and forwards nothing. See
"D6c as implemented".

**Digest, split from validation (pick).** `SinkConfig::digest()` is pure
(no network): SHA-256 over `skyoauth.audit-sink.v1` + 0x00 + the JCS JSON
of `{endpoint, server_name, ca_sha256, client_cert_sha256}`, with the host
lower-cased and an IPv6 literal in canonical text, `server_name` the
effective name, `ca_sha256` the sorted, de-duplicated SHA-256 hex of each CA
certificate's DER, and `client_cert_sha256` the hex list of the client chain
in file order, or `null`. Files' paths and the key are not in it, a rotated
CA or client certificate changes it (and not the sink identity, "Changing
the sink"). For a configuration that does not
parse the digest is `NULL` (not configured), which S8's mirror writes as
`NULL` digest and `NULL` `audit_sink_validated_at`.

**Validation** (`validate(&SinkConfig)`): one total deadline (10 s, pick)
over DNS resolution, connect and handshake against the configured roots and
server name, sending no event, then the `close_notify` exchange of "Reading
and forwarding" (so a receiver that cannot complete it fails at startup). Success gives the validation time
for the mirror (O4); failure gives a step kind (below). A present endpoint
that fails validation is not configured (IR-053).

## Reading and forwarding

**Order.** An append takes `sequence` from the chain head it holds locked
until commit, so sequences commit strictly in order with no gap, and none
becomes visible before its predecessor. The forwarder reads
`sequence > acked ORDER BY sequence LIMIT n` and needs no gap rule of its own.

**Wire format (pick).** RFC 5425 octet-counted framing of RFC 5424 messages:
`<110>1 TIMESTAMP - skyoauth - audit - MSG`: PRI 110 (facility 13, log
audit; severity 6, not configurable), HOSTNAME `-`, APP-NAME `skyoauth`,
PROCID `-`, MSGID `audit`, STRUCTURED-DATA `-`, TIMESTAMP the event's own
RFC 3339 UTC time, and MSG one JSON object in UTF-8 **without a BOM**
(MSG-ANY). The object holds the ten IR-056 envelope members (`id`,
`tenant_id`, `sequence`, `timestamp`, `actor`, `action`, `object_id`,
`previous_revision`, `new_revision`, `outcome`) plus `prev_hash` and `hash`
(lowercase hex; `prev_hash` is `null` for the first event). The hash does not
cover those last two. **A receiver that checks an event must parse the
object, drop `hash` and `prev_hash`, re-canonicalize the rest (RFC 8785) and
compute `SHA-256("skyoauth.audit.v1" 0x00 prev_hash_bytes JCS)`**, with
`prev_hash_bytes` empty for the first event. What it can establish is the
**linkage** (each `prev_hash` equals the previous event's hash) and each
event's own hash, relative to **a trusted anchor** it obtained out of band
(the first event's `prev_hash`, or a known head); the stream alone proves
nothing about a truncated or replaced tail. The forwarder reuses the
existing envelope and hash code of `persistence::registry::events` and
computes no second hash.

**Frame limits.** A frame is at most 8 KiB (pick; the RFC 5425 SHOULD for a
receiver). The envelope's fields are bounded, so an event is far smaller; an
event whose frame would exceed the limit is **never truncated**: the
forwarder stalls at it and alerts (as for an unencodable row).

**Unencodable rows.** A stored event the envelope cannot encode
(`ChainBreak::Unencodable`, a year outside 0000 to 9999, or a number above
2^53 - 1) cannot be forwarded. The forwarder **stalls before it** and raises
an alert naming only its `sequence` (pick; the chain and the database stay
authoritative). It does not skip.

**Delivery is confirmed per batch, not per write (lead ruling, 2026-12-03).**
A successful write and flush only means the bytes reached the local send
buffer. Per batch (500 events or 1 MiB, whichever first, pick) the forwarder
connects, sends the frames, flushes, and then closes in this order, within
the deadlines below, with no `libc` and no `unsafe`:
1. it **watches the read side while it sends**: any `close_notify` or data
   from the peer before our own `close_notify` means the peer is closing or
   misbehaving, and the batch is **unconfirmed**;
2. it sends its `close_notify` and **holds its half-close** (`TcpStream`
   shutdown of the write side) until the peer's `close_notify` has arrived;
3. after the TLS-level EOF it reads the raw `TcpStream` to a **FIN**; a
   connection reset (`ECONNRESET`) is **unconfirmed**.
Only a clean sequence advances the cursor. Any error, timeout, early peer
close or reset leaves the cursor where it was, and the batch is resent. A
receiver that never replies to our `close_notify` is its own step kind
(`peer_silent`) and alert. `validate()` runs the same `close_notify`
exchange, so a receiver that cannot complete it fails at startup.
- **Delivery is therefore at least once, in order within one connection.**
- **The remaining window, stated plainly.** A clean close shows that the
  receiver's TLS stack read every byte and closed; it does not show that the
  receiver stored them. A receiver that crashes after closing and before
  persisting loses the batch, and the cursor has already moved. Two closes
  that cross (the peer's `close_notify` arrives while ours is in flight)
  look the same as a clean one when nothing was lost, and are treated as
  clean only if the peer's `close_notify` came after the last frame was
  read; the race cannot be closed from the sender's side. Only the receiver's
  gap check (below) detects a loss, so **it is normative**.
- **Throughput trade-off.** One TLS connection per batch costs a handshake
  (session resumption helps), so a batch-per-connection forwarder sustains
  roughly batch-size / (handshake + round trip + receiver processing) events
  per second per connection, and an idle forwarder sleeps between polls (2 s,
  pick). The audit rate in M1a is administrative writes, far below this;
  the batch bound and the connection per batch are the knobs if that
  changes. Connections are not reused across batches (this is the rotation).

**Deadlines.** Every network step has one: DNS plus connect plus handshake
10 s in total; each write and the flush 10 s; the close exchange 10 s; the
batch's total 60 s, **started before the lease acquire is sent** so that the
120 s lease outlives the batch (picks). After any timeout or cancellation the
connection is dropped, never reused (`write_all` is not cancel-safe).
Reconnects after a failure follow capped exponential backoff, 1 s to 60 s,
jittered with `getrandom`.

**Receiver rules (normative for a sink operator).**
1. Deduplicate by `(sequence, hash)`. A different `hash` at a known
   `sequence` is a **fork**: keep both and alert.
2. A **gap** in `sequence` alerts, and so does a **broken link**: an event
   whose `prev_hash` is not the receiver's own `hash` at `sequence - 1`.
3. **Obtain the anchor out of band**: a stream's first `prev_hash` (or a
   known head) is trusted only once the operator has confirmed it by another
   channel; the in-band `prev_hash` is not evidence of itself.
4. Alert when the chain head the receiver learns (a later event, or a head
   reported by the operator) falls **below** the highest `sequence` it
   acknowledged (the cursor moved past what was stored, or the chain was
   rolled back).
Forwarder side: at start and at each batch the first event's `prev_hash` must
equal the cursor's `acked_hash`; on a mismatch the forwarder alerts and
**keeps forwarding** (it never stalls on its own cursor). An attacker with
runtime-role database access can advance or edit the cursor (the role holds
`UPDATE` on it); only the receiver's gap check catches that.

## The cursor, the lease and replicas

Option comparison (existing table or a new one): a column on
`instance_security_policy` fights `0002`'s guards and the mirror's "no
refresh, no event" rule (O4) and gives the runtime role a second `UPDATE` on a
security row; `audit_chain_head` is the writer's hot lock and a forwarder
updating it could contend with and advance the head. **Recommendation: a new
single-row table `audit_sink_cursor`.**

Migration `0012`, with the `0002` conventions (pinned `search_path`,
`ENABLE ALWAYS` triggers, schema-qualified reads):

- `audit_sink_cursor (acked_sequence bigint NOT NULL CHECK (acked_sequence >= 0),
  acked_hash bytea CHECK (octet_length(acked_hash) = 32),
  config_digest bytea CHECK (octet_length(config_digest) = 32),
  sink_identity bytea CHECK (octet_length(sink_identity) = 32),
  lease_owner text COLLATE "C", lease_expires_at timestamptz, updated_at timestamptz NOT NULL,
  one boolean PRIMARY KEY DEFAULT true CHECK (one),
  CHECK ((acked_sequence = 0) = (acked_hash IS NULL)))`.
- **Seeded by the migration** (`acked_sequence = 0`, no digest); the runtime
  role gets no `INSERT`.
- Triggers: `audit_sink_cursor_no_delete` and `_no_truncate`, and a
  `BEFORE UPDATE` trigger, all `ENABLE ALWAYS`, with `SET search_path =
  pg_catalog, pg_temp`, that refuses a value of `acked_sequence` above the
  chain head (a plain schema-qualified `SELECT` of `audit_chain_head`, **no row
  lock**) and a **decrease** of `acked_sequence` unless `config_digest`
  changes in the same update (a sink change, below).
- Grants: `SELECT`; `UPDATE` on `acked_sequence`, `acked_hash`,
  `config_digest`, `sink_identity`, `lease_owner`, `lease_expires_at`,
  `updated_at`; no `INSERT`, `DELETE`, `TRUNCATE`, `TRIGGER` or `REFERENCES`.
- Same PR: the `runtime_privileges.sql` entry, the section 4 table row and
  the "Must not hold" list of [runtime-role-split.md](runtime-role-split.md),
  the `CLASSIFIED` list and exception list of `runtime_privileges.rs`, and
  the migrations README section "What 0012 adds". The completeness test of
  `runtime_privileges.rs` fails if the table has no entry in the grants
  file, or an entry names no table; the other items are checked in review.

**A lease, not a lock held across I/O (recommendation).** The forwarder
never holds a database lock while it talks to the network; the cycle is three
short `READ COMMITTED` transactions, each setting
`statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout`
with `set_config(..., true)` as `service/src/local_transport/ops.rs` does:
1. **Acquire.** `UPDATE audit_sink_cursor SET lease_owner = $me,
   lease_expires_at = now() + $ttl WHERE (lease_owner IS NULL OR
   lease_owner = $me OR lease_expires_at < now()) AND (config_digest IS NULL
   OR config_digest = $own) AND $own = (SELECT audit_sink_config_digest FROM
   instance_security_policy) RETURNING acked_*`. **The digest predicates are
   in the `WHERE`**, so a replica whose digest differs from the policy row's,
   or from the digest the cursor was advanced under, never takes or renews
   the lease and cannot starve one that matches; it raises an alert and does
   not forward. No row returned for another reason: a matching replica holds
   the lease; sleep. The forwarder forwards **nothing while the policy
   row's `audit_sink_config_digest` is `NULL`** (no row yet, or the last
   start mirrored no sink: S8's mirror writes the column at every start)
   and `$own = NULL` is never true; D6b's unit tests seed the digest by
   SQL, and the server's tests get it from the mirror.
2. **Read and send.** A plain read of the batch (no lock; MVCC), outside any
   locking transaction, then the network steps above.
3. **Advance (compare and set).** `UPDATE ... SET acked_sequence = $new,
   acked_hash = $h, config_digest = $d, updated_at = now(),
   lease_expires_at = now() + $ttl WHERE lease_owner = $me AND
   lease_expires_at > now() AND acked_sequence = $old AND $own = (SELECT
   audit_sink_config_digest FROM instance_security_policy)`. Zero rows: the
   lease was lost or the digest changed; the batch may be resent by the new
   holder, which is the at-least-once case. On a clean shutdown the forwarder
   **releases the lease** (`lease_owner` and `lease_expires_at` to `NULL`
   where `lease_owner = $me`).
The lease time is the database's `now()`, one clock. The lease TTL is 120 s
(pick; the batch's 60 s total starts before the acquire is sent, so the
lease outlives it), `lease_owner` is a random value from `getrandom` per
process. **Mode by cursor digest:** `config_digest` `NULL` (never advanced)
or equal to the forwarder's own digest is normal forwarding; any other value
means the sink changed and the forwarder refuses to forward and alerts
(until the handover of "Changing the sink", which D6b does not contain; this
is what makes D6b safe before D6d). Since D6d the first acquire stamps the
forwarder's digest on a `NULL` cursor, and a cursor under another digest
is handed over when a mirror digest change follows it, and refused
otherwise ("D6d as implemented").

**What this gives, honestly.** The forwarder takes no lock on `audit_event`,
`audit_chain_head` or a tenant row across network I/O, and its reads take no
row lock, so an audited write can wait for it at most one short,
`statement_timeout`-bounded statement, and only while a DDL lock on a table
it reads is queued. At most one replica forwards at a
time except briefly after a lease expires while the old holder is still
sending: the receiver may then see overlapping or repeated batches, so it
orders and de-duplicates by `sequence` (rules above). The order guarantee is
per connection and per lease holder, not global.

## Changing the sink (IR-053, OQ-TM-12, tasks section 3)

**D6d, the handover, is out of the build scope of D6a to D6c**, and is
built in D6d ("D6d as implemented"). Decided
(the user, 2026-12-04, relayed by the lead): **option (ii)** below, with
IR-053, OQ-TM-12 and tasks section 3 amended to it. D6b is safe
without it: it forwards only under one digest (above) and refuses and alerts
when the cursor was advanced under another.

The contract, as amended by the ruling, says: "The sink-changed record is the `instance_security_policy.change_sink` event (IR-059) written by the mirror's digest change", "the new sink's stream MUST start with that event", and "Only when the deployment supplies the previous sink's settings (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`) is the old sink drained, best-effort, so it may never receive that event" (IR-053).
Before the ruling it said a change "first emits a sink-changed event to the old sink, plus an audit event"; the options below answer that text.
The old sink's settings are gone at the restart that applies the change. Two options, written honestly:

**Option (i): keep the previous settings for one restart.**
- The deployment supplies the new settings and, for one restart, the
  previous ones in `SKYOAUTH_AUDIT_SINK_PREVIOUS_*`.
- The mode is decided on `cursor.config_digest`: `NULL` or equal to the
  forwarder's own digest is normal forwarding; equal to the digest of
  `PREVIOUS_*` is **drain** mode (forward to the old sink through the change
  event); any other value is refused with an alert.
- **Inference of this proposal:** the contract names "a sink-changed event to
  the old sink, plus an audit event"; reading both as the single chain event
  S8's mirror appends (sent to the old sink as its last frame) is an
  inference, not text.
- After the drain the cursor is reset for the new sink to the change event's
  predecessor (`acked_sequence = change.sequence - 1`, `acked_hash` its
  `prev_hash`, the new `config_digest`: the one decrease the monotonic
  trigger allows) and the new sink receives the stream from the change event
  on; the change event's `prev_hash` is its trusted anchor, and earlier
  history stays with the old sink (no full replay in D6; lead ruling,
  2026-12-03).
- **Three problems of the draft this option must solve.** (1) The change
  event is already committed when the drain starts, so a refused or
  abandoned drain cannot be recorded in that event's `outcome`: either the
  abandonment is declared **before** the drain (the deployment sets
  `SKYOAUTH_AUDIT_SINK_ABANDON_PREVIOUS` to the old digest when the mirror
  runs, and the change event's `outcome` says so), or a **separate later
  event** records it, with a new `AUDIT_ACTIONS` name. (2) The mirror's
  digest write is unconditional (O4 of the
  [mirror proposal](mirror-revision-rule.md)): by the time of the drain the
  policy row already holds the new digest, so the drain's digest check
  compares with `cursor.config_digest` and `PREVIOUS_*`, not the policy row,
  or it would refuse its own drain. (3) A change whose drain is refused
  **leaves no working sink** until someone sets `ABANDON_PREVIOUS`.
- `ABANDON_PREVIOUS` is a bypass for whoever controls the deployment
  configuration; that is no new power, since they already set the sink.

**Option (ii): amend IR-053, OQ-TM-12 and tasks section 3.** The sink-changed
record is the chain's change event, delivered as the **first** event of the
new sink's stream, plus a best-effort drain of the old sink through
`PREVIOUS_*` when the deployment supplies them, plus periodic **heartbeat
frames** (head sequence and hash) so that a receiver notices a sink that
stopped. This is a lead decision about contract text, not a narrowing of a
user ruling, and it needs no second configuration set or handover state in
the forwarder; the cost is that the old sink may not receive the notice.

**Transitions the handover must cover** (any option):
- *Sink removed* (D to none) and *parse failure* (D to `NULL`): the digest
  is `NULL`, nothing forwards, an alert is raised, and the cursor keeps its
  digest D, so events accumulate and the lag alert grows.
- *D to none to D*: the cursor still carries D, so forwarding resumes from
  `acked_sequence` with no gap and no handover.
- *D to none to E*: as D to E, with the cursor still under D: it needs the
  handover (option (i): `PREVIOUS_*` equal to D or `ABANDON_PREVIOUS` = D;
  option (ii): the change event starts the new stream).
- *First configuration* (none to D, cursor digest `NULL`): normal, from
  sequence 1, no handover.

Recommendation: option (ii), because it removes the self-contradictions of
(i), but the choice, and any amendment, is the user's through the lead.
**Ruled:** option (ii) (the user, 2026-12-04, relayed by the lead); the
amended text is in IR-053, OQ-TM-12 and tasks section 3. Not fixed by the
ruling, so D6d's choice: the heartbeat interval and frame form, how far
the best-effort drain goes and what records its failure, and the cursor
step that moves the cursor to the new digest ("D6d as implemented" settles
each).

**The same sink with other TLS material (lead decision, 2026-12-29,
#583).** A sink's identity is its endpoint (host and port) and effective
server name, as parsed; its digest (`SinkConfig::identity`, domain
`skyoauth.audit-sink.identity.v1`) is stored beside the cursor's
`config_digest` as `sink_identity`. A forwarder that finds the cursor under
another digest but its own identity, while the policy row holds its digest,
moves only the cursor's digest (no other holder's live lease), keeps the
position and drains nothing: the backlog goes out under the new material,
and the change event arrives in sequence. A replica still running the old
configuration cannot move it back, since the policy row no longer holds its
digest; one that restarts with the old files writes that digest again and
takes the cursor back to them, at its position. The digest, the validation
and the mirror's event are as for any change. A cursor with no stored identity is handed over as before, as is
one of another identity, whose skipped events a `warn` line counts
(`skipped`, after the cursor's `from`).

A new or emptied receiver at the same endpoint and server name gets only
what was not yet acknowledged; to give it the change event and all after
it as a new sink, deploy it under another endpoint or server name.

To renew the sink's CA or client certificate:

1. On every replica, replace the files the `SKYOAUTH_AUDIT_SINK_*`
   variables name, keeping the endpoint and server name, before any replica
   restarts. A CA file may hold the old and the new CA while the receiver
   moves over.
2. Restart the servers. A start mirrors the new digest, validates the
   configuration and forwards from the cursor, once the old lease is free.
3. `SKYOAUTH_AUDIT_SINK_PREVIOUS_*` is not needed.

To move to another sink when the certificates have also expired, renew
first, then move: restart with the renewed files at the old endpoint and
server name, let the forwarder catch up, then restart with the new sink (two
restarts).

## Failures, alerts and redaction

Every failed batch emits one structured `tracing` error
(`audit_sink.delivery_failed`: step kind, lag in events and seconds, no
endpoint, no event content) and updates a `SinkStatus` (`configured`,
`validated`, `last_ok_sequence`, `lag`, `consecutive_failures`). The "local
append-only record" of OQ-TM-12 and A19 is the database audit chain, which
stays authoritative (IR-055), plus a log line carrying the **head sequence and
head hash** at the first failure and periodically during an outage (every
60 s, pick), so an operator can compare it with the receiver. That is A19's
"local append-only record" (the lead's ruling, 2026-12-27): there is no
separate file.

**Redaction.** Errors are step kinds, never the underlying text: `resolve`,
`connect`, `handshake`, `certificate_untrusted`, `certificate_name`,
`certificate_expired`, `protocol`, `peer_alert`, `write`, `drain`,
`peer_silent`, `timeout`.
`rustls` error text is **never** printed (`NotValidForNameContext` prints
the certificate's names), and neither `Display` nor `Debug` of any D6 type
holds an endpoint, a name, a path or a key. A test connects to an acceptor
whose certificate carries a sentinel SAN, with a mismatched server name, and
asserts the sentinel is in no `Display`, `Debug` or captured log line.

## Test certificates (lead ruling, 2026-12-03)

A committed `openssl` script generates a CA, a server and a client leaf (and
the wrong-CA, wrong-name, expired and not-yet-valid variants the tests need).
Its PEM output is committed in one form: a JSON envelope holding the PEM,
in a test-only key file named by the `*.test-key.json` convention under
`tests/conformance/fixtures/` (`_tls/`), the convention whose anchor
(`tests/conformance/fixtures/**/*.test-key.json`) any future
secret-scanning allow-list must use ([conformance
layout](../testing/conformance-layout.md)); no raw PEM file is committed.
The validity windows: the CA and every good leaf from 2026-01-01T00:00:00Z
to 2126-01-01T00:00:00Z, the expired leaf from 2026-01-01T00:00:00Z to
2026-02-01T00:00:00Z, the not-yet-valid leaf from 2125-01-01T00:00:00Z to
2126-01-01T00:00:00Z. Tests fix the time at 2026-06-01T00:00:00Z through
`ClientConfig::time_provider` (and the test server's), so no result depends
on the day a test runs. The fixture set is shared with the operator remote
client (the operator remote client proposal, #238, "Tests"). No
`rcgen`.

## Slices, owners and order

1. **Fixtures and the TLS test acceptor (test session), first.** The
   `openssl` script, the PEM set in its JSON envelope (a `*.test-key.json`
   file under `tests/conformance/fixtures/_tls/`, the lead's ruling), and
   an in-process acceptor that records frames and can misbehave (close
   early, stall, drop mid-batch, never reply to `close_notify`). The
   operator remote client proposal (#238) shares the fixture set.
2. **D6a (coding, implemented): configuration, digest, validation.**
   `SinkConfig`, the digest, `validate` (with the `close_notify` exchange),
   step kinds and redaction, the `tokio-rustls` client use (so the manifest
   comment "No code uses it yet" and tasks section 13's TLS dependency note
   are updated in this PR). No table. Needs slice 1.
3. **D6b (coding, implemented): framing, `audit_sink_cursor` (migration
   `0012`), grants entries, the lease, the forwarding loop.** It forwards
   **nothing while the policy row's `audit_sink_config_digest` is not its
   own**, which S8's mirror (since implemented) writes at every start; its
   tests seed the digest by SQL. Unit
   tests for its own code; the conformance tests of crash and resend, two
   forwarders, digest mismatch and the receiver rules belong to the test
   session; the monotonic trigger's is
   `service/tests/schema_audit_sink_cursor_monotonic.rs`.
4. **D6c (coding, implemented): wiring into `serve()`**, after T10.1 PR 5
   (the server pool).
5. **D6d (coding, implemented): the sink-change handover, option (ii) of
   "Changing the sink" (the user, 2026-12-04).** It needs S8's mirror (the
   change event and the digest write), and is ordered after it.

### D6a as implemented

`service/src/audit_sink` (`config.rs`, `validate.rs`), not called by the
server yet. Where it settles what the text above leaves open (each a
**pick**):

- `SinkConfig::from_lookup` returns `Ok(None)` when no variable is set; it
  reads `SKYOAUTH_AUDIT_SINK_PREVIOUS_*` not at all (that set belongs to the
  handover; D6d reads it with `SinkConfig::previous_from_env`). It builds the `rustls` client
  configuration once, so a key of an unsupported kind or one that does not
  match the client certificate is a configuration error. The lookup
  returns OS strings (`std::env::var_os`): a file variable is a native
  path that need not be UTF-8, and an endpoint or server name that is not
  UTF-8 is invalid (`InvalidEndpoint`, `InvalidServerName`), never taken
  as unset, so it cannot silently select the endpoint's host as the
  server name or drop mutual TLS.
- Every certificate of the client certificate file is parsed with
  `rustls::server::ParsedCertificate` (webpki's certificate parser) before
  it is hashed: the TLS configuration checks only the leaf against the
  key, so a malformed intermediate is refused here
  (`InvalidCertificate`, naming the variable only).
- A DNS name or server name with a trailing dot is refused (one spelling
  per name in the digest); a U-label (non-ASCII) name and an IPv6 zone are
  refused; the port is decimal digits only. The endpoint's host may not be
  an unspecified address: `0.0.0.0`, `[::]` and the IPv4-mapped
  `[::ffff:0.0.0.0]` are refused (a sink cannot listen there).
- Each file must be a regular file (a symbolic link to one is followed)
  of at most 1 MiB: a FIFO would block the read, a device need not end.
- PEM: `rustls-pki-types` silently skips a section whose label it does not
  know, so D6a checks the labels first. In the certificate files (the CA
  file and the client certificate file), every line holding `-----BEGIN`
  must start a `CERTIFICATE` section: a private key, a `TRUSTED
  CERTIFICATE` or an `ENCRYPTED PRIVATE KEY` section is refused. The key
  file holds exactly one section, labelled `PRIVATE KEY` (PKCS#8), `EC
  PRIVATE KEY` (SEC 1) or `RSA PRIVATE KEY` (PKCS#1); any other label, an
  `ENCRYPTED PRIVATE KEY` or a `CERTIFICATE` among them, is refused. The
  key kinds the `aws-lc-rs` provider accepts are RSA of 2048 to 8192 bits,
  ECDSA on P-256, P-384 or P-521 and Ed25519; a key the provider cannot
  load is `InvalidClientKey` (ML-DSA keys load, below). A sink certificate with a P-521 key validates. Under
  the `ring` provider, before
  [the aws-lc-rs plan](aws-lc-rs-migration-plan.md)'s PR 1, RSA stopped at
  4096 bits and P-521 was refused for both; the widening is accepted (TLS
  is outside the signature algorithm policy). The fixture set holds P-521
  material (a client key and a sink certificate), with tests. The
  provider's loader also accepts ML-DSA-44, -65 and -87 keys; the sink does
  not restrict beyond the provider, and that is not pinned by a test.
- The digest's `endpoint` writes an IPv6 host in brackets
  (`[2001:db8::1]:6514`), and `server_name` writes an IP literal without
  them.
- `validate` has two deadlines of 10 s, as "Deadlines" says: resolve,
  connect and handshake together, then the `close_notify` exchange, so it
  can take about 20 s. D6c must keep it off the startup critical path (run
  it beside startup, not before the listener; done in D6c). Resolution is `getaddrinfo`
  on a `tokio` blocking-pool thread: when the deadline passes, the thread
  stays held until `getaddrinfo` returns. The resolved addresses are tried
  in order, one at a time. It returns the validation time (`SystemTime`)
  and logs nothing; the caller (D6c) raises the alert.
- The closing exchange runs in the order of "Reading and forwarding": our
  `close_notify` is flushed with the TCP connection still open for
  writing; the half-close follows only once the sink's `close_notify` has
  arrived, and the raw socket is then read to the FIN. A sink that waits
  for our FIN before it answers is `peer_silent`. Reads go through a
  stream that never crosses a TLS record boundary, so `rustls` (which
  drops whatever it buffered past a `close_notify`) never holds a byte
  after the sink's `close_notify`: such a byte, even one in the same
  segment, stays in the socket and fails the FIN check as `drain`.
- Step kinds: the twelve of "Redaction", `peer_silent` among them
  ("Reading and forwarding"). An early `close_notify` or data from the sink, data
  after our `close_notify`, a close without the sink's `close_notify`, any
  byte after the sink's `close_notify`, a reset, or no FIN in time after
  our half-close are `drain`; a
  not-yet-valid certificate is `certificate_expired`; an alert after the
  handshake (a refused client certificate in TLS 1.3) is `peer_alert`; a
  stall of our own `close_notify` (or of the half-close) is `timeout`, and
  an error while sending either is `write`.
- The tests use an acceptor of their own (`audit_sink::test_acceptor`, unit
  tests only), as the test session's acceptor (slice 1) is not on main;
  they read the committed fixture set at run time and fix both clocks at
  its `clock`. The `[::1]` endpoint test returns early on a host without
  IPv6 loopback.

**Known gaps, for D6b** (the forwarder reuses this connect and close code):

- The connection attempts are sequential, with no timeout per address: a
  blackholed first address (one that drops the SYN) uses up the whole
  10 s connect deadline, and the addresses after it are never tried. D6b
  must fix this (a per-address timeout, or attempts in parallel with a
  delay, as Happy Eyeballs does). Fixed in D6b: see "D6b as implemented",
  "Per-address connect budget".
- Detecting an early close (step 1 of the exchange) polls the read side
  once, without waiting, after the handshake: it sees only what has
  arrived by the end of the handshake. A `close_notify` or data arriving
  later, while ours is in flight, is the crossing of closes that "Reading
  and forwarding" describes and cannot rule out from the sender's side.
- An IPv4-mapped IPv6 endpoint (`[::ffff:192.0.2.1]:6514`) gives the
  default server name `::ffff:192.0.2.1`, an IPv6 address, which does not
  match an IPv4 subjectAltName `192.0.2.1`: such an endpoint needs
  `SKYOAUTH_AUDIT_SINK_SERVER_NAME`, or the IPv4 form.

### D6b as implemented

`service/src/audit_sink` (`frame.rs`, `cursor.rs`, `forward.rs`), migration
`0012_audit_sink_cursor.sql`, the grants file entry and
`persistence::registry::read_events_after`; a library with a test entry
point (`Forwarder::run_once`) and a loop (`Forwarder::run`), not called by
the server (D6c). Where it settles what the text above leaves open, or
departs from it (each a **pick**):

- **Message.** MSG is the envelope's canonical text with `hash` and
  `prev_hash` appended as its last two members, in that order, so the
  object is not itself in JCS member order: dropping the two members and
  re-canonicalizing gives the envelope back byte for byte, as "Wire
  format" asks of a receiver. TIMESTAMP is the envelope's own text (six
  fractional digits and `Z`, which RFC 5424's TIME-SECFRAC allows).
- **The hash sent** is the one `read_events_after` recomputes from the
  stored row with the chain's own envelope and hash code, as
  `verify_audit_chain` does; it is not read from the next event's
  `prev_hash`. No second chain is kept.
- **The 8 KiB limit** covers the whole frame, octet count and space
  included (stricter than RFC 5425's message size). An unencodable row
  (`ChainBreak::Unencodable`: a non-canonical actor or a hash column that
  is not 32 bytes included) and a frame over the limit both stall: the
  events before it in the batch are sent first, then every cycle stalls
  before it, and `audit_sink.stalled` names its `sequence` and the reason
  (`unencodable` or `frame_too_large`) at the first cycle and every 60 s.
- **The table** adds, beyond the DDL above: `lease_owner <> ''`, a check
  that a lease has an owner and an expiry or neither
  (`audit_sink_cursor_lease_check`, so a lease with no expiry cannot hold
  forever), and the `0007` range checks on `lease_expires_at` and
  `updated_at` (the migrations convention that every `timestamptz` column
  has one, which `schema_registry_shape.rs` checks). The delete and
  truncate guards use the `0006` functions `skyoauth_reject_delete()` and
  `skyoauth_reject_truncate()`, since the row is updated.
- **The monotonic trigger** checks only an update that changes
  `acked_sequence`; a lease acquire, renewal or release reads no table. A
  missing head row refuses the change. The head bound applies to a
  decrease too. The decrease rule (refused while `config_digest` is not
  distinct from its old value) is correct as written, per review; the
  case of a decrease with the digest `NULL` before and after is in the
  test session's conformance test of the trigger,
  `service/tests/schema_audit_sink_cursor_monotonic.rs`.
- **The advance** adds `(config_digest IS NULL OR config_digest = $own)` to
  the `WHERE` of "Advance" above, as the acquire has it, so a cursor
  re-keyed under another digest between the acquire and the advance is not
  overwritten. The acquire returns `acked_sequence` and `acked_hash` and,
  in the same statement (one snapshot with the digest check, no row
  lock), the chain head's `sequence` and `head_hash`: the cycle's bound
  (review of #254; D6d needs the bound too). It sets no `updated_at` (as
  written above). When it returns no row, the same
  transaction reads the cursor's and the policy row's digests to tell the
  cases apart: no policy row or a `NULL` digest (`NotMirrored`: a warning,
  not a failure; the steady state before S8, and since S8 only after
  another start cleared the digest), a different policy digest
  (`DigestMismatch`), a cursor advanced under another digest
  (`SinkChanged`), or a lease held by a matching replica (`Busy`).
- **Transactions.** Each of the three is `READ COMMITTED` with
  `statement_timeout` and `lock_timeout` of 5 s and an
  `idle_in_transaction_session_timeout` of 10 s, set with `set_config(...,
  true)`. The read step is a transaction too (for its timeouts), with a
  plain read of the batch, `sequence > acked AND sequence <= bound`, no
  row lock: an event appended after the acquire waits for the next cycle,
  and the lag is measured against the same bound.
- **Deferred to D6c:** bound each row's size in SQL (`octet_length` of the
  variable columns) before fetching up to 500 rows, so an oversized row
  stalls without being fetched whole; today the 8 KiB frame check runs
  after the fetch. Done in D6c ("D6c as implemented", "Row size in
  SQL").
- **Deadlines.** The 60 s covers the whole cycle, from before the acquire
  to the advance; each network step gets the smaller of its own deadline
  and what remains. A timeout fails the cycle with `timeout` and drops the
  connection.
- **Watching the read side** is D6a's non-blocking one-read poll, before
  each frame is written and again (as `validate`'s step 1) before our
  `close_notify`. It reads through `validate`'s record-bounded stream
  (`RecordStream`), so it never makes `rustls` buffer past a record; the
  connection, the `close_notify` exchange and its order are `validate`'s
  code, reused, not a second mechanism. Anything the sink sends between
  the last poll and our `close_notify` is the crossing of closes the known
  gap above describes; the exchange still catches data or a `close_notify`
  that arrives before the sink's answer (`drain`).
- **Per-address connect budget** (the first known gap above, fixed here
  for `validate` and the forwarder, which share `connect`). The resolved
  addresses are still tried in order, one at a time, but each attempt has
  a budget: what remains of the connect deadline divided by the number of
  addresses not yet tried, this one included. The last address gets all
  that remains; an address over its budget counts as failed and the next
  is tried. No floor: with the few addresses a lookup returns, each share
  stays seconds long, and the shares always add up to the deadline (the
  simplest rule that leaves time for every address; no Happy Eyeballs).
  Its test feeds `connect_first` a connector that never completes for one
  address, so it needs no unroutable network.
- **`SinkStatus`** has `configured`, `config_error` (added in D6c: the
  configuration error, naming the variable, when the variables are set
  but do not parse; `None` otherwise), `validated`, `last_ok_sequence` (the
  cursor's `acked_sequence` as last seen, also when another replica
  advanced it), `lag_events` and `lag_seconds` (the text's `lag`, in events
  and in seconds as `delivery_failed` reports it: the head minus the cursor,
  and the age of the oldest unconfirmed event, as of the last read; after a
  batch that leaves events, the seconds stay the read's until the next
  read) and `consecutive_failures`. A failed batch, a stall, a digest
  mismatch, a changed sink and a store failure count as failures; a
  confirmed batch or nothing to send resets the count; `NotMirrored`,
  `Busy` and a lost lease leave it. The forwarder publishes it on a
  `tokio::sync::watch` channel. `validated` is reported as given: whether a
  forwarder runs for a sink that failed validation is D6c's choice (it
  does not: "D6c as implemented").
- **Alerts** are `tracing` events with an `alert` field:
  `audit_sink.delivery_failed` (every failed batch, with the step, the lag
  and the failure count), `audit_sink.outage_head` (the head's sequence and
  hash, as the cycle's acquire saw them, at an outage's first failed batch
  and every 60 s during it),
  `audit_sink.cursor_link_mismatch` (each batch whose first `prev_hash` is
  not the cursor's `acked_hash`; forwarding goes on),
  `audit_sink.stalled`, `audit_sink.digest_mismatch`,
  `audit_sink.sink_changed`, `audit_sink.not_mirrored` (each at the first
  cycle of the condition and every 60 s while it lasts),
  `audit_sink.lease_lost`, `audit_sink.store_failed` (the SQLSTATE
  only) and `audit_sink.release_timeout` (below). None carries an
  endpoint, a name or event content.
- **Backoff.** After the `n`th failure in a row: 1 s doubled `n - 1`
  times, capped at 60 s, then a uniform draw between half of it and all of
  it from `getrandom`, never below 1 s. Only a failed batch and a store
  failure back off; a cycle that leaves events to send is followed at once,
  and any other waits the 2 s poll. A timeout of the whole cycle logs no
  `outage_head` (the head is not known to the timed-out step).
- **Lease owner**: 16 bytes of `getrandom` in hex, one per `Forwarder`. At
  shutdown `run` drops a cycle in progress (an unconfirmed batch is sent
  again; one whose cursor advance already committed is not) and
  releases the lease within 10 s, the pool's connection included (review
  of #254); past that it logs `audit_sink.release_timeout` and returns, and
  the lease expires on its own (120 s).
- **Unit test hygiene** (review of #254): the database tests drop their
  database and their `_fwd` role with one statement each (`DROP DATABASE`
  cannot run in a multi-statement query's implicit transaction; since D6c,
  the role only when the test created one); a failed
  drop panics in `Db::drop` and is printed to standard error from `Drop`,
  which also runs while a failed test unwinds, where a panic would abort.
  The log assertions use one global `tracing` subscriber with a dynamic
  filter that captures per thread (`audit_sink::test_logs`): a scoped
  subscriber lost its events when a parallel test thread cached a
  callsite's interest as never.
- **Code outside the new files.** D6a's `validate.rs` exports its connect,
  close and read helpers and `RecordStream` to the module (`pub(super)`),
  and its `connect_first` takes the connect deadline and a connector (the
  budget above); no other change. Its test acceptor records the data a
  client sends and gained `Acceptors`, several connections in turn, each
  in a task of its own, holding a stalled, silent or half-open connection
  for 2 s instead of 60. `persistence::registry` gained the crate-private
  `read_events_after` and `AuditEvent::rfc3339_timestamp`; the forwarder's
  database unit tests append their events through
  `registry::test_support::append_audit_event` (listed in
  `service/tests/ungated_writes_private.rs`).

### D6c as implemented

`service/src/main.rs` (`serve()`), `service/src/audit_sink/task.rs`
(`SinkTask`), the forwarder's validation loop
(`Forwarder::validate_then_run`) and, carried over from the review of
D6b, the row size bound in SQL
(`persistence::registry::first_oversized_event`). Where it settles what
the text above leaves open, or departs from it (each a **pick** unless
marked as the lead's):

- **Where in `serve()`.** After the start checks pass and the runtime
  pool is kept (`RuntimePool::into_pool`), `serve()` reads
  `SinkConfig::from_env()`. `None`: one warning-level alert,
  `audit_sink.not_configured` (`no audit sink is configured
  (SKYOAUTH_AUDIT_SINK_ENDPOINT is not set); audit events are not
  forwarded`; an INFO line until 2026-12-27) and nothing else changes. An error never stops the
  service ("Parsing never stops the service"; IR-053; A19; the lead's
  ruling, open question 5): `serve()` spawns `SinkTask::config_error`
  instead of a forwarder and serves as usual. That task forwards nothing
  (no forwarder, no connection, no database statement), reports the
  error in its `SinkStatus` (`config_error`, the error naming the
  variable; `configured` false) and raises `audit_sink.config_invalid`
  (error, with the error's text and a `variable` field, which name the
  variable and never a value) once at start and then every 60 seconds,
  the forwarder's cadence for a standing condition, until the stop
  signal, which ends it at once. It does not read the environment again:
  it cannot change while the process runs, so there is nothing to retry
  until a restart with a corrected configuration. A configuration: a
  `SinkTask` is spawned on a clone of the runtime pool's handle (one
  pool, its connections shared with the server) **before** the listener
  binds, and returns at once: the listener never waits for a validation.
- **One stop signal.** The server's signal future is wrapped so that it
  also completes a `oneshot`; the task's shutdown future waits on its
  receiver, which also completes when the sender is dropped (the listener
  failed to bind, or ended without a signal), so the task never outlives
  the listener. After the listener returns, `serve()` waits for the task,
  at most `SinkTask::STOP_BOUND` (15 s: the forwarder's release takes at
  most 10 s, a validation in progress is dropped at once), then closes
  the pool, so the release has its connection. Past the bound the task is
  aborted with `audit_sink.stop_timeout` and the lease expires on its own
  (120 s). A task that panicked logs `audit_sink.task_failed`.
- **Validation failure policy (the lead's ruling, not the user's):** a
  configured sink that fails validation does **not** fail the start. The
  task raises `audit_sink.validate_failed` (error: the redacted step kind
  and the failure count) at every failed attempt, forwards nothing (no
  lease is taken), counts the failure in `SinkStatus.consecutive_failures`
  and tries again after the forwarder's backoff (1 s doubled per failure
  up to 60 s, jittered as "Backoff" above). At the cap each pause is 30 to
  60 s and a validation takes up to its connect and close deadlines on
  top, so one to two lines a minute.
  A pass sets `SinkStatus.validated`, resets the failure count (so the
  first forwarding failure backs off from 1 s), logs `audit sink
  validated; forwarding` at INFO and runs `Forwarder::run`. The
  validation uses the forwarder's own TLS client and its connect and close
  deadlines (10 s each, as `validate()`). Since S8 its time
  (`SystemTime`) is recorded in the policy row's `audit_sink_validated_at`
  before the forwarding starts (see "S8: the digest and the validation
  time").
- **No periodic re-validation** in D6c: once validated, the sink is not
  validated again until the next start; a sink whose certificate later
  expires or changes fails its batches (`delivery_failed`, with the step)
  instead. A candidate for a later slice: re-validate after a run of
  failed batches, or on a timer.
- **`SinkStatus`** stays on the forwarder's `watch` channel
  (`SinkTask::status()`) and in the alerts; it is **not** wired into
  `/healthz` readiness, since the server has no application state yet. The
  slice that adds application state must reflect it there (tasks section
  3: "observed sink health is a metric and health signal").
- **The digest write stays S8.** The task forwards nothing until the
  policy row holds `audit_sink_config_digest`, as in D6b
  (`audit_sink.not_mirrored` once a minute until then); D6c's tests seeded
  the digest by SQL. Since S8 the server's start writes it before the task
  is spawned, and the tests use that write. D6d (the handover) was out
  of scope; it is "D6d as implemented".
- **The random source.** `SinkTask::spawn` fails only when the lease owner
  cannot be drawn (`ForwarderInitError`); `serve()` then logs
  `audit_sink.init_failed` and serves without a forwarder, as for a
  validation failure (a sink problem never stops the service).
- **Row size in SQL** (deferred from D6b). Before the read, one statement
  sums `octet_length` of the row's text and hash columns (`id`,
  `tenant_id`, `prev_hash`, `actor`, `action`, `object_id`, `outcome`)
  for the rows of the batch (the same `sequence` range and `LIMIT`), and
  returns the first whose sum exceeds the 8 KiB frame limit;
  `octet_length` reads a stored value's size without fetching or
  decompressing it. The read then fetches only the rows before it, and the
  cycle stalls before it as `frame_too_large`, as before. Every one of
  those bytes appears at least once in the frame (hex doubles the hash),
  so the bound never refuses a row whose frame would fit; a row under it
  whose frame is still too large (escaped control characters grow six
  times) is fetched and stalls at the frame check, as in D6b. A batch is
  so at most 500 rows of about 8 KiB of content each. A `prev_hash` that
  is not 32 bytes but large enough to cross the bound stalls as
  `frame_too_large`, not `unencodable` (both stall; only the reason
  differs). With the oversized row first, the lag in seconds reads 0, as
  for an unencodable first row (no event was read).
- **Carry-overs from the review of #254 and #255.** `Forwarder::release`
  is private (only `run` calls it, within its bound); the test database's
  `DROP ROLE` runs only for a role the test created (a login that may
  create databases but not roles runs the others); a test kills the
  mutant that reads past the acquire's bound (the head is rewound below a
  committed event, its guard trigger disabled by the owner for the
  rewind); the validation's redaction test captures every `tracing`
  target, and the capture subscriber is installed with `try_init`, which
  also routes `log` records into it. The M9 case of the start checks (a
  session that moves during checks that then pass) has a test now,
  `a_session_that_moves_during_checks_that_then_pass_is_refused_as_moved`
  in `service/tests/serve_start.rs` (a second schema migrated and granted
  under another name, renamed after the login while the schema check
  waits); see [runtime-role-split.md](runtime-role-split.md). The role
  check's refusal of a `session_replication_role` setting other than
  `origin` (in the session or stored) now names the value found and the
  `origin` requirement and no longer says it "turns off the foreign keys",
  which is false for `local` (as #255 did for the start's moved-session
  refusal).
- **Tests.** Binary-level, `service/tests/serve_audit_sink.rs`, with a
  minimal clean TLS receiver of its own built on `tokio-rustls` (the
  library's misbehaving acceptor is a unit-test module; the receiver
  reads the same committed fixtures, with the real clock, at which every
  good certificate is valid): events forwarded and the server serving, the
  lease released at SIGTERM; a sink whose certificate the CA file does not
  sign (`certificate_untrusted`, retried, nothing forwarded although the
  digest is seeded, the server serving, SIGTERM at once); a sink that never
  answers the handshake (the listener binds within seconds, before the
  10-second validation fails as `timeout`; SIGTERM during the next
  validation stops the server at once); a partial or invalid
  configuration (the server listens and serves `/healthz`,
  `audit_sink.config_invalid` names the variable and prints no value,
  nothing is forwarded to a reachable sink and no lease is taken, and
  SIGTERM stops it at once, exit 0); no sink variable (one INFO line).
  Unit tests of the configuration error task, in `task.rs`: the status,
  the alert at start and at each repeat (shortened) with no busy loop,
  the stop, the 60-second default and the variable each error names.
  Unit tests of the task, in `forward.rs`, through
  `SinkTask::start`, the function `SinkTask::spawn` calls: a validation
  that fails and then passes (the status, the alert, nothing acquired
  during the backoff, then forwarding and the release), a stop during a
  validation, and the bound's abort.
- **Residual.** A validation's DNS lookup runs on a `tokio` blocking-pool
  thread (D6a); dropping the task at shutdown leaves that thread to finish
  its `getaddrinfo`, and the runtime waits for it as the process exits.

**Item for the user, decided** (the user, 2026-12-04, relayed by the
lead: the sink posture stays as is; open question 4): whether a
configured sink that fails validation should fail the start
instead of alerting and retrying. The lead's default, implemented here, is
to alert and retry, so a sink outage never blocks a restart (IR-053;
A19); the alternative would stop a deployment whose sink is down from
starting at all.

### S8: the digest and the validation time

S8's writer (`service/src/persistence/registry/mirror.rs`;
[mirror-revision-rule.md](mirror-revision-rule.md), "S8 implemented")
writes both sink columns of the policy row. The write has two steps,
because the validation runs in the background beside the listener (D6c)
and the startup transaction does not wait for it.

1. **At start, the mirror** (`mirror::sync`, in `serve()` after the start
   checks and the listener's bind, before the task is spawned and before
   the listener serves)
   writes the digest of the configuration `serve()` read, or `NULL` for
   no sink or one that cannot be built. A changed digest goes in with
   `audit_sink_validated_at` `NULL`, in the same UPDATE. An unchanged
   digest keeps its time. The mirror never writes a time. `serve()` tells
   the task whether this start's mirror created the row or changed the
   digest (`MirroredDigest`).
2. **After the validation, the forwarder** records the result with
   `mirror::record_validation`, its own short transaction on the runtime
   pool. It locks the policy row `FOR NO KEY UPDATE`, makes one
   compare-and-set UPDATE, and appends one
   `instance_security_policy.change_sink` event when it wrote (since D6d
   with outcome `validated` or `validation_cleared`, not the mirror's
   `success`). Its
   timeouts are the forwarder's statement timeout, and a stop signal
   drops it.
   - **A pass** writes the validation time only
     `WHERE audit_sink_config_digest = <the validated digest> AND
     audit_sink_validated_at IS NULL`. An unchanged digest that already
     holds a time is not refreshed (O4). The write is logged at INFO, and
     then the forwarding starts.
   - **A failure** clears the time only
     `WHERE audit_sink_config_digest = <the digest> AND
     audit_sink_validated_at IS NOT NULL`. A sink "present but failed
     validation" then reads as not configured (IR-053). The clear is
     logged as WARN `audit_sink.validation_cleared`. Only the first
     failure of a run is recorded (and written again while its write
     fails, as below), and only when the start left the digest
     unchanged; a changed digest went in without a time. The validation
     retries go on as in D6c.
   - **The compare on the digest** stops one replica from writing its
     result over another's configuration. When a second start has
     changed the digest meanwhile, the result names a digest the row no
     longer holds, and nothing is written. That replica then raises
     `audit_sink.digest_mismatch` at its next cycle, as in D6b, or
     `audit_sink.not_mirrored` when that start mirrored no sink (the row
     holds no digest).
   - A failed record is `audit_sink.store_failed` (step
     `record_validation`). It stops nothing: a pass still forwards,
     because the lease checks the digest, not the time. The forwarder
     keeps the result and writes it again after its backoff (for that
     many failed writes in a row), between the validations or the
     forwarding cycles that follow, until a write ends: written, already
     so, or another digest (or none) in the row. A later result replaces
     a kept one; a stop signal drops it.

### D6d as implemented

`service/src/audit_sink/forward/handover.rs` (new), the handover
statements of `cursor.rs`, the heartbeat in `forward.rs` and `frame.rs`,
`SKYOAUTH_AUDIT_SINK_PREVIOUS_*` in `config.rs`, `task.rs` and `serve()`,
and the outcomes of `mirror::record_validation`. No migration, no new
dependency, `Cargo.lock` unchanged. Where it settles what the ruling left
open (each a **pick** unless marked as the lead's):

- **The sink-changed record, told apart (pick).** Before D6d the mirror's
  digest change and `record_validation` appended
  `instance_security_policy.change_sink` events with the same fields
  (outcome `success`). `record_validation`'s now read `validated` (a pass
  wrote the time) and `validation_cleared` (a failure cleared it); the
  mirror's keep `success`. The sink-changed record of IR-053 is so a
  `change_sink` event with no tenant, `object_id` the policy row's
  `instance_id` and outcome `success`. Nothing pins the outcome of a
  `change_sink` event to `success` beyond the mirror's own: there is no
  outcome catalogue (the column's `CHECK` only refuses an empty text, and
  `success_widening` and `success_single_actor` are other outcomes in
  use), the A48 and A65 scenarios check `success` only for the mirror's
  events and never call `record_validation`, and
  `service/tests/policy_mirror.rs`, which checked `success` for the
  validation events, now checks the new outcomes. **Pre-beta caveat:**
  validation events written before D6d read `success`, so a handover over
  a chain written before this change can anchor at such a validation
  event when one lies after the cursor and before the mirror's change. That
  anchor is earlier than the real change, so the new sink receives more
  events, never fewer, and its stream does not start with the real
  sink-changed record. No production chain exists yet.
- **The anchor: the earliest mirror change after the cursor (the lead's
  pick).** The handover anchors the new stream at the earliest
  `change_sink` event with outcome `success` on the row whose `sequence`
  is above the cursor's `acked_sequence`, found through the `0002` partial
  index `audit_event_instance_action_object_id_sequence_idx`. Our reading
  of IR-053 ("the new sink's stream MUST start with that event", "the
  events before it are not sent to the new sink"): with one change after
  the cursor (D to E) it is that change. With several, the text names "the
  sink-changed record ... written by the mirror's digest change" and does
  not say which one. D to E, where E acknowledged nothing, to F, and D to
  none to E (the change to no sink is a mirror `change_sink` too) have two.
  The earliest still starts the stream with a sink-changed record and drops
  no event from that change on that no sink received (those between the
  cursor and it go only to a drained previous sink); the latest would also
  drop the events between the two changes, which neither D nor E received. The contract does not
  force the latest. No `change_sink` with outcome `success` after the
  cursor: the handover is refused as in D6b (`audit_sink.sink_changed`, no
  lease taken; fail closed).
- **The cursor step (pick).** When the acquire finds the cursor under a
  digest (not `NULL`) other than its own while the policy row holds its
  own (D6b's refusal), the forwarder runs the handover's acquire: one
  `UPDATE` that takes the lease, respecting another holder's live lease,
  only when an anchor follows the cursor, and returns the cursor (position,
  hash, old digest) and the anchor (`sequence`, `prev_hash`). It moves no
  position. Then the drain (below), then the **reset**, a compare and set:
  `acked_sequence = anchor.sequence - 1`, `acked_hash = anchor.prev_hash`
  (`NULL` exactly when the anchor is event 1), `config_digest` its own,
  the lease renewed, `WHERE` the lease is its own and live, the cursor's
  position and digest are the ones the acquire returned, and the policy
  row holds its own digest. The anchor lies above the cursor, so the reset
  never moves the cursor back (the decrease the monotonic trigger allows
  with a digest change is not used) and never past the head. A reset that
  matches nothing (the lease lost, the cursor or either digest moved)
  raises `audit_sink.lease_lost`; the next cycle sees. A handover is
  logged at INFO (the anchor, the old position and the drain's result),
  writes no audit event, adds no action to `AUDIT_ACTIONS`, and the next
  cycle starts at once.
- **Races.** A second digest change between the acquire and the reset:
  the reset's policy predicate matches nothing. Two replicas of the new
  sink: one takes the lease; the other finds it live (busy), and after the
  reset the cursor is under its digest and it is an ordinary replica. A
  replica of the old sink: its acquire finds the policy row's digest not
  its own (`audit_sink.digest_mismatch`). An old forwarder that still holds
  a live lease delays the handover until it releases it or it expires
  (120 s). D to E to D before E's forwarder handed over: the cursor is
  still under D, so D forwards on with no handover and nothing is lost.
  After E handed over, D's stream starts at the change back to D, and the
  events between D's cursor and the change to E reach no sink (unless E's
  handover drained them to D).
- **The first acquire stamps the digest (pick).** The acquire now sets
  `config_digest = coalesce(config_digest, <own>)`, so a sink that took
  the lease and acknowledged nothing before it changed is a sink change
  too, handed over (from the change on; the events before it go to the
  old sink only through the drain). A first configuration (cursor `NULL`)
  still forwards from event 1 with no handover, and so does the next sink
  after one whose forwarder never took the lease (it never validated).
  Before D6d only the first advance wrote the digest (the `0012`
  migration's comments were corrected in place with #583, before the first
  tagged release). One forwarder test changed:
  `an_unconfirmed_batch_leaves_the_cursor_and_is_sent_again` asserted a
  `NULL` digest after failed batches and now asserts the stamped one.
- **The previous sink.** `SinkConfig::previous_from_env` reads the five
  `SKYOAUTH_AUDIT_SINK_PREVIOUS_*` variables (endpoint, CA file, server
  name, client certificate and key files) with the rules, file reading
  and redaction of the current set; its error, `PreviousConfigError`,
  names the previous variable and never a value. `serve()` reads it only
  when a current sink is configured. A partial or invalid previous set
  raises `audit_sink.previous_config_invalid` (error, once at start, with
  a `variable` field) and is not drained; the handover and the server go
  on.
- **The drain (pick).** Only when the previous set's digest is the
  cursor's: before the reset, the events after the cursor through the
  anchor go to the previous sink, in the forwarder's batches, each on its
  own connection and confirmed as a batch is. It is best effort and
  bounded: 30 seconds (`drain_total`) and the cycle's 60 seconds, so the
  reset follows within the 120-second lease. It never writes the cursor.
  It ends at the first failure (a delivery step, a read, or the bound as
  `timeout`) or at an event it cannot frame (the events before it are
  sent; step `stalled`, with the event's `sequence` and the reason): one
  `audit_sink.previous_drain_failed` (error: the step, `through`, the last
  sequence the previous sink confirmed, the anchor; no endpoint, name or
  event content), and the reset happens all the same. A handover cycle
  that fails after its drain (the reset) drains again in the next: at
  least once. No previous set: nothing is drained. A previous set whose
  digest is not the cursor's: nothing is drained, and the handover line is
  a WARN with `drain="other_digest"`, always. It is otherwise a WARN when
  events are skipped (`skipped`, their count; #583) and no drain completed
  through the anchor, even if the previous sink confirmed all of them.
  `skipped` counts every event the new sink does not get, those a partial
  drain delivered included; the drain-failure line's `through` is the last
  the previous sink confirmed.
- **Heartbeats (pick).** The lease holder sends one heartbeat frame every
  60 seconds, the first a full interval after `Forwarder::run` starts: the
  RFC 5424 message `<110>1 TIMESTAMP - skyoauth - heartbeat -` and MSG the
  canonical JSON `{"head_hash":...,"head_sequence":N}` of the chain head
  its acquire saw (`head_hash` lowercase hex, `null` at sequence 0;
  TIMESTAMP as an event frame's, `-` for a clock outside the years 0000 to
  9999). It goes after the batch's frames on the same connection, or alone
  when no event is sent (caught up, or stalled at the first event). One
  that is not confirmed is a failed delivery (`audit_sink.delivery_failed`,
  the outage head, the backoff) and is due again at the next cycle. It
  never moves the cursor, and `Cycle::Forwarded.events` counts events
  only. A batch with a heartbeat can pass the 1 MiB batch bound by that
  frame (under 200 bytes). A receiver that keeps MSGID `audit` frames only
  is unaffected.
- **Tests.** Unit tests in `handover.rs` against a database and the
  in-process acceptor: the anchor chosen over validation events before and
  after it; D to E (never acknowledged) to F; D to none to E; D to E to D
  before and after E forwarded; a sink that acknowledged nothing; no anchor
  (a mirror change at the cursor, validation events and another object's
  `change_sink` after it) refused with no lease; the handover acquire and
  reset guards (a live lease, an expired one, another owner, a replica,
  the old digest, the policy digest, the position); the drain in batches
  through the anchor with no cursor write, its failure alert (redacted),
  its bound (30 s and the cycle's deadline), a stall that ends the drain
  but not the handover, and no drain without a previous sink or with
  another digest. In `forward.rs`: the heartbeat after the frames, alone,
  not at start, failed and sent again. In `frame.rs`: the heartbeat frame.
  In `config.rs`: the previous set's rules and its errors' redaction.
  Binary-level, `service/tests/serve_audit_sink.rs`: D to E without the
  previous set, with it (D drained through the change), and with a
  partial one (the alert, no drain, the handover).

### Issuance records with their seal events

Since M2 WP19 part 5c ([the issuance log](issuance-log.md), "Delivery and
tamper detection"), a batch holds, before each `issuance_record.seal` event,
the `issuance` messages of the records it sealed. They count toward the 500
messages and 1 MiB of a batch, and a group is never split, so a batch with
nothing yet takes one whole. The transaction that advances the cursor also
marks those records delivered, and so does each confirmed batch of a
handover's drain, with no cursor write; the drain stops (`lease_lost`) once
the lease is lost or the policy row holds another digest. A receiver that keeps MSGID `audit`
frames only keeps the chain, without the records.

## Reconciliation

Wording and text that D6 changes or contradicts, to be updated with the
slice that makes them stale:

- tasks section 3, "Instance security policy": "sink-changed event to the
  old sink" (change handover, above; amended to option (ii), 2026-12-04); "observed sink health is a metric and
  health signal" (`SinkStatus` is that signal; D6c keeps it on its channel
  and in the alerts, not in `/healthz`: the slice that adds application
  state must expose it); "Still open: the sink TLS
  trust settings and alert routing" (trust is the operator's CA file; alert
  routing stays open: amended in D6a).
- threat-model lines 1406 to 1408: the same "still open" sentence (amended
  in D6a).
- ADR-002 item 4 (the sink requirement and "sink delivery failures", the
  lines about the sink in its item 4 and the audit of emergency disable): the
  same sink wording, unchanged by D6a and D6b; D6 adds no contradiction, but
  the "sink-changed event to the old sink" sentence follows the ruling above
  (amended, 2026-12-04).
- tasks section 13, "TLS dependency", and the comment on `tokio-rustls` in
  `service/Cargo.toml` ("no code uses it", "wired at S7"): D6a uses it as a
  client (amended in D6a); tasks section 13, "D6 audit sink": "D6c wires
  the forwarder into `serve()`" (amended in D6c).
- This proposal's "Parsing never stops the service": D6c first refused the
  start on a configuration error; resolved by open question 5, D6c now
  follows the text as written.
- [runtime-role-split.md](runtime-role-split.md) section 4 and the migrations
  README: the new table, its grants and its triggers.
- [mirror-revision-rule.md](mirror-revision-rule.md) lines 306 to 307, "the
  sink-changed record ... is outside this proposal": it is in D6d (ruled,
  option (ii); that note now says so),
  ordered with S8's mirror; O4 (the validation time and the unconditional
  digest write) and section 3 (the mirror writes the differing columns at
  startup) interact with the drain (option (i), problem 2): the policy row
  holds the new digest before any old-sink drain.
- A19's "local append-only record" (the chain plus the log line).
- D6d: migration `0012`'s comments said `config_digest` is `NULL` until the
  first advance; since D6d the first acquire writes it. The comments were
  corrected in place with #583, before the first tagged release.
- D6d: [mirror-revision-rule.md](mirror-revision-rule.md) section 6 and
  the README said `change_sink` does not tell a set, a clear or a
  validation apart; `record_validation`'s events now have outcomes of
  their own (amended in D6d).

## Open questions

1. **Sink change, option (i) or (ii)** (above). **Decided** (the user,
   2026-12-04, relayed by the lead): option (ii), with IR-053, OQ-TM-12
   and tasks section 3 amended.
2. **A19's wording** of the local record, or a file if one is wanted.
   **Decided** (the lead, 2026-12-27): the local record is the database audit
   chain plus the head sequence and head hash log line; there is no separate
   file.
3. **Mutual TLS** is included as optional (both or neither); drop it if the
   user wants the smallest surface.
4. **An unvalidated sink at start.** **Decided** (the user, 2026-12-04,
   relayed by the lead): the sink posture stays as is; D6c alerts and
   retries, and an unvalidated sink does not fail the start ("D6c as
   implemented").
5. **A configuration error at start** (resolved, the lead's ruling: the
   spec wins). The spec as written applies: "Parsing never stops the
   service", and IR-053 and A19 say a missing or failed sink never blocks
   emergency disable or standby promotion, which a refused start would
   until the configuration is fixed. D6c no longer refuses the start: the
   server serves, raises `audit_sink.config_invalid` naming the variable
   at start and every 60 seconds, forwards nothing and reports the error
   in `SinkStatus` ("D6c as implemented"). Failing the start on a bad
   configuration remains an option for the user to take up, not chosen
   here; the user kept the sink posture as is (2026-12-04, question 4).
6. **The outage head clock across other conditions** (found in review of
   the retry tests, not ruled). A cycle that is not `Failed` clears the
   outage record, and the Store, Stalled and DigestMismatch results are
   not `Failed` in the cycle, although `SinkStatus` counts them as
   failures. A store error during a delivery outage therefore restarts the
   head's 60 second clock, so the head is logged again at the next failed
   batch. Neither the behaviour nor its test is written down elsewhere;
   the lead decides whether it is intended or a bug to fix.
