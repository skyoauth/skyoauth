# Proposal: the D6 audit sink forwarder (syslog over TLS)

Status: proposal, revised after review (#237), for the lead's confirmation
before code. Written for the M1a gate's "append-only external audit sink"
(tasks section 13, D6, ruled by the user, 2026-11-27, relayed by the lead).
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
  (IR-053; OQ-TM-12; tasks section 3).
- Delivery failures raise an alert and a local append-only record (OQ-TM-12).
  A missing or failed sink never blocks emergency disable or standby
  promotion (IR-053; A19).
- The trust store is the operator's CA file only: no system roots, no
  `webpki-roots`, no `rustls-pemfile`. Test certificates are committed
  test-only PEM fixtures (rulings of the lead, 2026-12-03; open question 1).

Not in this proposal: writing `audit_sink_config_digest` and
`audit_sink_validated_at` (the mirror, S8, O4 of
[mirror-revision-rule.md](mirror-revision-rule.md)), refusing key enrollment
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
`ring` provider and the `tls12` feature that #231 enabled.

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
logged, hashed or digested, and held in a zeroizing buffer.

**Parsing never stops the service.** A configuration or validation error
leaves the sink "not configured" with an alert; the service still starts, so
emergency disable and standby promotion are never refused (IR-053; A19).

**Digest, split from validation (pick).** `SinkConfig::digest()` is pure
(no network): SHA-256 over `skyoauth.audit-sink.v1` + 0x00 + the JCS JSON
of `{endpoint, server_name, ca_sha256, client_cert_sha256}`, with the host
lower-cased and an IPv6 literal in canonical text, `server_name` the
effective name, `ca_sha256` the sorted, de-duplicated SHA-256 hex of each CA
certificate's DER, and `client_cert_sha256` the hex list of the client chain
in file order, or `null`. Files' paths and the key are not in it, a rotated
CA or client certificate changes it. For a configuration that does not
parse the digest is `NULL` (not configured), which S8's mirror writes as
`NULL` digest and `NULL` `audit_sink_validated_at`.

**Validation** (`validate(&SinkConfig)`): one total deadline (10 s, pick)
over DNS resolution, connect and handshake against the configured roots and
server name, sending nothing, then close. Success gives the validation time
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

**Frame limits.** A frame is at most 64 KiB (pick). The envelope's fields are
bounded, so an event is far smaller; an event whose frame would exceed the
limit is **never truncated**: the forwarder stalls at it and alerts (as for
an unencodable row).

**Unencodable rows.** A stored event the envelope cannot encode
(`ChainBreak::Unencodable`, a year outside 0000 to 9999, or a number above
2^53 - 1) cannot be forwarded. The forwarder **stalls before it** and raises
an alert naming only its `sequence` (pick; the chain and the database stay
authoritative). It does not skip.

**Delivery is confirmed per batch, not per write (ruling).** A successful
write and flush only means the bytes reached the local send buffer. Per
batch (500 events or 1 MiB, whichever first, pick) the forwarder:
connects, sends the frames, flushes, sends `close_notify`, half-closes the
write side (`TcpStream` shutdown, no `libc`, no `unsafe`), and reads until
the receiver's `close_notify` and a clean EOF, all within the deadlines
below. Only then does it advance the cursor. Any error, timeout or an
unclean close leaves the cursor where it was, and the batch is resent.
- **Delivery is therefore at least once, in order within one connection.**
- **The remaining window, stated plainly:** a clean EOF shows that the
  receiver's TLS stack read every byte and closed; it does not show that the
  receiver stored them. A receiver that crashes after closing and before
  persisting loses the batch, and the cursor has already moved. Only the
  receiver's gap check (below) detects this, so **it is normative**.
- **Throughput trade-off.** One TLS connection per batch costs a handshake
  (session resumption helps), so a batch-per-connection forwarder sustains
  roughly batch-size / (handshake + round trip + receiver processing) events
  per second per connection, and an idle forwarder sleeps between polls (2 s,
  pick). The audit rate in M1a is administrative writes, far below this;
  the batch bound and the connection per batch are the knobs if that
  changes. Connections are not reused across batches (this is the rotation).

**Deadlines.** Every network step has one: DNS plus connect plus handshake
10 s in total; each write and the flush 10 s; the drain to EOF 10 s; the
batch's total 60 s (picks). After any timeout or cancellation the
connection is dropped, never reused (`write_all` is not cancel-safe).
Reconnects after a failure follow capped exponential backoff, 1 s to 60 s,
jittered with `getrandom`.

**Receiver rules (normative for a sink operator).**
1. Deduplicate by `(sequence, hash)`. A different `hash` at a known
   `sequence` is a **fork**: keep both and alert.
2. A **gap** in `sequence` alerts.
3. The first event of a stream's first batch has the anchor's `prev_hash`.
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
  lease_owner text, lease_expires_at timestamptz, updated_at timestamptz NOT NULL,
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
  `config_digest`, `lease_owner`, `lease_expires_at`, `updated_at`; no
  `INSERT`, `DELETE`, `TRUNCATE`, `TRIGGER` or `REFERENCES`.
- Same PR: the `runtime_privileges.sql` entry, the section 4 table row and
  the "Must not hold" list of [runtime-role-split.md](runtime-role-split.md),
  the `CLASSIFIED` list and exception list of `runtime_privileges.rs`, and
  the migrations README section "What 0012 adds". The completeness test
  fails if any is missing.

**A lease, not a lock held across I/O (recommendation).** The forwarder
never holds a database lock while it talks to the network; the cycle is three
short `READ COMMITTED` transactions, each setting
`statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout`
with `set_config(..., true)` as `service/src/local_transport/ops.rs` does:
1. **Acquire.** `UPDATE audit_sink_cursor SET lease_owner = $me,
   lease_expires_at = now() + $ttl WHERE lease_owner IS NULL OR
   lease_owner = $me OR lease_expires_at < now() RETURNING acked_*`. No row
   returned: another replica holds the lease; sleep. In the same transaction
   it compares its digest with `instance_security_policy.audit_sink_config_digest`;
   on a mismatch it does not forward (replicas with different configurations
   cannot both forward) and alerts.
2. **Read and send.** A plain read of the batch (no lock; MVCC), outside any
   locking transaction, then the network steps above.
3. **Advance (compare and set).** `UPDATE ... SET acked_sequence = $new,
   acked_hash = $h, config_digest = $d, updated_at = now(),
   lease_expires_at = now() + $ttl WHERE lease_owner = $me AND
   lease_expires_at > now() AND acked_sequence = $old`, repeating the digest
   check. Zero rows: the lease was lost; the batch may be resent by the
   new holder, which is the at-least-once case.
The lease time is the database's `now()`, one clock. The lease TTL is 120 s
(pick, longer than the batch's 60 s total), `lease_owner` is a random value
from `getrandom` per process.

**What this gives, honestly.** Audited writes never wait for the forwarder:
it takes no lock on `audit_event`, `audit_chain_head` or a tenant row, so
"never blocks an audited write" is true. At most one replica forwards at a
time except briefly after a lease expires while the old holder is still
sending: the receiver may then see overlapping or repeated batches, so it
orders and de-duplicates by `sequence` (rules above). The order guarantee is
per connection and per lease holder, not global.

## Changing the sink (IR-053, OQ-TM-12, tasks section 3)

The contract says a change "first emits a sink-changed event to the old
sink, plus an audit event". The old sink's settings are gone at the restart
that applies the change, so this needs them kept. **Option (i), drafted:**

1. The deployment supplies the new settings and, for one restart, the
   previous ones in `SKYOAUTH_AUDIT_SINK_PREVIOUS_*`. The stored
   `audit_sink_config_digest` must equal the previous settings' digest (else
   refused: the sink stays unchanged and alerts).
2. S8's mirror appends the `audit_sink` change event (the audit event of
   the contract) to the chain.
3. The forwarder drains the **old** sink through that event (the
   sink-changed record is that event as its last frame), then the cursor is
   reset for the new sink to the change event's predecessor (`acked_sequence
   = change.sequence - 1`, `acked_hash` = its `prev_hash`, a new
   `config_digest`: the one case the monotonic trigger allows a decrease)
   and the new sink receives the stream from the change event on. The change
   event's `prev_hash` is the new sink's trusted anchor; earlier history stays
   with the old sink (no full replay in D6; ruling).
4. If the old sink cannot be drained within a bound, the change is refused
   and the sink stays on the old settings with an alert, unless the
   deployment also sets `SKYOAUTH_AUDIT_SINK_ABANDON_PREVIOUS` to the old
   digest (hex), which records the abandonment in the change event's
   `outcome` (`success_old_sink_not_drained`, pick).

Cost and the alternative: option (i) adds a second configuration set and a
handover state machine that can only be tested with S8's mirror, and an old
sink that is gone (the likely reason for a change) cannot be drained. If the
lead judges that too much, the alternative is to **amend IR-053, OQ-TM-12 and
tasks section 3** so that the sink-changed record is the chain's change event,
delivered as the **first** event of the new sink's stream and by a best-effort
drain of the old sink, with an alert in both cases. That narrows what the user
ruled ("to the old sink first"), so it goes to the user. Recommendation:
option (i) as above, built with S8, because it needs no amendment; the D6
slices below do not depend on it except the handover (slice D6d).

## Failures, alerts and redaction

Every failed batch emits one structured `tracing` error
(`audit_sink.delivery_failed`: step kind, lag in events and seconds, no
endpoint, no event content) and updates a `SinkStatus` (`configured`,
`validated`, `last_ok_sequence`, `lag`, `consecutive_failures`). The "local
append-only record" of OQ-TM-12 and A19 is the database audit chain, which
stays authoritative (IR-055), plus a log line carrying the **head sequence and
head hash** at the first failure and periodically during an outage (every
60 s, pick), so an operator can compare it with the receiver. A19 says "a
local append-only record": its wording is to be reconciled with this (the
lead's note), or the lead says if a file is wanted.

**Redaction.** Errors are step kinds, never the underlying text: `resolve`,
`connect`, `handshake`, `certificate_untrusted`, `certificate_name`,
`certificate_expired`, `protocol`, `peer_alert`, `write`, `drain`, `timeout`.
`rustls` error text is **never** printed (`NotValidForNameContext` prints
the certificate's names), and neither `Display` nor `Debug` of any D6 type
holds an endpoint, a name, a path or a key. A test connects to an acceptor
whose certificate carries a sentinel SAN, with a mismatched server name, and
asserts the sentinel is in no `Display`, `Debug` or captured log line.

## Test certificates (ruling)

A committed `openssl` script generates a CA, a server and a client leaf (and
the wrong-CA, wrong-name, expired and not-yet-valid variants the tests need)
with a far-future `notAfter`; the PEM output is committed under a fixtures
directory marked test-only and allowlisted for the repository's secret
scanners. Expiry tests inject time through `ClientConfig::time_provider`.
The fixture set is shared with the operator remote client
(the operator remote client proposal, #238). No `rcgen`.

## Slices, owners and order

1. **D6a (coding): configuration, digest, validation.** `SinkConfig`, the
   digest, `validate`, step kinds and redaction, the `tokio-rustls` client
   use (so the service manifest comment "No code uses it yet" and tasks
   section 13's TLS dependency note are updated in this PR). No table.
2. **Fixtures and the TLS test acceptor (test session):** the script, the
   PEM set, an in-process acceptor that records frames and can misbehave
   (close early, stall, drop mid-batch), shared with S9a.
3. **D6b (coding): framing, `audit_sink_cursor` (migration `0012`),
   grants entries, the lease, the forwarding loop.** Unit tests for its own
   code; the conformance tests of crash and resend, two forwarders, the
   monotonic trigger and the receiver rules belong to the test session.
4. **D6c (coding): wiring into `serve()`**, after T10.1 PR 5 (the server
   pool). Until then the forwarder is a library with a test entry point.
5. **D6d: the sink-change handover**, with S8's mirror (it needs the
   change event and the digest write). D6b does not forward when the digest
   differs from the policy row, so it is safe before D6d.

## Reconciliation

Wording and text that D6 changes or contradicts, to be updated with the
slice that makes them stale:

- tasks section 3, "Instance security policy": "sink-changed event to the
  old sink" (change handover, above); "observed sink health is a metric and
  health signal" (`SinkStatus` is that signal); "Still open: the sink TLS
  trust settings and alert routing" (trust is the operator's CA file; alert
  routing stays open).
- threat-model lines 1406 to 1407: the same "still open" sentence.
- tasks section 13, "TLS dependency", and the comment on `tokio-rustls` in
  `service/Cargo.toml` ("no code uses it", "wired at S7"): D6a uses it as a
  client.
- [runtime-role-split.md](runtime-role-split.md) section 4 and the migrations
  README: the new table, its grants and its triggers.
- [mirror-revision-rule.md](mirror-revision-rule.md) lines 306 to 307, "the
  sink-changed record ... is outside this proposal": it is in D6d, ordered
  with S8's mirror.
- A19's "local append-only record" (the chain plus the log line).

## Open questions

1. **Sink change, option (i) or the amendment** (above): the lead's call, and
   the user's if it narrows the ruling.
2. **A19's wording** of the local record, or a file if one is wanted.
3. **Mutual TLS** is included as optional (both or neither); drop it if the
   user wants the smallest surface.
