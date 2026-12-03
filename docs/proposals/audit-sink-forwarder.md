# Proposal: the D6 audit sink forwarder (syslog over TLS)

Status: proposal, for the lead's confirmation before code. Written for the
M1a gate's "append-only external audit sink" (tasks section 13, D6, ruled by
the user, 2026-11-27, relayed by the lead). Every choice not in a ruling or a
contract is labelled **(pick)** and is an implementation choice that the lead
or the user may change.

## What is ruled and what is not

Ruled (tasks section 13 D6, identity-registry IR-053 and IR-055 to IR-058):

- M1a builds one real forwarder, syslog over TLS.
- It forwards the existing IR-056 event envelope and hash, reads the events
  by `sequence` after they commit, and keeps its position in a stored
  cursor. It keeps no second hash chain.
- Its configuration is deployment configuration, read-only online, validated
  at startup (IR-053). The endpoint, protocol and TLS trust are not stored in
  the database; the policy row holds only `audit_sink_config_digest` and
  `audit_sink_validated_at`. A change takes effect only at restart.
- Delivery failures raise an alert and a local append-only record (OQ-TM-12).
  A missing or failed sink never blocks emergency disable or standby
  promotion.
- The trust store is the operator's CA file only: no system roots, no
  `webpki-roots`, no `rustls-pemfile` (lead, 2026-12-03).

Not in this proposal: writing `audit_sink_config_digest` and
`audit_sink_validated_at` (the mirror, S8, O4 of
[mirror-revision-rule.md](mirror-revision-rule.md)), refusing key enrollment
without a sink (S7, D7), the OTLP-logs variant, and serving the forwarder
from `serve()` (it needs the server pool, T10.1 PR 5).

## Dependencies

None new. `tokio-rustls` 0.26.6 (U7) has the client side; PEM parsing and
the `RootCertStore` come from `rustls` and its re-exported `pki_types`.
The `tokio` dependency gains the `io-util` feature (approved by the lead,
2026-12-03); `Cargo.lock` changes by that one feature edge, if at all.
`sha2` and `serde_json` are already dependencies. The `operator` crate does
not take part (it must not depend on `tokio-rustls`).

## Configuration

Read by one function, `audit_sink::SinkConfig::from_lookup`, in the style of
`persistence::config` (a lookup closure, errors that name the variable and
never a value, a hand-written `Debug`). All optional; no variable means no
sink is configured (not an error here: whether that blocks anything is S7's
rule). **(pick)** names:

| Variable | Meaning |
| --- | --- |
| `SKYOAUTH_AUDIT_SINK_ENDPOINT` | `host:port`; a DNS name or an IP literal; port required |
| `SKYOAUTH_AUDIT_SINK_CA_FILE` | PEM bundle of the CA certificates that sign the sink; required with the endpoint, at least one certificate |
| `SKYOAUTH_AUDIT_SINK_SERVER_NAME` | the name the certificate must carry; defaults to the endpoint host (required when the host is an IP literal without an IP SAN) |
| `SKYOAUTH_AUDIT_SINK_CLIENT_CERT_FILE`, `SKYOAUTH_AUDIT_SINK_CLIENT_KEY_FILE` | optional mutual TLS; both or neither |

Rules: a set but empty value, a relative path that cannot be read, an empty
or unparsable PEM, a key without its certificate, and a port of 0 are
errors. TLS 1.2 or 1.3 as U7 built it; no plaintext fallback exists.
The key file is read once and never logged, hashed or digested.

**Digest (pick).** `audit_sink_config_digest` is the SHA-256 over
`skyoauth.audit-sink.v1` + 0x00 + the JCS JSON of `{endpoint, server_name,
ca_sha256, client_cert_sha256}` (certificate hashes over the DER, in file
order; `null` for no client certificate). A rotated CA or client certificate
therefore changes the digest and counts as a configuration change; the key
and file paths do not. S8's mirror writes it.

## Validation at startup

`validate(&SinkConfig) -> Result<Validated, SinkError>`: resolve the host,
connect with a timeout (10 s, **pick**), complete the TLS handshake against
the configured roots and server name, send nothing, close. Success yields the
digest and the validation time for S8's mirror (O4); a failure yields an
error that names the step (resolve, connect, handshake, certificate) and no
endpoint value in `Display` or `Debug`. This matches IR-053: "configured"
means set and validated at startup, and a present endpoint that fails
validation is not configured.

## Reading and forwarding

**Order is already safe.** An append takes `sequence` from the chain head it
holds locked until commit, so sequences commit strictly in order with no gap
and none becomes visible before its predecessor. The forwarder reads
`sequence > cursor ORDER BY sequence LIMIT n` and never needs a gap rule.

**Wire format (pick).** RFC 5425 octet-counted framing of RFC 5424
messages: `<PRI>1 TIMESTAMP HOSTNAME skyoauth - audit - MSG`, with
`PRI` = facility 13 (log audit) and severity 6 (informational) = 110, the
event's own timestamp, a configured or `-` hostname, and `MSG` one JSONL
object (no trailing newline inside a frame) holding the IR-056 envelope
members (`id`, `tenant_id`, `sequence`, `timestamp`, `actor`, `action`,
`object_id`, `previous_revision`, `new_revision`, `outcome`) plus `prev_hash`
(lowercase hex, or `null` for the first event) and `hash` (lowercase hex).
The envelope is the RFC 8785 JCS text the hash covers, so a receiver can
recompute and verify the chain from the stream alone. The forwarder reuses
the existing envelope and hash functions of `persistence::registry::events`
(made `pub(crate)` if needed); it computes no second hash and stores none.

**Delivery.** At least once, in order. A frame is acknowledged by a
successful write and flush on the TLS stream (syslog has no application
acknowledgement); a receiver deduplicates by `sequence`. This is a
property of the protocol and is stated in the docs: a crash between the
write and the cursor update resends the last batch.

**Cursor.** See the next section. The forwarder runs one batch per
transaction: lock the cursor row `FOR UPDATE SKIP LOCKED` (a second replica
skips and sleeps), read the batch, write and flush the frames, update the
cursor, commit. The lock gives one active forwarder at a time with no
advisory-lock session to leak. A batch is bounded (500 events or 1 MiB,
**pick**) and the transaction has a statement and lock timeout; the
transaction holds no chain-head lock, so it never blocks an audited write.
A connection is kept open between batches and reconnected after a failure
with capped exponential backoff (1 s to 60 s, jittered with the `getrandom`
that U5 added, **pick**).

**Failures.** Every failed batch emits one structured `tracing` error
(`audit_sink.delivery_failed`, with the step and the lag in events and
seconds, no endpoint and no event content) and updates a `SinkStatus`
(`configured`, `validated`, `last_ok_sequence`, `lag`, `consecutive_failures`)
that a health route can read later. The "local append-only record" of
OQ-TM-12 is the database audit chain itself, which stays authoritative
(IR-055), plus the log line; D6 adds no file (open question 3).

## The cursor: existing table or a new one

| Option | For | Against |
| --- | --- | --- |
| A. a column on `instance_security_policy` | the row already carries the sink's digest and time | the row is deployment mirror state, revisioned and audited (S8 writes it with an event per change); a cursor moves on every batch and must neither bump `revision` nor emit events, so it fights `0002`'s guards and the O4 "no refresh, no event" rule; the runtime role would need a second column-level `UPDATE` grant on a security row |
| B. `audit_chain_head` | already `UPDATE (sequence, head_hash)` | it is the chain head, the writer's hot lock; a forwarder updating it would contend with every audited write and could advance the head |
| C. **a new table `audit_sink_cursor`** | one tiny single-row table that no audited write touches; its own `FOR UPDATE` row lock is the single-forwarder lock; no guard conflicts | one migration and one grants entry |

**Recommendation: C.** `audit_sink_cursor (id boolean PRIMARY KEY DEFAULT true
CHECK (id), acked_sequence bigint NOT NULL CHECK (acked_sequence >= 0),
acked_hash bytea CHECK (octet_length(acked_hash) = 32),
config_digest bytea NOT NULL CHECK (octet_length(config_digest) = 32),
updated_at timestamptz NOT NULL)` with `CHECK ((acked_sequence = 0) =
(acked_hash IS NULL))`, a trigger refusing a decrease of `acked_sequence`
and a value above the chain head, and no `DELETE`. The row is inserted by the
forwarder's first run (`INSERT ... ON CONFLICT DO NOTHING`).
`config_digest` is the digest the cursor was last advanced under: on a
digest change the forwarder keeps the cursor and continues (a new sink gets
the stream from the last acknowledged event, not a full replay; a full
replay is an operator action out of scope, open question 4).

Same PR: migration `0012` (pre-beta, amended in place only if the lead
prefers), the `runtime_privileges.sql` entry (`SELECT`, `INSERT`, `UPDATE`
(`acked_sequence`, `acked_hash`, `config_digest`, `updated_at`), no `DELETE`),
the section 4 table row of
[runtime-role-split.md](runtime-role-split.md), and the completeness test,
which fails if either is missing.

## Slices

1. **D6a: configuration, digest and startup validation**, with no table and
   no forwarding. Unit tests for every config error and its redaction, the
   digest's inputs and a handshake against a local test acceptor.
2. **D6b: framing, the cursor table, the reader and the forwarding loop**,
   with the `io-util` feature, the migration and the grants entry; database
   tests with a local TLS acceptor that records frames (ordered, no gaps,
   at-least-once resend after a crash, backoff, redaction of the failure log,
   a second forwarder skipped, a cursor never moving backwards).
   Not wired into `serve()` until it has a pool.

## Open questions

1. **Test certificates.** The service has no certificate generator, and a
   TLS test needs a CA and a leaf. Options: a committed, long-lived test CA
   and leaf as PEM fixtures (a private key in the tree, which a secret
   scanner may flag), or a dev-dependency such as `rcgen` (a new crate: the
   lead's call). Recommendation: fixtures, labelled test-only, generated
   once with `openssl` and documented.
2. **Facility and PRI.** 13 (log audit) is a pick; a deployment may want a
   local facility. Not configurable in D6.
3. **The local append-only record.** Is the chain plus a log line enough
   for OQ-TM-12, or must a sink outage also write a local file?
4. **A full replay to a new sink.** Not built; an operator command could
   reset the cursor later (with an audit event).
5. **Mutual TLS.** Included as optional because syslog-over-TLS sinks
   commonly require it; drop it if the user wants the smallest surface.
