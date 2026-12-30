# Proposal: the signature issuance log (M2 WP19)

Status: proposal, not implemented. It answers
[#585](https://github.com/skyoauth/skyoauth/issues/585) and comes before the
signer (WP5). Every choice not in a ruling or a contract is labelled
**(pick)** and may be changed by the lead or the owner. The choices that are
the owner's are collected under "For the owner", each with a default.

## What is ruled

- The public signer logs every signature to the external sink (tasks T20.2
  and T50.6; design §6, OQ-TM-16). The signer does not re-check issuance
  policy, so this log is how a signature that policy would not have allowed
  is found afterwards.
- The external sink is append-only and hash-chained, over syslog-over-TLS or
  OTLP logs, set in deployment configuration (design §7, OQ-TM-12). Only the
  syslog forwarder exists ([its proposal](audit-sink-forwarder.md)).
- Public-signer key enrollment, activation and publication are refused until
  a sink is configured; emergency disable and standby promotion never are
  (API-153).

## One audit event per issuance does not fit

Every audit append locks the one chain-head row, so all issuance would wait
on it (the effect on throughput is inferred, not measured). The IR-056
envelope is fixed by its hash and has no member for `kid`, `jti`, audience or
subject. So issuance writes a record of its own, and the audit chain carries
a digest of records in batches ("Delivery and tamper detection").

## What the sink can confirm

The forwarder knows a batch arrived only when the receiver answers its
`close_notify` ("Reading and forwarding" of its proposal): delivery is at
least once, per connection, and a message has no acknowledgement of its own.
So a token request cannot practically wait for the sink to confirm its
record. What can happen before the token leaves the server is a durable
record that the server then delivers.

## The record

**(pick)** A table `issuance_record`, one row for each token the server
releases:

| Column | Content |
| --- | --- |
| `id` | the row's identity |
| `issued_at` | the token's `iat` |
| `expires_at` | its `exp` |
| `kid` | the key that signs |
| `jti`, `tenant_id`, `grant_id`, `mode` | as in the claims |
| `sub`, `act_sub`, `audience` | as in the claims; `act_sub` is null for a direct token |
| `policy_revision_id` | as in the claims |
| `signing_input_sha256` | SHA-256 of the JWS signing input, so a token found outside can be matched to its record |
| `seal_sequence` | the audit event that sealed the row; null until then |
| `delivered_at` | when the sink's receipt of the row was recorded; null until then |

It holds no token, signature, proof or key material, and no scope or
constraint: `policy_revision_id` names those.

This needs a migration (the next free number when it is written).

## Issuance

The record is part of the finalize transaction of WP6 and WP9, under the
authority locks (AIP-0001, "Final issuance after a wait"):

1. the signer picks the active key, whose `kid` goes into the header;
2. the record is inserted, with that `kid` and the digest of the signing
   input;
3. the signer signs;
4. the transaction commits;
5. the token is released only on a confirmed commit.

**No token is released without a committed record.** A transaction that
rolls back can leave a signature that was made and never released. A commit
whose outcome is unknown can leave a record of a token that was never
released, which over-reports and is harmless. An insert takes no lock that
another issuance waits on.

## Delivery and tamper detection

There is one chain per instance, the audit chain (OQ-TM-12), and no second
one (the D6 ruling). **(pick)** Records are sealed into it in batches:

- the forwarder, under the lease it already holds, takes up to 100
  committed rows that have no `seal_sequence`;
- in one transaction it appends the audit event `issuance_record.seal`
  (actor `system`, no tenant, no revisions) and writes that event's
  `sequence` on those rows. The event's `object_id` is the lowercase hex of
  `SHA-256("skyoauth.issuance.v1" 0x00 h1 h2 ... hn)`, where `hi` is
  `SHA-256(JCS(record))` and the records are in `id` order. A row is sealed
  once: the transaction checks the lease and updates only unsealed rows;
- when the forwarder reaches that event, it sends the batch's records as
  messages with `MSGID` `issuance`, each naming the event's `sequence` and
  the batch size, and then the event, on the same connection;
- the cursor moves only on a clean close, as for any event, and the same
  transaction sets `delivered_at` on the rows.

The IR-056 envelope takes the event unchanged: `object_id` is non-empty text
of at most 255 bytes, and the digest is 64. One contract amendment is
needed: IR-057 makes the `instance_id` the `object_id` of an instance-scope
event, and this event names its batch instead.

A receiver recomputes the digest from the records and compares it with the
event, whose place in the chain it already checks. A record's frame stays
within the forwarder's 8 KiB limit: a request whose record would not is
refused before signing.

## What this does not protect against

The log **does not hold** against:

- a compromised token-issuing replica. It can have the signer sign without
  inserting a record;
- anyone who can write to the database before delivery. They can alter or
  remove a row before it is sealed, or remove sealed rows and the unsent
  end of the chain together.

After the sink holds a seal event, altering or removing its records is
detected. OQ-TM-16 accepts that the signer does not re-check policy on the
understanding that every signature is logged, and this narrows that, so it
is the owner's choice (A4 below). The threat model's "Token-issuing replica"
row would then read: "each token an unmodified replica releases is recorded
before release and delivered to the sink later; a compromised replica can
have the signer sign without a record", and the "Public signer" and
"PostgreSQL write" rows would say the same of the log.

## When delivery fails

Issuance goes on while the record can be committed, **up to a bound**, so
that an outage cannot fill the database and block an emergency disable.
**(pick)** The bound is 1,000,000 undelivered rows or an oldest undelivered
row of 24 hours, both set in deployment configuration. The forwarder writes
whether the backlog is over the bound, and when it looked, into a one-row
table. The finalize transaction reads that row and refuses as unavailable
(OQ-ERR-7) when the backlog is over the bound or the reading is more than 60
seconds old. So the bound can be overshot by at most 60 seconds of issuance.
An emergency disable and every other operator write are never refused for
the backlog.

The server alerts as for the audit stream (`audit_sink.delivery_failed`,
with the number and age of undelivered records), and again at half the
bound. If the record cannot be committed, the request is refused as
unavailable and no token is released.

**No configured sink.** Issuance is refused. Key enrollment, activation and
publication already are (API-153), and a sink removed later is the same
condition.

**A changed sink.** The new sink's stream starts at the change event.
Undelivered rows sealed before it are unsealed and sealed again, so their
records and a seal event reach the new sink. Delivered rows are not sent
again.

**A restored database.** Rows written after the backup are gone; the sink
still holds those that were delivered, and those that were not are lost.
Restored rows with no `delivered_at` are delivered again. The chain's fork
is handled as the forwarder already handles a restore.

## Grants and retention

The exchange role (Q-roles of the
[runtime-role proposal](runtime-role-split.md)) may only insert records, and
select the backlog row. The runtime role, in which the forwarder runs, may
select records and update `seal_sequence` and `delivered_at`; a trigger
refuses any other change, and any change to a delivered row. It may delete a
row only through a trigger that allows that 30 days after `delivered_at`, as
`consumed_assertion` allows a delete only after `retain_until`; the grant is
added with the writer that uses it (F6 of that proposal). An undelivered row
is never removed.

## Tests

- No release without a record: a failed insert, a failed commit and an
  unknown commit outcome each release no token.
- One seal per row with two forwarders; a lost lease seals nothing.
- The receiver's recomputed digest matches; an altered, missing or added
  record does not.
- A sink outage, the bound, a stale backlog reading and no sink each refuse
  as stated, while an emergency disable succeeds.
- A sink change delivers the undelivered records to the new sink.
- The grants and the trigger refuse every other change and an early delete.

## For the owner

1. **A sink outage.** Default: issue and deliver later, up to the bound above
   (1,000,000 rows or 24 hours), then refuse. Alternatives: a shorter or
   longer bound; or refuse whenever delivery is failing.
2. **What "logs every signature to the external sink" means.** Default: a
   record committed before the token is released and delivered to the sink
   at least once, later. The alternative, confirmed delivery before each
   token, needs a sink protocol with an acknowledgement per message, which
   syslog over TLS does not have.
3. **How long delivered records stay in the database.** Default: 30 days.
   Alternatives: keep them all; or remove them as soon as they are
   delivered.
4. **The chain (A1).** Default: the one audit chain, sealed in batches as
   above. The alternative is a second chain for records alone, which changes
   the D6 ruling and OQ-TM-12.
5. **No configured sink (A2).** Default: refuse issuance. The alternative is
   to issue and only alert.
6. **A live check of `jti` (A3).** Default: none in v0.1. The alternative is
   a tripwire at the live check (WP13): a validly signed token whose `jti`
   has no record is denied and alerted. It finds a signature made without a
   record, not one by an attacker who also inserted a record.
7. **A compromised replica (A4).** Default: accept the limit stated above.
   The alternative is a separately deployed signer that writes the record
   itself, under its own database role, before it signs.

## Amendments when implemented

Tasks T20.2, T50.6 and §3 (the tables); design §6 (OQ-TM-16); the threat
model rows named above; IR-057 and IR-059 (the seal event); the audit sink
proposal (the records sent with a seal event); the migrations README (the
tables and grants); and the decision record (the tables and the insert with
WP6; sealing, delivery and pruning before the WP6 gate).
