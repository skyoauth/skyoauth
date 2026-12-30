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
A token request could wait for the `close_notify` of the batch that carries
its record, at the cost of that latency and of tying issuance to the sink's
uptime, and a clean close still does not prove that the sink stored it (owner
choice 2). The default is a durable record committed before the token leaves
the server, which the server then delivers.

## The record

**(pick)** A table `issuance_record`, one row for each token the server
releases:

| Column | Content |
| --- | --- |
| `id` | the row's identity, an increasing number the database assigns |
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

These columns are for workload tokens (M2). M4's `human_cli` tokens use the
same signer and will need columns of their own, and logging them would make
the sink a record of each person's activity. That is decided with M4, before
it releases such a token.

## Issuance

The record is part of the finalize transaction of WP6 and WP9, under the
authority locks (AIP-0001, "Final issuance after a wait"):

1. the signer picks the active key, whose `kid` goes into the header, and
   the transaction locks that issuer key row until it ends, so a disable
   does not overtake the signature;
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

- a sealing loop of its own, apart from the forwarding cycle and whatever
  the state of the sink, takes up to 100 committed rows that have no
  `seal_sequence`, locking them and skipping rows another replica holds. It
  goes on at once while a full batch is waiting, and seals a smaller one no
  sooner than 10 seconds after its last;
- in one transaction it appends the audit event `issuance_record.seal`
  (actor `system`, no tenant, no revisions, outcome `success`) and writes
  that event's `sequence` on those rows. The event's `object_id` is the
  lowercase hex of
  `SHA-256("skyoauth.issuance.v1" 0x00 h1 h2 ... hn)`, where `hi` is
  `SHA-256(JCS(record))` and the records are in `id` order. JCS covers the
  columns of the table above from `id` to `signing_input_sha256`, every
  member present (`act_sub` as `null` where there is none), not
  `seal_sequence` or `delivered_at`;
- when the forwarder reaches that event, it sends the batch's records as
  messages with `MSGID` `issuance`, each naming the event's `sequence` and
  the batch size, and then the event, on the same connection. Records count
  toward the forwarder's batch limits (500 messages, 1 MiB), within which a
  seal's 100 records and event always fit;
- the cursor moves only on a clean close, as for any event, and the same
  transaction sets `delivered_at` on the sealed rows whose `seal_sequence`
  is at or below the acknowledged cursor.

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
row of 24 hours, both set in deployment configuration. The finalize
transaction checks it itself: a partial index on the undelivered rows gives
the oldest one, whose `issued_at` is its age, and the newest `id` less its
`id` bounds how many wait (gaps count too, so it errs toward refusing). Over
either bound, the request is refused as unavailable (OQ-ERR-7). The check
depends on no timer, lease or sink validation. An emergency disable and
every other operator write are never refused for the backlog.

The forwarder sends at most one batch (500 messages or 1 MiB) per
connection, so its ceiling is that divided by the time of one handshake,
round trip and receiver close. Issuance sustained above it grows the backlog
until the bound refuses. WP6 measures both rates.

The server alerts as for the audit stream (`audit_sink.delivery_failed`,
with the number and age of undelivered records), and again at half the
bound. If the record cannot be committed, the request is refused as
unavailable and no token is released.

**No configured sink.** Issuance is refused, and a sink removed later is the
same condition. Here "configured" means that a sink configuration is present.
One that is set but has not passed validation is an outage, under the bound
above (this differs from the key gate of API-153, where IR-053 counts such a
sink as not configured).

**A changed sink.** The new sink's stream starts at the change event. After
the old sink's best-effort drain, the rows still undelivered that were
sealed before that event are unsealed and then sealed again, so their
records and a seal event reach the new sink. Delivered rows are not sent
again.

**A restored database.** The forwarder has no restore handling today. Rows
written after the backup are gone; the sink still holds those that were
delivered, and those that were not are lost. Rows with no `delivered_at` in
the backup are sealed or delivered from the restored state, and the restored
audit chain then reuses `sequence` values, which the receiver sees as a fork
(its rule 1) and alerts on. A restore test is part of the work.

## Grants and retention

The exchange role (Q-roles of the
[runtime-role proposal](runtime-role-split.md)) may insert records and
select only `id`, `issued_at` and `delivered_at`, for the bound. The runtime
role, in which the sealing loop and the forwarder run, may select records and
update `seal_sequence` and `delivered_at`. A trigger lets `seal_sequence` be
set where it is null, and cleared again only while `delivered_at` is null
(a changed sink); it refuses any other change, and any change to a delivered
row. The runtime role may delete a
row only where a trigger allows it, 30 days after `delivered_at`, as
`consumed_assertion` allows a delete only after `retain_until`; the grant is
added with the writer that uses it (F6 of that proposal). An undelivered row
is never removed.

## Tests

- No release without a record: a failed insert, a failed commit and an
  unknown commit outcome each release no token.
- Two replicas sealing at once seal each row once.
- The receiver's recomputed digest matches; an altered, missing or added
  record does not.
- A sink outage within the bound issues; past the age or the row bound, and
  with no sink, issuance is refused, while an emergency disable succeeds.
- A sink change delivers the undelivered records to the new sink.
- A restore from an older backup delivers its undelivered records, and the
  receiver sees the fork.
- The grants and the trigger refuse every other change and an early delete.

## For the owner

1. **A sink outage.** Default: issue and deliver later, up to the bound above
   (1,000,000 rows or 24 hours), then refuse. Alternatives: a shorter or
   longer bound; or refuse whenever delivery is failing.
2. **What "logs every signature to the external sink" means.** Default: a
   record committed before the token is released and delivered to the sink
   at least once, later. The alternative is to release each token only after
   the `close_notify` of the batch carrying its record: it adds that latency
   to every exchange and stops issuance whenever the sink is down, and a
   clean close still does not prove that the sink stored the record.
3. **How long delivered records stay in the database.** Default: 30 days.
   Alternatives: keep them all; or remove them as soon as they are
   delivered.
4. **The chain (A1).** Default: the one audit chain, sealed in batches as
   above, which grows the audit chain by one event for each 100 records under
   load and at most one every 10 seconds otherwise (8,640 a day). The
   alternative is a second chain for records alone, which changes the D6
   ruling and OQ-TM-12.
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

Tasks T20.2, T50.6 and §3 (the table); design §6 (OQ-TM-16); the threat
model rows named above; IR-057 and IR-059 (the seal event); the audit sink
proposal (the records sent with a seal event); the migrations README (the
table and grants); and the decision record (the table and the insert with
WP6; sealing, delivery and pruning before the WP6 gate).
