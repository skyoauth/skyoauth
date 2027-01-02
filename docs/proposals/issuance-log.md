# Proposal: the signature issuance log (M2 WP19)

Status: accepted by the owner on 2027-01-01, with every default under "For
the owner"; parts 5a to 5d are implemented ("Part 5a and the conditions
of the later parts", at the end). It answers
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
| `id` | the row's identity, an increasing integer the database assigns |
| `issued_at` | the token's `iat` |
| `expires_at` | its `exp` |
| `kid` | the key that signs |
| `jti`, `tenant_id`, `grant_id`, `mode` | as in the claims |
| `sub`, `act_sub`, `audience` | as in the claims; `act_sub` is null for a direct token |
| `policy_revision_id` | as in the claims |
| `signing_input_sha256` | SHA-256 of the JWS signing input, so a token found outside can be matched to its record |
| `github_run_id`, `github_run_attempt` | **(pick)** the verified run and attempt of a GitHub exchange, else null; `policy_revision_id` can be shared by two attempts (T22.6) |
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

1. the transaction takes the instance's authority key shared, until it ends,
   and only then reads the row of the active, enabled key, whose `kid` goes
   into the header; a write of an issuer key holds that authority key
   exclusive, so a disable does not overtake the signature;
2. the record is inserted, with that `kid`, the proposed claims and the
   digest of their signing input;
3. after all these waits, the final clock is sampled and the finalizer's
   checks run (AIP-0001): an expired proof, grant or proposed token rolls
   back with nothing signed;
4. the signer signs, consuming the permit, only if the digest of the
   permit's signing input is the recorded one;
5. the transaction commits;
6. the token is released only on a confirmed commit.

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
  `SHA-256(JCS(record))` and the records are in `id` order. JCS covers every
  column of the table above except `seal_sequence` and `delivered_at`, every
  member present (`null` where there is no value);
- when the forwarder reaches that event, it sends the batch's records as
  messages with `MSGID` `issuance`, each naming the event's `sequence` and
  the batch size, and then the event, on the same connection. Records count
  toward the forwarder's batch limits (500 messages, 1 MiB), within which a
  seal's 100 records and event always fit;
- the cursor moves only on a clean close, as for any event, and the
  transaction that advances it sets `delivered_at` on the rows of the seal
  events that connection carried. Delivery is never inferred from the
  cursor's position, which a sink change also moves.

The IR-056 envelope takes the event unchanged: `object_id` is non-empty text
of at most 255 bytes, and the digest is 64. It needed one contract
amendment, made with part 5b: IR-057 made the `instance_id` the `object_id`
of an instance-scope event, and this event names its batch instead.

A receiver recomputes the digest from the records and compares it with the
event, whose place in the chain it already checks. It discards a group of
records whose seal event did not follow on the same connection, and keeps one
complete batch for each seal event, which it deduplicates like any event
(receiver rule 1). A record's frame stays within the forwarder's 8 KiB limit:
before signing, the forwarder's framer checks it with the largest `sequence`
and batch size, and a request whose record would not fit is refused.

A row over that limit can only have been written past the writer. The
forwarder sends it as a **stub**, MSGID `issuance` with MSG
`{"batch_size":N,"id":I,"record_sha256":H,"seal_sequence":S}`, `H` the
lowercase hex of the record's hash `hi`, so the digest still checks. The
record survives at the sink only as that hash: a receiver keeps the stub and
alerts on it.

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
transaction checks it itself, before its insert, counting the new row, over
the undelivered rows (partial indexes):

- age: the smallest `issued_at`, since rows are not inserted in `iat` order;
- number: the largest `id` less the smallest, plus one. Gaps count too, so it
  errs toward refusing.

A transaction rolled back after its insert, a refused insert included,
leaves a gap, as the sequence is not rolled back. With gaps the number can
pass the bound while few rows are stored, until the rows below a gap are
delivered. A refusal by the bound, or by another check before the insert,
takes no `id`, so such refusals do not widen a gap (condition 9).

Over either bound, the request is refused as unavailable (OQ-ERR-7). The
check depends on no timer, lease or sink validation. Concurrent requests can
each pass for the last place, so the undelivered rows can exceed the bound
by fewer than the finalize transactions in flight, which the replicas'
database pools limit; there is no reservation counter. Storage is sized with room beyond the
bound for operator writes, and an emergency disable and every other operator
write are never refused for the backlog.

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

**A changed sink** (amended: see condition 2 of "Part 5a and the conditions
of the later parts"). The new sink's stream starts at the change event. The
old sink's best-effort drain sets `delivered_at` on the rows of each batch
the old sink confirms, and the cursor is then reset for the new one. Every
other undelivered row sealed before the change event is then behind the
cursor, so the sealer seals it again and its record and a seal event reach
the new sink.

A restart at any point therefore finds no skipped seal marked delivered.
Whenever a handover does not reach its reset (a restart, a failed reset, a
lost lease), the cursor stays, and the next handover's drain, on this
replica or another, sends the previous sink again every group an earlier
drain confirmed; the marks keep those rows from being sealed again for the
new sink. Otherwise delivered rows are not sent again.

**A restored database.** The forwarder has no restore handling today. Rows
written after the backup are gone; the sink still holds those that were
delivered, and those that were not are lost. Rows with no `delivered_at` in
the backup are sealed or delivered from the restored state. An event sent
again unchanged is a duplicate. A different event at a `sequence` the
receiver knows is a fork (its rule 1), which it alerts on. A lost end that
the receiver never saw leaves no trace there.

## Grants and retention

Amended: when a seal may be cleared is as condition 2 of "Part 5a and the
conditions of the later parts" says.

The exchange role (Q-roles of the
[runtime-role proposal](runtime-role-split.md)) may insert records and
select only `id`, `issued_at` and `delivered_at`, for the bound. Its
locks on the authority rows of finalization, the issuer key's included, are
advisory and need no grant (the decision record, "Authority locks"), so the
role needs no `UPDATE` for a row lock. The runtime
role, in which the sealing loop and the forwarder run, may select records and
update `seal_sequence` and `delivered_at`. A trigger lets `seal_sequence` be
set where it is null, and cleared again only while `delivered_at` is null
(a changed sink), and lets `delivered_at` be set once, on a sealed row; it
refuses any other change. The runtime role may delete a
row only where a trigger allows it, 30 days after `delivered_at`, as
`consumed_assertion` allows a delete only after `retain_until`; the grant is
added with the writer that uses it (F6 of that proposal). An undelivered row
is never removed.

## Tests

WP6 and the later packages that build each part are held to:

- No release without a record: a failed insert, a failed commit and an
  unknown commit outcome each release no token.
- A wait past expiry before the final check rolls back with nothing signed.
- A token is issued under the exchange role's own grants.
- Two replicas sealing at once seal each row once.
- The receiver's recomputed digest matches; an altered, missing or added
  record does not; an incomplete group is discarded and a repeated batch
  deduplicated.
- A sink outage within the bound issues; past the age or the row bound (rows
  with reversed `iat` order, two requests at the limit), and with no sink,
  issuance is refused, while an emergency disable succeeds.
- A sink change delivers the undelivered records to the new sink, including
  after a restart right after the cursor reset, with the old sink's drain
  absent or partial.
- A restore from an older backup: an identical replay, a fork, and a lost end
  the receiver never saw.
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
   clean close still does not prove that the sink stored the record. The
   default amends T20.2 and OQ-TM-16, which say the signer logs every
   signature to the sink: a token is released before its record has left the
   server, and a signature whose transaction rolls back leaves no record.
3. **How long delivered records stay in the database.** Default: 30 days
   (at 100 tokens a second, 259.2 million rows to size storage for).
   Alternatives: keep them all; or remove them as soon as they are
   delivered.
4. **The chain (A1).** Default: the one audit chain, sealed in batches as
   above, which grows the audit chain by one event for each 100 records under
   load and at most one every 10 seconds from each replica otherwise (8,640
   a day each). The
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
proposal (the records sent with a seal event); the runtime-role proposal
(the lock grants of Q-roles); the migrations README (the table and grants);
and the decision record (the table and the insert with
WP6; sealing, delivery and pruning before the WP6 gate).

## Part 5a and the conditions of the later parts

**Part 5a** (implemented) is the record and its writer; no endpoint calls
them, and nothing seals, delivers or prunes yet:

- migration `0022_issuance_record.sql`: the table above (with `id` stopping
  at `2^53 - 1`, the largest integer JCS writes, and no foreign key), its
  partial indexes (the undelivered rows by `id` and by `issued_at`, the
  unsealed rows by `id`) and an index of `seal_sequence`, and the trigger of
  "Grants and retention", made precise: `seal_sequence` is set from null
  only to the `sequence` of an `issuance_record.seal` event that the same
  transaction inserted; it is cleared, or moved to such an event, only
  while `delivered_at` is null and only when its old value is at or below
  the cursor's `acked_sequence`; `delivered_at` is set once, on a row that
  is sealed and stays sealed, and the database stamps it with its own
  clock, whatever the writer gave; no other column changes; a row is
  deleted only 30 days after `delivered_at`, and never truncated
  (migrations README, "What 0022 adds"). The database also refuses an
  inserted record whose `issued_at` is more than 300 seconds from its own
  time or whose `expires_at` is more than 300 seconds after `issued_at`,
  and holds both times to the years `0000` to `9999`;
- the grants of "Grants and retention": the exchange role inserts the
  record's claims (never `id`, `seal_sequence` or `delivered_at`) and
  selects `id`, `issued_at` and `delivered_at`, and it may read the policy
  row's `audit_sink_config_digest` and no other column of it; the runtime
  role selects records and updates `seal_sequence` and `delivered_at`, and
  neither inserts nor deletes. The grants files gained `select_columns`,
  and the role check refuses a column read the list does not name;
- the writer `record_issuance` (`persistence::registry`), for the finalize
  transaction: it refuses a record whose `issuance` frame could exceed
  8 KiB with the largest `id`, `sequence` and batch size (100), then reads
  the sink digest without a lock (no row or a null digest refuses; a digest
  set but not validated is an outage, under the bound; the process's own
  configuration is not read), then checks the bound before its insert,
  counting the new row (the largest `id` less the smallest, plus one, plus
  one for the new row; the oldest `issued_at`, the new row's included), and
  inserts. The bound is a parameter, 1,000,000 rows and 24 hours by default,
  at least one row, and one second to 365 days;
- the record's canonical JSON and its `issuance` frame,
  `{"batch_size":N,"record":R,"seal_sequence":S}` under MSGID `issuance`,
  stamped with the record's `issued_at`;
- the action `issuance_record.seal` in the closed action table, with
  `0022`, whose trigger names it, rather than with the sealing loop: the
  table and the trigger then agree from the start, and tests can append
  the event.

The check above is "before the insert": counting the new row refuses a full
backlog without a row to roll back. Part 5a also counted again with the `id`
the insert returned and rolled the insert back over the bound; that second
check is removed (condition 9).

**Part 5b** (implemented) is the sealing loop: every server runs it,
whatever the sink's configuration, on the runtime pool. It looks for
waiting records every second, seals a full batch of 100 at once, and a
smaller one no sooner than 10 seconds after its own last seal. A batch and
its event are one transaction under the registry's time bounds;
a failure worth retrying is tried again after a second, and any other, or
the fifth in a row, raises `issuance_record.seal_failed` and is tried again
after 10 seconds. The sealer locks its records before the audit chain's
head, so the later parts must not lock records while they hold the head.
Seal events do not follow `id`
order: concurrent sealers append their batches in either order, and a record
committed late is sealed after records of larger `id`s; only the records of
one batch are in `id` order. In a `UTF8` database, which the schema
requires, every row the `CHECK`s of `0022` admit has a canonical JSON, so
none can block the batch it is in.

**Part 5c** (implemented) is delivery. The forwarder sends a seal event's
records before it, in `id` order, on one connection; records count toward the
batch's 500 messages and 1 MiB, and a group is never split. The transaction
that advances the cursor marks the records framed, and each batch of a
handover's drain marks its own under the live lease. The sealer takes, before
the unsealed rows, the undelivered rows whose `seal_sequence` is at or below
the cursor's `acked_sequence` (migration `0023` indexes them): those a sink
change skipped, those of an event a forwarder older than this part sent
without them, and those past a group's 100. No step of the reset clears a
seal. The forwarder alerts (the conditions below, as settled):

- a group whose digest is not its event's, or with more than 100 records
  (`issuance_record.seal_mismatch`, with the event's `sequence`, the records
  framed and the stubs; the event carries no count of its own), and sends it;
- a record without a frame (`issuance_record.unframeable`), which goes as a
  stub and counts as delivered: left undelivered it would be sealed again
  for ever and its age would stop issuance. It is pruned like any delivered
  row, and the sink then holds only its hash;
- the number and age of the undelivered rows with
  `audit_sink.delivery_failed`, and `issuance_record.delivery_stale` while
  the cursor advances and the oldest is more than 5 minutes old.

**Part 5d** (implemented) is retention and the alert at half the bound. The
sealing task of every server also removes the records whose `delivered_at` is
more than 30 days of 24 hours old, up to 1,000 in a transaction, looking
every 60 seconds and continuing after a full batch; replicas pruning at once
take different rows (`FOR UPDATE SKIP LOCKED`). A failure raises
`issuance_record.prune_failed`. Migration `0024` indexes `delivered_at`, and
the runtime role gains `DELETE`, which `0022`'s trigger limits. The
forwarder that holds the lease raises `issuance_record.backlog_half_bound`,
every 60 seconds while it lasts, with the undelivered rows' number and age
and the bound's, when either is at half of it. While no lease is live (no
sink, none validated, a refused handover, a digest that differs), the sealing
task of every server raises it instead, at once and every 60 seconds (a
failed look raises `issuance_record.backlog_check_failed`). Both use the
server's configured bound (condition 10).

**Conditions of the later parts** (lead, with the owner's acceptance):

1. Sealing (5b) uses the index of the unsealed rows, in `id` order,
   and appends its event and writes `seal_sequence` in one transaction.
   `delivered_at` is the database's stamp; the forwarder gives none.
2. At a sink change the reset does not clear every undelivered seal.
   Instead, the undelivered rows whose `seal_sequence` is at or below the
   cursor's `acked_sequence` may be sealed again, in batches of 100; the
   old sink's drain marks the rows it confirmed, batch by batch (one update
   at the reset could outlast its statement timeout and fail it for ever),
   and each seal group is written on one connection (5c).
3. The forwarder sends all the rows of a seal in `id` order and then the
   event. On a mismatch it alerts and never stalls; a row it cannot frame
   goes as a stub of its `id` and record hash; `delivered_at` is set only
   on the rows actually framed, a stub's included (5c).
4. No production record is inserted until sealing and delivery are in and
   every forwarder older than them has drained.
5. Alerts: the oldest undelivered row some minutes old while the cursor
   advances; the half-bound alert from the lease holder while a lease is
   live, else from every server's sealing task (one per replica a minute)
   (the lead's amendment with part 5d, not the owner's; it replaces "from
   the lease holder only"); a signing replica whose start writes a null sink
   digest stops issuance on every replica (the writer reads the row, not the
   process), which is documented and has an alert of its own.
6. Receiver rules: a group whose digest does not match, or a duplicate
   group, is alerted; `id`s need not be contiguous. After a prune or a
   reseal the sink, not the database, is the authority for what was
   issued.
7. The readers that took an instance event's `object_id` to be the
   `instance_id` were checked: the startup mirror's `change_algorithms`
   read and the cursor's `change_sink` anchor each filter on their own
   action, and a dry run's event list reads `object_id` as given, so a seal
   event, whose `object_id` is its batch's digest, is none of theirs
   (`persistence::registry::event_actions`). IR-057 was amended with the
   sealing loop (5b).
8. WP6 measures `min()` of the bound and the pruning (5d) under a
   long-running snapshot, which keeps dead index entries that both must
   skip. Measured (2027-01-01; PostgreSQL 16, 4 cores, everything cached;
   `the_bound_and_the_pruning_under_a_held_snapshot`), over 1,000,000
   records of which 900,000 were delivered while a snapshot was held:

   - the bound's query: 1 to 4 ms with no dead entries; about 200 to 300 ms
     with the 900,000 dead entries, still so just after the snapshot ended,
     and 1 to 2 ms again after a `VACUUM`;
   - a prune of 1,000 records, its delete guard running: about 7 ms, and
     about 20 ms after 200,000 more records were pruned under the same
     snapshot.

   The slow query is inside the finalize transaction's bounds, but every
   finalize pays it until a vacuum removes the entries, so a long-running
   transaction on the database slows issuance.
9. Before WP6 wires the writer in, the widening of the bound by refusals
   after the insert is fixed or accepted. Fixed: the bound is checked only
   before the insert ("When delivery fails").
10. When WP6 gives the bound a setting, the forwarder and the sealing task,
    which alert at half of it, get the same configured bound as the
    finalize transaction. The setting is
    `SKYOAUTH_ISSUANCE_MAX_BACKLOG_RECORDS` and
    `SKYOAUTH_ISSUANCE_MAX_BACKLOG_SECONDS` (README), which the forwarder
    and the sealing task take; the finalize transaction takes the same value
    when it is wired in.
11. The part that wires the writer in inserts the record as late as it can,
    does not let a client's disconnect cancel the work from the insert to
    the commit, and bounds the retries of a transaction that had inserted:
    each rolled-back insert leaves a gap the bound counts.

**The finalize core** (implemented, `service/src/finalize.rs`; the token
route, `service/src/token_route.rs`, calls it) is "Issuance" for a reusable exchange: it inserts the record after
the decision, the key check and the policy snapshot, runs in its own task so
that a caller that leaves does not cancel it, and gives the token out only
after a confirmed commit, within the client's 4 s deadline (conditions 11's
first two parts). It retries nothing; the route that calls it bounds the
retries. Its signing audiences are the enabled resource servers that allow
`wif`, read in the transaction, independently of the permit. The registry's
writers of an issuer key hold the instance key exclusive, and the database
refuses a write without it (migration `0025`).

**Conditions of the route that calls the finalize core** (lead):

1. It bounds how many finalizations run at once. The core takes what the
   caller holds for that bound and drops it when its task ends, not when the
   caller leaves.
2. It begins no transaction for a caller that has already left. The core
   does this: a caller gone by the time a connection is acquired gets none.
3. It derives `github_run` from the verified evidence, never from the
   request. The core does this: through a `github_production` binding the
   `run_id` and `run_attempt` claims must each be a decimal number from 1 to
   2^53 − 1, and an exchange without them is refused before the insert.
4. It throttles the `issuer_key.cannot_sign` alert. The core logs it at most
   once in 10 s, with the number of exchanges since the last line.

The core also applies the limit on re-exchange of a proof (`public-api.md`),
after the decision, the key check and the GitHub run and before the insert. An
exchange that fails after it still counts. The authority read comes first, so
a retry of that read is not counted twice.

The route runs as many exchanges at once as the exchange pool has
connections, answering 503 past that. It takes a permit once the request's
body is read, so a client that sends slowly holds none. The read of the
proof's source keeps it until that read ends, also when the caller leaves; the
read has the finalize transaction's server-side time bounds and a client deadline
of 10 s, past which the connection is closed. An exchange that has not begun its
transaction within 15 s is given up, with its wait for a connection; one begun
before that runs to its own deadline, so that the route does not drop a token it
recorded. It retries nothing after an insert; an authority read that failed as a
retry is run once more.

Follow-up: each replica takes `iss` from its own `SKYOAUTH_ISSUER_URL`, and
nothing yet holds the replicas of one instance to one value.
