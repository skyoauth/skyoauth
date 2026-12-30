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

## Why the audit chain does not fit

Every audit append locks the one chain-head row, so all issuance would wait
on it (the effect on throughput is inferred, not measured). The IR-056
envelope is fixed by its hash and has no member for `kid`, `jti`, audience or
subject. The audit chain stays as it is.

## What the sink can confirm

The forwarder knows a batch arrived only when the receiver answers its
`close_notify` ("Reading and forwarding" of its proposal): delivery is at
least once, per connection, and a message has no acknowledgement of its own.
So a token request cannot practically wait for the sink to confirm its
record. What can happen before the signature is a durable record that the
server then delivers.

## The record

**(pick)** A table `issuance_record`, one row for each signature the server
is about to make:

| Column | Content |
| --- | --- |
| `id` | the row's identity |
| `issued_at` | the token's `iat` |
| `expires_at` | its `exp` |
| `kid` | the key that signs |
| `jti`, `tenant_id`, `grant_id`, `mode` | as in the claims |
| `sub`, `act_sub`, `audience` | as in the claims; `act_sub` is null for a direct token |
| `policy_revision_id` | as in the claims |
| `stream_sequence`, `prev_hash`, `hash` | null until the forwarder sends the row |

It holds no token, signature, proof or key material, and no scope or
constraint: `policy_revision_id` names those.

The row is inserted in the finalize transaction (WP6, WP9), with the active
key's `kid`, and the signature is made only after the commit. The signer
takes the `kid` of the record and refuses if that key may no longer sign. So
an honest server makes no signature without a committed record. A crash
after the commit leaves a record of a token never sent, which over-reports
and is harmless. Inserts take no shared lock beyond the transaction's own.

The runtime role may insert and select, and may update only the three stream
columns, once. A trigger refuses any other change. This needs a migration
(the next free number when it is written).

## Delivery and tamper detection

**(pick)** The forwarder of the audit sink carries a second stream over the
same configured endpoint, with `MSGID` `issuance`, under a lease of its own:

- it takes committed rows that have no `stream_sequence`, gives each the
  next sequence number and the hash
  `SHA-256("skyoauth.issuance.v1" 0x00 prev_hash JCS(record))`, then sends
  the batch. A row is given its number once, so a resend carries the same
  number and hash;
- the chain is built at delivery, not at issuance, so issuance never waits
  on a chain head, and rows that commit out of order leave no gap;
- the heartbeat carries this stream's head as well.

A receiver that checks the linkage against an anchor it holds finds a record
altered, removed or reordered **after** it was numbered. It cannot find a row
that never reached the database, or one removed or altered before it was
numbered: whoever controls a token-issuing replica or can write to the
database can do either. That is within the risk OQ-TM-16 accepts for v0.1;
the key's custody, not the log, is what limits such an attacker.

## When delivery fails

Issuance goes on while the record can be committed: the database row is the
local append-only record, delivery resumes where it stopped, and the server
alerts as for the audit stream (`audit_sink.delivery_failed`, with the lag of
this stream). If the row cannot be committed, the request is refused as
unavailable (OQ-ERR-7) and nothing is signed. This is the owner's choice 1
below.

A sink that is no longer configured after keys were published is the same
case: rows accumulate, and the server alerts at start and every 60 seconds.

## Retention

**(pick)** A delivered row is kept for 30 days, then removed by a
maintenance step that runs with a role of its own, not the runtime role. An
undelivered row is never removed. The owner's choice 3 below.

## For the owner

1. **A sink outage.** Default: issue, keep the record in the database, alert,
   deliver later. This matches what OQ-TM-12 rules for key operations.
   Alternatives: refuse issuance once the oldest undelivered record is older
   than a bound (an outage of the sink then stops all workload exchange
   after that time); or refuse whenever delivery is failing.
2. **What "logs every signature to the external sink" means.** Default: a
   record committed before the signature and delivered to the sink at least
   once, later. The alternative, confirmed delivery before each signature,
   needs a sink protocol with an acknowledgement per message, which syslog
   over TLS does not have.
3. **How long delivered records stay in the database.** Default: 30 days.
   Alternatives: keep them all; or remove them as soon as they are
   delivered.

## Amendments when implemented

Tasks T20.2, T50.6 and §3 (the table), design §6 (OQ-TM-16) and the threat
model's public-signer rows state the record-then-deliver reading; the audit
sink proposal gains the second stream; the migrations README the table and
its grants; the decision record the work: the table and its insert with WP6,
the stream and the retention step before the WP6 gate.
