# Spike 1: how audit events leave a service, and how the collector stores them

Date: 2026-12-29. Status: **accepted**, 2026-12-29.
Answers HLD v2.0 section 16.1 (spike 1), decision AD-08, risk R-01 and dependency D-01.

## Decision

1. **AD-08: use a relay that feeds Wolverine's outbox.** Capture writes only the local audit row, in the
   business transaction. A background relay in each service reads committed rows and hands them to
   Wolverine's durable outbox, which sends them to Kafka. Capture never publishes a message itself.
2. **Section 5.4: the collector uses its own connection and its own transaction** on the audit database. It
   asks the host for nothing: no `DbContext`, no `IUnitOfWork`. This works inside a backend that already has both.

## Why not publish straight from capture

Publishing directly through Wolverine's outbox passed every test on the normal handler path. It failed in three
cases, and the relay passed all three:

| Case | Direct outbox | Relay |
|---|---|---|
| A save outside a Wolverine handler is rolled back | The event is sent anyway: the audit log records a change that never happened | Nothing is sent |
| The same, with the context enrolled in the outbox by hand, and the caller commits its own transaction | The message is stored, but not sent until that process dies and another recovers it | Sent |
| A fail-open row is written, but its message cannot be stored | The row is rolled back and a gap recorded, yet the event is still sent: the log holds both | The business save is unaffected; the relay retries and the event arrives once |

Each could perhaps be worked around separately. The relay removes the cause: only a committed row can become a message.

What the relay costs: a poll (100 ms in the spike), one more write per event, and a background worker in every
service from level 1.

## Results against the pass criteria

Every criterion was tested in both modes, with real processes that were killed, on PostgreSQL 17.6, Kafka 4.0.0,
MP Core 1.0.1 and Wolverine 6.31.0.

| # | Criterion | Relay | Direct outbox |
|---|---|---|---|
| 1 | Rollback leaves no success event and no message | Pass | Pass in handlers; **fails** outside them unless enrolled by hand |
| 2 | A committed capture survives broker downtime and a killed producer | Pass | Pass |
| 3 | The attempt record survives the business rollback | Pass | Pass |
| 4 | Replicas and crashes: nothing missing, nothing stored twice | Pass | Pass |
| 5 | Delivery classes behave as documented under failure | Pass, with the two corrections below | **Fails** for fail-open when the message cannot be stored |
| 6 | The collector does not touch the host's transaction | Pass | Not affected by the mode |

For criterion 4, two producers and two collectors were killed three times under load; the saved and stored event
ids matched exactly. Crashes after the broker's acknowledgement, and between the collector's commit and its
offset, were each forced separately.

Two controls show that the tests can fail. Without the identity registry, the same crash stores an event twice.
With a Kafka route that is not marked durable, a broker outage plus a kill loses committed events.

## Corrections the HLD needs

All six are written into HLD v2.1.

1. **13.2, gap record.** The HLD writes it after the commit, on another connection. A crash in between would leave
   a gap that nobody sees. Write it in the same transaction, after returning to the savepoint. The spike does
   this, and exactly one gap record results. (The HLD's version was not built; this is reasoning.)
2. **13.1 and 13.2, full storage.** Fail-open does not survive a "disk full" error. Npgsql closes the connection
   on PostgreSQL error classes 53, 58 and XX, so the savepoint is lost and the business change fails. The error was
   simulated; no disk was filled. A separate tablespace would not help, because it raises the same error. MP Audit
   needs its own size limit that raises an ordinary error, with room kept for gap records. **Not built or tested.**
3. **13.2, fail-open rows "with their outgoing messages".** With the relay there are no messages to save there.
4. **5.4, audit database outage.** With default error handling, events move to the host's dead-letter table and
   need a manual replay. The collector package must bring its own "wait and retry" rule. With it, an outage, a
   collector killed while waiting, and an outage longer than Kafka's poll limit (shortened to 7 s) all lost nothing.
   *Correction, 2026-12-29:* the spike's rule (`DeferAsync`) nests one call deeper on each try, and a longer outage ends
   in a stack overflow. `MPAudit.Collector` retries in a loop instead. Do not copy the spike's rule.
5. **Startup checks.** The publishing package should refuse to start if its route is not durable.
6. **Consumer group.** It must contain the product key. A fixed name makes products on one broker disturb each other.

## Also worth knowing

- With Wolverine's default settings, events held by a killed producer were sent again after 67 to 80 seconds. The
  other tests shorten those periods.
- **Tiffin:** its Kafka routes in ordering, dispatch, restaurants, media and access do not call `UseDurableOutbox()`;
  its RabbitMQ routes do. The control above lost events with the same kind of route. Tiffin itself was not tested.
- **MP Core 1.0.1:** `MPCore.Security.AspNetCore` brings in `Microsoft.Bcl.Cryptography` 10.0.2, which has a known
  high-severity advisory (GHSA-jhxf-6qff-p2jg). A project that treats warnings as errors cannot restore. With that
  advisory allowed, a copy of Tiffin's ordering service built on 1.0.1 and passed its 50 tests.

## Limits of this spike

- The producer is a small service wired like Tiffin's ordering, not ordering itself, which needs Keycloak,
  RabbitMQ and two other services.
- Not measured: throughput, ordering of events, growth of the local table, several products on one broker.
- Not covered: identity events, archive, digests and the CloudEvents mapping.
- Early full runs had failures: three, then one, then two and two. The first three were the direct outbox's
  and Npgsql's behaviour described above. The rest were in the tests: a setup race, too many groups at once, a
  timing assumption, and one consumer group shared by all tests. In the last case the events were found in the broker.
  After those fixes, two full runs in a row passed 56 of 56.

## Run it again

```bash
docker compose -p mpaudit-spike1 up -d --wait && ./run-tests.sh
```

The code is throwaway. Keep the scenarios, not the implementation.
