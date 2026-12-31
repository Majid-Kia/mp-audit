# MP Audit

One audit log for all services of an [MP Core](https://github.com/panahister/mpcore) product, as NuGet packages.

MP Core records who changed what, inside each service. MP Audit brings those records together in one place, where they
can be searched.

> In development. Nothing is published yet.

| Package | Runs in | What it does | State |
|---|---|---|---|
| `MPAudit.Contracts` | Everywhere | The audit event, the digest and the receipt: C# types, JSON Schemas, payload hash | First version |
| `MPAudit.Publishing` | Each service | The relay: sends the committed records of the service, sends lost ones again, and deletes copies the log has confirmed | First version |
| `MPAudit.Collector` | One backend of the product | Checks each event, stores it once in the audit database, and notices what is missing | First version |
| `MPAudit.Collector.Kafka` | The same backend | Lets the collector receive from Kafka | First version |
| `MPAudit.AspNetCore` | The same backend | Search, record history and export over REST | First version |

## Sending the records of a service

```csharp
services.AddMPAuditPublishing<OrderingContext>(audit =>
{
    audit.Product = "shop";
    audit.Producer = "ordering";
});

// In the Wolverine configuration. Both routes must be durable. Without them and the listener the service does not start.
var topic = AuditContract.EventsDestination("shop", "ordering");
wolverine.PublishMessage<AuditEvent>().ToKafkaTopic(topic).UseDurableOutbox();
wolverine.PublishMessage<AuditDigest>().ToKafkaTopic(topic).UseDurableOutbox();
wolverine.ListenToKafkaTopic(AuditContract.ReceiptsDestination("shop")); // What the audit log answers.

// In OnModelCreating of the context, and then add a migration.
modelBuilder.ApplyMPCoreAudit(AuditTableShape.Collected);
modelBuilder.ApplyMPAuditPublishing();
```

The service must use MP Core business audit with `AuditCaptureOptions`. Wolverine's message store must be in the same
database as the audit table. If a test of the product uses `AuditCoverage`, add
`policy.NotAudited<AuditSentDigest>()` and `policy.NotAudited<AuditRepeatedRecord>()`.

**Create the topics in the pipeline of the product, and leave `AutoProvision` off.** With it, neither a service nor the
backend starts while Kafka is away. Without it they start and work, and the events wait in the database of the service.

**An event holds at most 900,000 bytes**, because Kafka refuses about a megabyte. Of a larger record the long texts are cut.
Such a text ends with its real length, the event says `"shortened": true`, and the relay logs a warning and counts it in
`mpaudit.relay.shortened`. The whole record is then only in the service, and goes with its copy. Do not audit fields that
hold documents.

**While Kafka is away, the records wait in the database of the service, and only so many of them.** The relay puts about a
thousand messages into Wolverine's outbox and leaves the rest where they are, so a long outage does not fill the memory.
A warning is logged when a record has waited for ten minutes (`WarnAfter`) or half of the limit is reached. The limit is
about 5 GB, or five million records of 1 KB (`MaxBacklogBytes`). Keep more than that free on the disk, or set it to what you
have. When it is reached:

- Every change, action and audited read that needs its record is refused with `AuditCapacityExceededException`. Answer it
  with 503. In a message handler, retry it later, or the message ends in the error queue:
  `wolverine.OnException<AuditCapacityExceededException>().ScheduleRetry(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(10), TimeSpan.FromHours(1))`.
  The audit search of a host that has reached its own limit answers 503 by itself, with `AUDIT_BACKLOG_FULL`.
- A change of a fail-open entity goes on and leaves a gap record. A tenth of the limit is kept for those.
- When enough records have left, everything is accepted again by itself. If the service was restarted during the outage,
  sending begins some seconds later, or about a minute later if it was killed: Wolverine first takes up what the old process left.

Without a limit (`null`) the disk fills up, and then PostgreSQL refuses every change, audited or not. Put an alert on
`mpaudit.relay.backlog.age` (seconds) and on `mpaudit.relay.backlog.bytes` against `mpaudit.relay.backlog.limit`. There is
also `mpaudit.relay.backlog.records`. Each replica reports the same backlog, so take the largest value, not the sum.

**The service deletes its own copy of a record 30 days after the audit log confirmed it.** From then on the record is only
in the audit log, and the local history of MP Core does not show it. Set `audit.KeepConfirmed` to another time, or to
`null` to keep every copy.

## Collecting them in one backend

```csharp
// In the Wolverine configuration, after the Kafka transport.
var audit = wolverine.AddMPAuditCollector(collector =>
{
    collector.Product = "shop";
    collector.ConnectionString = auditDatabase; // A database of its own, never one of the business.
    collector.RetentionClasses.UnionWith(["standard", "financial"]);
    collector.AddProducer("ordering", entityTypes: ["Order"]);
});
wolverine.ListenToMPAuditOnKafka(audit);
```

Create the schema in the pipeline of the product, with a database user that may change it. The running collector uses
another user, which can add events and cannot read, change or delete them. The search uses a third, which can only read,
and the legal holds a fourth. Leave out the `holdRole` when you do not use them:

```csharp
await AuditDatabase.MigrateAsync(adminConnectionString, collectorRole: "shop_audit_collector", readerRole: "shop_audit_reader", holdRole: "shop_audit_holds");
```

- An event that arrives twice is stored once.
- A message that fails a check goes to the table `mpaudit.quarantine`, byte for byte and with the reason. Watch the
  metric `mpaudit.collector.messages` with `result=quarantined`.
- While the audit database is away, the backend keeps running and the events wait in Kafka. Keep the retention of the
  topics longer than the longest outage you want to survive.
- Only the service itself may have the right to write to its topic. The topic is what proves who sent an event.
- Only this backend may have the right to write to `<product>.audit-receipts.v1`. A service deletes its copies because of
  what it reads there. Each service reads the topic as a consumer group of its own.

## Noticing what is missing

Each time a service hands over events, it also sends a digest: a number, and the ids and hashes of those events. The
numbers have no gaps. With nothing to send, it sends an empty digest every five minutes (`DigestInterval`). The collector
compares the digests with what is stored, once a minute (`CheckInterval`). After 15 minutes (`MissingAfter`) it reports:

- **an event** that a digest names and the log does not have, or has with other content,
- **a digest** whose number was skipped,
- **a service** that has said nothing at all.

It tells you in three ways: an error in the log of the host, once for each change; the metric
`mpaudit.collector.missing`, by `producer` and `kind`; and `GET /v1/audit/completeness`. Put an alert on the metric.

**Most of it repairs itself.** The collector tells each service which digests are complete, and asks for what is missing.
The service sends it again. The collector asks again after twice the time, and at least once a day. In the same way a
service repeats a digest that nobody confirmed, first after an hour (`ConfirmAfter`). What the log already has is not
stored twice. After a restore of the audit database from a backup, the services fill the hole from their own copies, as
far back as `KeepConfirmed` reaches.

What does not repair itself:

- **An event that was refused.** Look in the quarantine and repair the cause. The service keeps sending it, so it then
  arrives within a day. The quarantine keeps it once, however often it is refused for the same reason.
- **A record the service does not have any more.** Its log says so. When you accept the loss, tell the audit log as a
  database administrator, and write down why. The service then gets its confirmation and may delete its copies. A row of
  `missing_digests` stands for all digests from `number` to `through`:

  ```sql
  UPDATE mpaudit.digests SET missing = '{}' WHERE source = 'mp://shop/ordering' AND number = 41;
  DELETE FROM mpaudit.missing_digests WHERE source = 'mp://shop/ordering' AND number = 42;
  ```

- **A service that is silent.** One that is switched off on purpose is reported too, and `complete` stays `false`. When it
  is gone for good, check that nothing of it is missing, and deploy the backend without its `AddProducer`. Then take it out
  as a database administrator. Its events stay in the log:

  ```sql
  DELETE FROM mpaudit.producers WHERE source = 'mp://shop/old';
  DELETE FROM mpaudit.digests WHERE source = 'mp://shop/old';
  DELETE FROM mpaudit.missing_digests WHERE source = 'mp://shop/old';
  ```

If you do not want to wait, `IAuditResend` in the service sends digests and their records again at once, by number:
`await auditResend.ResendAsync([41, 42])`. MP Audit brings no endpoint for it.

What it cannot see:

- The check starts at the audit table of the service. A record that was changed or deleted there before it was sent is
  not noticed.
- The collector cannot read the events, so it compares the digests with the list of what it stored
  (`mpaudit.identities`). An event that somebody removes from `mpaudit.events` alone is not noticed.

## Searching the log

```csharp
services.AddMPAuditApi(api =>
{
    api.ConnectionString = auditDatabaseForReading; // The readerRole. The owner of the tables is refused.
    api.AllowRole("auditor", AuditOperations.Search | AuditOperations.History | AuditOperations.Export);
    api.PlatformRoles.Add("platform-auditor");      // Also sees events that belong to no tenant.
    api.AddDimension("city", claim: "city_ids");    // Optional: narrows what a caller sees inside a tenant.
});

app.MapMPAudit(); // After UseAuthentication and UseAuthorization.
```

The host brings MP Core's bearer security: `AddMPCoreBearerAuthentication`, `AddMPCoreAuthorization` and, for a
multi-tenant product, `AddMPCoreTenancyFromClaim`. For a single-tenant product set `SingleTenantId` instead.

| Request | Returns |
|---|---|
| `GET /v1/audit/search` | Events, newest first. Filters: `from`, `to`, `producer`, `module`, `category`, `action`, `outcome`, `actor`, `client`, `entityType`, `entityId`, `traceId` |
| `GET /v1/audit/history?producer=&entityType=&entityId=` | The events of one record in the order of its versions, and which versions are missing |
| `GET /v1/audit/export?from=&to=` | The same filters as a search; one event as JSON on each line, or a table with `format=csv` |
| `GET /v1/audit/quarantine`, `GET /v1/audit/quarantine/{id}` | The messages the collector refused, and one of them with its content. Filters: `destination`, `reason`, `from`, `to` |
| `GET /v1/audit/completeness` | For each service, whether everything it sent has arrived, and what has not |

- Search and history return pages: `limit` up to 200, and `next` from the answer as `cursor`.
- `from` is included and `to` is not. A time without an offset is UTC.
- A page of a large log is fast, and so is a search for a record, a person (`actor`) or a `traceId`. Another filter that finds
  almost nothing reads all events of the period, so give `from` and `to` with it. After 15 seconds the search ends with 504.
- A filter that does not exist is refused. Ignoring it would return more than was asked for.
- Tenants are separated twice: by the query, and by row-level security in PostgreSQL.
- Every search, history and export is recorded before its data is returned, with the business audit of the host
  (`AddMPCoreAudit`). To find those records in the audit log, make the host a producer as well, with
  `mayUsePlatformScope: true` when it has platform roles.
- An export that breaks off cuts the connection. A client that reports success has the whole file.
- The CSV form is for a spreadsheet. A value that begins like a formula gets an apostrophe in front, because a
  spreadsheet would run it. The JSON lines are the exact form.
- `AuditOperations.Quarantine` opens the refused messages. They may belong to any tenant, whatever they say, so in a
  multi-tenant product the caller also needs one of the `PlatformRoles`. The same goes for `AuditOperations.Completeness`.

### Letting the owning service decide who sees a record's history

```csharp
api.AskHistoryOwner("ordering", new Uri("https://ordering.internal/audit-permission"));
api.HistoryByRoleOnly("shipping"); // Without such an endpoint. A producer that is not named is then closed.
```

Before the history of an order is shown, the audit log posts `{"entityType":"Order","entityId":"42"}`
(`AuditHistoryQuestion`) to that address, with the bearer token of the caller. The service answers with status 200 and
`{"allowed":true}`, or `{"allowed":true,"visibleFields":["Status"]}` to show a part (`AuditHistoryAnswer`).

- A refusal is 403 for the caller. No usable answer within two seconds is 503. Nothing is remembered between requests.
- With `visibleFields`, the other fields, the reason, the metadata, the access labels and the hash are left out, and the item says
  `"reduced": true`.
- The token goes only to that address, over HTTPS, and no redirect is followed. Your service must accept its audience.
- **A search and an export do not ask the owner.** Give a role that the owner is to limit only `AuditOperations.History`.
- Answer for deleted records too, so keep what you need to decide it.

## Legal holds

```csharp
api.UseLegalHolds(holds =>
{
    holds.ConnectionString = auditDatabaseForHolds; // The holdRole.
    holds.Product = "shop";
    holds.RetentionClass = "financial";             // The longest class of the product, for the events about the holds. The collector must have it.
});
api.AllowRole("legal-hold-requester", AuditOperations.RequestHolds);
api.AllowRole("legal-hold-approver", AuditOperations.ApproveHolds);
api.AllowRole("auditor", AuditOperations.Search | AuditOperations.History | AuditOperations.Export | AuditOperations.ViewHolds);
```

| Request, under `/v1/audit/legal-holds` | Does |
|---|---|
| `POST` | Asks for a hold: `selector`, `caseReference`, `reason`, `authority`, `reviewDate`, and optionally `documentReference` and `platform` |
| `POST /{id}/approve`, `POST /{id}/reject` | Decides the open request: `request` is its id; `note`, required to reject |
| `POST /{id}/change` | Asks for another `selector`, with a `reason` |
| `POST /{id}/release` | Asks to end the hold, with a `reason` and a `closingReference` |
| `GET`, `GET /{id}`, `GET /{id}/events` | The holds (`state`, `reviewDue=true`), one with all its requests, and the events it covers |

- A selector has `producer`, `entityType`, `entityIds`, `from`, `to`, `actor`, `traceId` and `includeRelated`. Its fields
  narrow each other, and it also covers events that arrive later.
- The answer to a request says how many stored events the selector covers (`matches`). It counts only those the caller may
  see, so with access dimensions the hold may cover more.
- Whoever asks cannot approve. The API checks it, and so does the database. Service accounts can do neither.
- A change or a release counts only after its approval. Until then the hold stays as it was.
- Each step and its event in the audit log are stored together. The event names the hold, not its case or its reason.
- A hold never ends by itself. On the review date it only appears under `reviewDue=true`.
- **Nothing removes events from the audit log yet**, so a hold does not have to stop anything yet. Whatever removes them
  later must ask the holds first. If you remove partitions by hand, look at the holds before you do.

## Build and test

MP Core 1.1.0 is not published yet, so the build uses a checkout of MP Core at `../mp/mpcore`. Another place:
`-p:MPCoreRoot=<path>`. Published packages: `-p:MPCoreSource=NuGet`. The checkout must contain the fix of
`Microsoft.Bcl.Cryptography` (GHSA-jhxf-6qff-p2jg); without it the restore stops with NU1903.

```bash
./eng/test.sh
```

It needs Docker, for PostgreSQL and Kafka.

## Licence

[Apache-2.0](LICENSE)
