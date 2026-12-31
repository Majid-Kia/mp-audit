# MP Audit

One audit log for all services of an [MP Core](https://github.com/panahister/mpcore) product, as NuGet packages.

MP Core records who changed what, inside each service. MP Audit brings those records together in one place, where they
can be searched.

> In development. Nothing is published yet.

| Package | Runs in | What it does | State |
|---|---|---|---|
| `MPAudit.Contracts` | Everywhere | The audit event: C# types, JSON Schema, payload hash | First version |
| `MPAudit.Publishing` | Each service | The relay: sends the committed records of the service | First version |
| `MPAudit.Collector` | One backend of the product | Checks each event and stores it once in the audit database | First version |
| `MPAudit.Collector.Kafka` | The same backend | Lets the collector receive from Kafka | First version |
| `MPAudit.AspNetCore` | The same backend | Search, record history and export over REST | First version |

## Sending the records of a service

```csharp
services.AddMPAuditPublishing(audit =>
{
    audit.Product = "shop";
    audit.Producer = "ordering";
});

// In the Wolverine configuration. The route must be durable; without it the service does not start.
wolverine.PublishMessage<AuditEvent>()
    .ToKafkaTopic(AuditContract.EventsDestination("shop", "ordering"))
    .UseDurableOutbox();
```

The service must use MP Core business audit with `AuditCaptureOptions` and map its table with
`ApplyMPCoreAudit(AuditTableShape.Collected)`. Wolverine's message store must be in the same database as the audit table.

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
another user, which can add events and cannot read, change or delete them. The search uses a third, which can only read:

```csharp
await AuditDatabase.MigrateAsync(adminConnectionString, collectorRole: "shop_audit_collector", readerRole: "shop_audit_reader");
```

- An event that arrives twice is stored once.
- A message that fails a check goes to the table `mpaudit.quarantine`, byte for byte and with the reason. Watch the
  metric `mpaudit.collector.messages` with `result=quarantined`.
- While the audit database is away, the backend keeps running and the events wait in Kafka. Keep the retention of the
  topics longer than the longest outage you want to survive.
- Only the service itself may have the right to write to its topic. The topic is what proves who sent an event.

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
| `GET /v1/audit/export?from=&to=` | The same filters as a search; one event as JSON on each line |

- Search and history return pages: `limit` up to 200, and `next` from the answer as `cursor`.
- `from` is included and `to` is not. A time without an offset is UTC.
- A filter that does not exist is refused. Ignoring it would return more than was asked for.
- Tenants are separated twice: by the query, and by row-level security in PostgreSQL.
- Every search, history and export is recorded before its data is returned, with the business audit of the host
  (`AddMPCoreAudit`). To find those records in the audit log, make the host a producer as well, with
  `mayUsePlatformScope: true` when it has platform roles.
- An export that breaks off cuts the connection. A client that reports success has the whole file.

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
