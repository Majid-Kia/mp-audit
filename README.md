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
| `MPAudit.Collector.RabbitMQ` | The same backend | The same from RabbitMQ | First version |
| `MPAudit.Identity.Keycloak` | The same backend | Also collects the events of Keycloak: sign-ins, failures, changes by administrators | First version |
| `MPAudit.Integrity` | The same backend, or one of its own | Seals the events, and finds one that was changed, added or taken away. Copies them to an archive and the seals to a ledger | First version |
| `MPAudit.AspNetCore` | The same backend | Search, record history and export over REST | First version |
| `MPAudit.Grpc` | The same backend | The same over gRPC | First version |
| `MPAudit.Cli` | The pipeline of the product | The `mpaudit` command: the audit profile, the audit database, legal holds and verification | First version |
| `MPAudit.Testing` | The tests of each service | Finds a field nobody decided on, a secret in a record, and a record the audit log would refuse | First version |

## Sending the records of a service

```csharp
services.AddMPAuditPublishing<OrderingContext>(audit =>
{
    audit.Product = "shop";
    audit.Producer = "ordering";
    audit.Capture = capture; // The same action as in AddMPCoreAudit, so that the audit log can compare it with the profile.
});

// In the Wolverine configuration. Both routes must be durable. Without them and the listener the service does not start.
var topic = AuditContract.EventsDestination("shop", "ordering");
wolverine.PublishMessage<AuditEvent>().ToKafkaTopic(topic).UseDurableOutbox();
wolverine.PublishMessage<AuditDigest>().ToKafkaTopic(topic).UseDurableOutbox();
wolverine.ListenToKafkaTopic(AuditContract.ReceiptsDestination("shop")); // What the audit log answers.

// In OnModelCreating of the context, and then add a migration.
modelBuilder.ApplyMPCoreAudit(AuditTableShape.Collected);
modelBuilder.ApplyMPAuditPublishing();

// At the end of that migration.
migrationBuilder.ProtectMPAuditRecords();
```

**With `ProtectMPAuditRecords` PostgreSQL refuses to change or delete an audit record that waits in the service.** Only the
relay can mark it as sent, and delete it after its confirmation. It stops mistakes and careless repairs. It does not stop
somebody who knows it, nor the owner of the table, so run the service with another database user than its migrations. Without
it the service starts and logs a warning.

The service must use MP Core business audit with `AuditCaptureOptions`. Wolverine's message store must be in the same
database as the audit table. If a test of the product uses `AuditCoverage`, add
`policy.NotAudited<AuditSentDigest>()` and `policy.NotAudited<AuditRepeatedRecord>()`.

**`ExecuteUpdate` and `ExecuteDelete` of Entity Framework Core are not recorded.** They pass MP Core's audit. Load the rows and
save them instead.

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
the legal holds a fourth, and the removal of old events a fifth. Leave out those you do not use:

```csharp
await AuditDatabase.MigrateAsync(adminConnectionString, collectorRole: "shop_audit_collector", readerRole: "shop_audit_reader",
    holdRole: "shop_audit_holds", removalRole: "shop_audit_removal");
```

Or with the `mpaudit` command, which takes the connection string from the variable `MPAUDIT_DATABASE`:

```bash
mpaudit db migrate --collector shop_audit_collector --reader shop_audit_reader --holds shop_audit_holds --removal shop_audit_removal
```

- An event that arrives twice is stored once.
- A message that fails a check goes to the table `mpaudit.quarantine`, byte for byte and with the reason. Watch the
  metric `mpaudit.collector.messages` with `result=quarantined`.
- While the audit database is away, the backend keeps running and the events wait in Kafka. Keep the retention of the
  topics longer than the longest outage you want to survive.
- Only the service itself may have the right to write to its topic. The topic is what proves who sent an event.
- Only this backend may have the right to write to `<product>.audit-receipts.v1`. A service deletes its copies because of
  what it reads there. Each service reads the topic as a consumer group of its own.

### RabbitMQ instead of Kafka

```csharp
// In the backend with the collector.
wolverine.ListenToMPAuditOnRabbitMq(audit);

// In each service.
var destination = AuditContract.EventsDestination("shop", "ordering");
var receipts = AuditContract.ReceiptsDestination("shop");
wolverine.PublishMessage<AuditEvent>().ToRabbitQueue(destination).UseDurableOutbox();
wolverine.PublishMessage<AuditDigest>().ToRabbitQueue(destination).UseDurableOutbox();
wolverine.ConfigureRabbitMq().BindExchange(receipts, ExchangeType.Fanout).ToQueue(receipts + ".ordering");
wolverine.ListenToRabbitQueue(receipts + ".ordering");
```

- Each producer has a durable queue. The receipts go to a fanout exchange, and **each service needs a queue of its own bound
  to it**. If two services shared one, each would get only a part.
- The backend may be a producer too. It then sends to an exchange that is bound to its queue, not to the queue itself.
- Wolverine does not wait for RabbitMQ to confirm a message, so a broker that crashes may lose some. The digests notice it and
  the service sends them again.
- Only the service itself may have the right to write to its queue, as with a topic.

### The events of Keycloak

Who signed in, who failed to, and what an administrator changed. Keycloak needs an event listener that writes to Kafka, in the
format of `identity.user-event.v1` and `identity.admin-event.v1`.

```csharp
collector.IdentityEvents.Topics.Add("shop.identity.user.v1");
collector.IdentityEvents.Topics.Add("shop.identity.admin.v1");
collector.IdentityEvents.RetentionClass = "security";
collector.IdentityEvents.TenantOfRealm = realm => null; // Only with a realm for each tenant.

wolverine.ListenToMPAuditOnKafka(audit).ListenToKeycloakOnKafka(audit);
```

- They are found under the producer `identity`, and the category `identity`. Without a tenant for the realm they belong to the
  platform, and only the `PlatformRoles` see them.
- The address of the user is not stored: it is personal, and an event cannot be changed later. A keyed hash of it, if Keycloak
  sends one (`ipAddressHmac`), is stored.
- Keycloak sends no digests. **An event that gets lost on the way to Kafka is not noticed.**

## One file for the whole product: the audit profile

What is particular to the audit log of a product can stand in one file, which is reviewed like code. It replaces the calls
that name services, roles, tenants and retention classes. One file for each environment, for example:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/Majid-Kia/mp-audit/main/src/MPAudit.Collector/Schemas/audit-profile.v1.schema.json
schema: mpaudit.profile/v1
product:
  key: shop
  environment: production
tenancy:
  mode: multi-with-platform   # Or multi, or single with a defaultTenant.
  tenantClaim: tenant_id
  platformScope:
    readRoles: [platform-auditor]
access:
  roles:
    auditor: [search, history, export]
    platform-auditor: [search, quarantine, completeness]
  dimensions:                 # Optional.
    - name: city
      claim: city_ids
      frequent: true          # Most searches ask for it, so it gets an index. See "Searching the log".
historyPermission:            # Optional. Without it the role alone decides.
  mode: owner-callback
retention:
  classes:                    # Years, months and days: P1Y, P18M.
    standard: P1Y
    financial: P5Y
  default: standard
  removal: off                # Or on. See "Removing old events" before you turn it on.
  holdRule: copy-with-proof   # Or partition.
legalHold:                    # Optional.
  roles:
    request: legal-hold-requester
    approve: legal-hold-approver
    view: [auditor]
  releaseGrace: P30D
localRecords:                 # Optional. What each service keeps in its own database.
  keepConfirmed: P30D
  maxBacklogBytes: 5000000000
identityEvents:               # Optional. The events of Keycloak.
  adapter: keycloak
  topics: [shop.identity.user.v1, shop.identity.admin.v1]
  retentionClass: standard
adoption:                     # Optional. 1 collects, 2 also seals, 3 also has an archive and a ledger.
  level: 2                    # A host that lacks a part of its level does not start.
integrity:                    # Optional. For MPAudit.Integrity; the host adds it and gives it the key.
  batch: { maxEvents: 10000, maxAge: PT1M }
  verifyEvery: P1D
failurePolicy:                # Optional.
  failOpenAllowed:            # Whose changes are saved also when they cannot be recorded. No other entity may be.
    - entity: OrderView
      approvedBy: SEC-REVIEW-0001
  alwaysClosed: [Order]
  gapAlertPerHour: 10
masking:                      # Optional.
  words: [password, token, secret]
targets:                      # Optional. When being late is a reason for an alert.
  sealingDelay: PT7M
producers:
  - name: ordering
    entityTypes: [Order, OrderLine, OrderView]
    historyEndpoint: https://ordering.internal/audit-permission
    localRecords:
      keepConfirmed: P7D      # A busy service.
  - name: audit-backend       # The backend itself, so that searches are in the log too.
    entityTypes: []
    scopes: [tenant, platform]
    historyByRole: true
```

The backend with the collector and the search reads it, and does not start when something in it is wrong. The error lists
the wrong values with their lines, or else the parts that do not fit together. Connection strings are never in it:

```csharp
// The file must be in the output: <Content Include="audit-profile.yaml" CopyToOutputDirectory="PreserveNewest" />
var profile = AuditProfile.Load(Path.Combine(AppContext.BaseDirectory, "audit-profile.yaml"));

services.AddMPCoreTenancyFromClaim(profile.TenantClaim!); // Not for a single-tenant product.
services.AddMPAuditApi(api =>
{
    api.UseProfile(profile).ConnectionString = auditDatabaseForReading;
    api.UseLegalHolds(holds => holds.ConnectionString = auditDatabaseForHolds); // Only with legalHold in the file.
});
var audit = wolverine.AddMPAuditCollector(collector => collector.UseProfile(profile).ConnectionString = auditDatabase);
```

**A service does not read the file.** The pipeline of the product writes the settings of each service with the `mpaudit`
command, and the service takes them from its configuration:

```bash
mpaudit profile validate audit-profile.yaml            # In the pipeline, before anything is deployed.
mpaudit profile render audit-profile.yaml ordering > appsettings.mpaudit.json
```

```csharp
builder.Configuration.AddJsonFile("appsettings.mpaudit.json");
var settings = builder.Configuration.GetSection("MPAudit");
void Capture(AuditCaptureOptions capture) => settings.GetSection("Capture").Bind(capture);
services.AddMPCoreAudit<OrderingContext>(AuditList.Declare, Capture);
services.AddMPAuditPublishing<OrderingContext>(audit =>
{
    settings.GetSection("Publishing").Bind(audit);
    audit.Capture = Capture;
});
```

- What code adds comes on top of the file. A reviewer who is to rely on the file must know that there is no such code.
- The events about legal holds get the class with the longest period.
- With `removal: on`, the collector also needs `collector.Removal.ConnectionString`.
- Which fields are audited is not in the file. It is the audit list in the code of each service.
- **`masking.words` does nothing by itself.** `render` writes them as `MaskedWords`, and each service must pass them to
  `MaskByWholeWords` of MP Core in its audit list. The audit log does not notice when a service does not.
- `delivery`, `capacity` and other parts of the design that are not built yet are refused, and so is a name that is not known.
  A file never promises something that does not happen.

**The audit log compares each service with the file.** The digests say what the service really uses: the default tenant, the
default retention class, `localRecords`, and which entities are fail-open or must never be. A difference is an alert, the
metric `mpaudit.collector.missing` with `kind=settings`, and `settingsDiffer` in `GET /v1/audit/completeness`. The events of
the service are still stored. A service without `audit.Capture` is reported too, because the log cannot know a part of it.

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
  (`mpaudit.identities`). An event that somebody removes from `mpaudit.events` alone is noticed only when the log is sealed.

## Alerts

```csharp
services.AddSingleton<IAuditAlertHandler, SendToTheOnCallChannel>(); // Yours: a mail, a chat message, a ticket.
```

| Kind | When |
|---|---|
| `quarantine` | The log refused messages of a service |
| `capture-gap`, `many-capture-gaps` | A service saved a change it could not record; it did so more often in one hour than `GapAlertPerHour` (10) |
| `missing-events`, `missing-digests`, `silent` | See "Noticing what is missing" |
| `settings` | A service works with other settings than the audit profile |
| `hold-review` | The review date of a legal hold has come. The audit log also gets an event for it |
| `sealing-late`, `archive-late` | New events wait too long for their seal, or for their copy at level 3 |
| `not-intact` | A stored event or a seal is not what was signed |

- The same trouble raises one alert in an hour, with how often it happened so far.
- An alert is stored first and passed on by one of the replicas. When your handler throws, the alert comes again after a
  minute, and then ever later. So one may come twice. The log of the host names each failure. After a day it is given up.
- Without a handler nobody is told: the alerts are then only in the table `mpaudit.alerts`, which keeps them for 90 days.
- **What does not run raises no alert.** When the backend or the audit database is down, only your monitoring notices.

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
- An access dimension with `frequent: true` in the audit profile gets an index, from
  `mpaudit db migrate --profile audit-profile.yaml`. PostgreSQL builds it while the collector waits, so do it early or at night.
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

### The same over gRPC

```csharp
builder.Services.AddGrpc().AddMPCoreFailureHandling().AddMPAudit(); // And AddMPAuditApi as above.
app.MapMPAuditGrpc();
```

`Search`, `History` and `Export` of the service `mpaudit.v1.AuditLog` have the same roles, filters and limits as the REST
API, and each read is recorded in the same way. The file `mpaudit/v1/audit_log.proto` is in the package, under `protos`, and
so is a client for .NET.

- An event is JSON text in `event_json`, exactly what the service sent, so that its hash can be checked.
- An export is whole only when the call ends with the status OK.
- A filter from a newer contract that this version does not know is refused.
- A client in .NET takes answers up to 4 MB. For large events ask for fewer (`limit`) or raise `MaxReceiveMessageSize`.
- The quarantine, the completeness and the legal holds are only in the REST API.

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
- A hold never ends by itself. On the review date it appears under `reviewDue=true`, and an alert and an event say so.
- The removal of old events asks the holds first. If you remove partitions by hand, look at the holds before you do.

## Removing old events

**It is off until you turn it on, and what it removes does not come back.** Ask whoever is responsible for the law first:
how long each class must be kept, and which holds must be approved before the first run. That run removes everything whose
period has passed already.

```csharp
collector.Removal.Enabled = true;
collector.Removal.ConnectionString = auditDatabaseForRemoval; // The removalRole.
collector.Removal.Periods["standard"] = "P1Y";                // A class without a period is kept for ever.
collector.Removal.Periods["financial"] = "P5Y";
```

With an audit profile, `retention.removal: on` does it, and only the connection string stays in the code.

- Events go by whole months, one retention class at a time. The period begins at the end of the month, so an event of 3 March
  2026 in a class of one year is removed on 1 April 2027 or a day later: the backend looks once a day (`Interval`).
- **What a legal hold covers stays**, also after its period, and is found as before. The other events of that month go. With
  `HoldRule = Partition` the whole month stays instead, with the events of every tenant.
- A hold counts from its approval. A request that nobody has approved protects nothing.
- A released hold still keeps its events for 30 days (`ReleaseGrace`), so that a release by mistake can be put right.
- In doubt nothing is removed. If a hold cannot be read, the run stops, the log says so, and
  `mpaudit.collector.removal.failures` goes up. Put an alert on it. If a hold is approved at the same moment, or the month is
  being read, the removal gives way and tries again within 15 minutes.
- A shorter period does not touch months that have ended while removal was on: for them the longer one counts, of the period
  then and the period now. A longer period counts at once.
- An event that arrives for a removed month goes to the quarantine, as `month-removed`. It does not count as missing.
- The table `mpaudit.removals` records each removal: the month, the period, how many events there were, how many stayed, and
  which holds were asked. The audit log itself gets an event for each hold that keeps events beyond their period
  (`audit.hold.events-kept`), and when it does not any more (`audit.hold.events-given-up`).
- The history of a record begins later when its first months are gone. Where a hold kept only a part, `missingBefore` also
  names versions that were removed.
- Only the user of the removal can remove events, and only through functions of the database that check the period, the record
  and the holds. A backup still has what was removed, so its own retention must fit.

## Sealing the log

Without it, whoever may write to the audit database can change an event, and nobody sees it. With it the change is found.

```csharp
services.AddMPAuditIntegrity(integrity =>
{
    integrity.Product = "shop"; // Or integrity.UseProfile(profile).
    integrity.ConnectionString = auditDatabaseForSealing;
    integrity.ReaderConnectionString = auditDatabaseForReading;
    integrity.Signer = new FileAuditSigner("/run/secrets/audit-signing.pem");
    integrity.PublicKeys.Add(AuditPublicKey.FromFile("audit-signing.pub")); // Later also the keys of the past.
});
```

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out audit-signing.pem
openssl pkey -in audit-signing.pem -pubout -out audit-signing.pub
mpaudit db migrate --sealer shop_audit_sealer   # Starts the sealing, also of the events that are there already.
mpaudit verify audit-signing.pub                # With MPAUDIT_DATABASE as the user of the search.
```

On a Mac, one key in about 250 is refused as "not an EC key": the `openssl` of macOS drops a leading zero. Make another one.

**It cannot be switched off again** without looking like a loss, so decide first.

- Every minute the new events are put into batches. The hash of a batch covers its events and the batch before, and a signed
  checkpoint covers all new batches and the checkpoint before.
- Once a day the backend verifies the whole log, and `mpaudit verify` does so at any time. It finds an event that was changed,
  added or deleted, also when only a search column was changed, and a batch, a checkpoint or a record of a removal that is not
  the one that was signed. It names each. Put an alert on `mpaudit.integrity.problems` and on `mpaudit.integrity.failures`.
- **Write down the last checkpoint from time to time, outside the audit database.** Each round logs it and `mpaudit verify`
  prints it. Somebody who deletes the newest checkpoints with everything they cover leaves a log that looks whole, and only
  `mpaudit verify audit-signing.pub --expect <checkpoint>` finds that.
- Whoever has both the private key and the right to write to the database can seal something else. Keep them with different
  people. For a key that stays in a vault or a hardware module, implement `IAuditSigner`.
- An event is covered from its seal on. Before that only its own hash and the digests cover it.
- Old events are still removed after their period. The removal waits until a month is sealed, and is sealed itself, so the
  verification knows that these events may be gone.
- A verification reads everything, 30,000 events a second on a developer's computer, on one snapshot of the database. For a very
  large log run it less often (`VerifyInterval`).

### An archive and a ledger on other servers

Whoever administers the audit database and gets hold of the signing key can still rewrite the log. For products that must
exclude that, level 3 of the audit profile adds two databases **on servers with other administrators**: the *ledger* keeps every
signed checkpoint, and the *archive* a copy of every sealed event.

```csharp
integrity.Ledger = new PostgreSqlAuditLedger(auditLedger); // Or your own IAuditLedger.
integrity.Archive = new AuditArchive(auditArchive, auditArchiveForReading);
```

```bash
mpaudit ledger migrate --writer shop_audit_archiver --reader shop_audit_verifier    # MPAUDIT_LEDGER: the ledger.
mpaudit archive migrate --archiver shop_audit_archiver --reader shop_audit_verifier --profile audit-profile.yaml   # MPAUDIT_DATABASE: the archive.
mpaudit verify audit-signing.pub   # With MPAUDIT_LEDGER it also compares with the ledger. For the log and for the archive.
```

- Their administrators run the two `migrate` commands, not those of the audit database. That is the whole point of level 3.
- New checkpoints are copied every 30 seconds (`CopyInterval`). What is not what was signed is not copied, and is an alert.
- The user of the backend can only add to both. It cannot change anything, and the archive refuses to remove a month before
  the period that its own administrators gave it.
- **No month leaves the log before the archive has it**, from the first copy on. When you take the archive away, old events stay.
  After its period a month leaves the archive too, except for what a legal hold covers.
- While the archive or the ledger is away, the log goes on, and what is missing is copied later.
- An archive that is added later first gets everything that is still in the log.
- The search reads only the log, not the archive.

## Legal holds from the command line

```bash
export MPAUDIT_URL=https://shop.example/v1/audit MPAUDIT_TOKEN=...   # The access token of the person.
mpaudit hold list --review-due
mpaudit hold request hold.json
mpaudit hold approve <id> <request>
```

`mpaudit --help` shows the rest. It uses the same API with the same roles, so whoever asks still cannot approve.

## Testing a service

```csharp
AuditChecks.EveryFieldHasADecision(context.Model, policy);      // A new column fails the test until somebody decides on it.
await AuditChecks.NoSecretIsRecordedAsync(context, ["+905551112233"]);
await AuditChecks.TheAuditLogAcceptsAsync(context, AuditProfile.Load("audit-profile.yaml"), "ordering");
```

Save something of each kind first, in a test host without `AddMPAuditPublishing`: the last two look at the records that wait.

## Build and test

MP Core 1.1.0 is not published yet, so the build uses a checkout of MP Core at `../mp/mpcore`. Another place:
`-p:MPCoreRoot=<path>`. Published packages: `-p:MPCoreSource=NuGet`. The checkout must contain the fix of
`Microsoft.Bcl.Cryptography` (GHSA-jhxf-6qff-p2jg); without it the restore stops with NU1903.

```bash
./eng/test.sh
```

It needs Docker, for PostgreSQL, Kafka and RabbitMQ.

## Licence

[Apache-2.0](LICENSE)
