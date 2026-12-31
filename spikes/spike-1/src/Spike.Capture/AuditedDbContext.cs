using MPCore.Domain.Events;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using MPCore.Audit;
using MPCore.Messaging.Abstractions;
using MPCore.Persistence.Abstractions;
using MPCore.Persistence.EntityFrameworkCore.PostgreSql;
using Wolverine;
using Wolverine.EntityFrameworkCore;
using Wolverine.Runtime;

namespace Spike.Capture;

/// <summary>A product-supplied resolver of access attributes (HLD 8.3, change 11). Its failure is a capture failure.</summary>
public interface IAccessAttributes { string For(object entity); }

/// <summary>Everything capture needs, in one constructor-injected object: Wolverine refuses service location (ADR-011).</summary>
public sealed class CaptureServices(CaptureOptions options, AuditPolicy policy, IAccessAttributes attributes, CaptureMetrics metrics, IMessageBus bus, IWolverineRuntime runtime)
{
    public CaptureOptions Options => options;
    public AuditPolicy Policy => policy;
    public IAccessAttributes Attributes => attributes;
    public CaptureMetrics Metrics => metrics;
    public IMessageBus Bus => bus;
    public IWolverineRuntime Runtime => runtime;
}

public sealed class CaptureMetrics { public int LostAttempts; public int LostGaps; public int Gaps; }

/// <summary>
/// Capture before the save (HLD 8.3, change 1), with the failure policy of 13.2. Fail-closed rows are saved
/// with the business rows. Fail-open rows are saved afterwards, each behind a savepoint.
/// </summary>
public abstract class AuditedDbContext(DbContextOptions options, TimeProvider clock, IAggregateEventSink events, CaptureServices capture)
    : MPCoreDbContext(options, clock, events)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.ApplyLocalAudit();

    /// <summary>Records a business action in this unit of work.</summary>
    public void Record(LocalAuditRow row) => Set<LocalAuditRow>().Add(row);

    public override async Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        var (open, gaps) = Capture();
        var closed = ChangeTracker.Entries<LocalAuditRow>().Where(e => e.State == EntityState.Added).Select(e => e.Entity).ToList();
        var outboxMode = capture.Options.Mode == DeliveryMode.Outbox;

        // A handler's bus carries the handler's transaction. Outside a handler there is none.
        IMessageBus bus = capture.Bus;
        DbContextOutbox? own = null;
        if (outboxMode && capture.Options.Direct == DirectSave.Enlist && bus is MessageContext { Transaction: null })
        {
            own = new DbContextOutbox(capture.Runtime, []);
            own.Enroll(this);
            bus = own;
        }

        var ownTransaction = Database.CurrentTransaction is null && (open.Count + gaps.Count > 0 || own is not null)
            ? await Database.BeginTransactionAsync(cancellationToken) : null;
        try
        {
            if (outboxMode)
            {
                foreach (var row in closed) await bus.PublishAsync(row.ToEvent(capture.Options.Producer));
            }

            var written = await base.SaveChangesAsync(cancellationToken);

            foreach (var row in open)
            {
                if (!await TryWriteAsync(row, bus, outboxMode, cancellationToken)) gaps.Add(Gap(row.EntityType, row.EntityId, row.Action));
            }

            // The gap record commits with the change it describes. Written after the commit, on a connection of
            // its own, it would be lost to a crash in between, and the gap would be silent.
            foreach (var gap in gaps)
            {
                if (await TryWriteAsync(gap, bus, outboxMode, cancellationToken)) Interlocked.Increment(ref capture.Metrics.Gaps);
                else Interlocked.Increment(ref capture.Metrics.LostGaps);
            }

            if (ownTransaction is not null)
            {
                await ownTransaction.CommitAsync(cancellationToken);
                if (own is not null) await own.FlushOutgoingMessagesAsync();
            }

            return written;
        }
        finally
        {
            if (ownTransaction is not null) await ownTransaction.DisposeAsync();
        }
    }

    private async Task<bool> TryWriteAsync(LocalAuditRow row, IMessageBus bus, bool publish, CancellationToken cancellationToken)
    {
        var transaction = Database.CurrentTransaction!;
        await transaction.CreateSavepointAsync("audit_fail_open", cancellationToken);
        try
        {
            Set<LocalAuditRow>().Add(row);
            await base.SaveChangesAsync(cancellationToken);
            if (publish)
            {
                // Only after the row is in: a message handed to Wolverine cannot be taken back.
                await bus.PublishAsync(row.ToEvent(capture.Options.Producer));
                await base.SaveChangesAsync(cancellationToken);
            }

            await transaction.ReleaseSavepointAsync("audit_fail_open", cancellationToken);
            return true;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            await transaction.RollbackToSavepointAsync("audit_fail_open", cancellationToken);
            foreach (var entry in ChangeTracker.Entries().Where(e => e.State == EntityState.Added || ReferenceEquals(e.Entity, row)).ToList())
            {
                entry.State = EntityState.Detached;
            }

            return false;
        }
    }

    private static LocalAuditRow Gap(string type, string id, string action) => LocalAuditRow.New("gap", type, id, action, "NotCaptured");

    private (List<LocalAuditRow> Open, List<LocalAuditRow> Gaps) Capture()
    {
        List<LocalAuditRow> open = [], gaps = [];
        ChangeTracker.DetectChanges();
        foreach (var entry in ChangeTracker.Entries().Where(e => e.State is EntityState.Added or EntityState.Modified or EntityState.Deleted).ToList())
        {
            if (capture.Policy.Find(entry.Metadata.ClrType) is not { } policy) continue;
            var (type, id) = (entry.Metadata.ClrType.Name, entry.Property("Id").CurrentValue!.ToString()!);
            var action = entry.State.ToString();
            try
            {
                var row = LocalAuditRow.New("change", type, id, action, "Succeeded", changes: Changes(entry, policy));
                if (policy.Required) Record(row);
                else open.Add(row);
            }
            catch (Exception) when (!policy.Required)
            {
                gaps.Add(Gap(type, id, action));
            }
        }

        return (open, gaps);
    }

    private string Changes(EntityEntry entry, AuditEntityPolicy policy) => JsonSerializer.Serialize(new
    {
        access = capture.Attributes.For(entry.Entity),
        fields = policy.Properties.Select(p => new
        {
            name = p.Key,
            before = entry.State == EntityState.Added ? null : p.Value is null ? entry.Property(p.Key).OriginalValue?.ToString() : "***",
            after = p.Value is null ? entry.Property(p.Key).CurrentValue?.ToString() : "***",
        }),
    });
}
