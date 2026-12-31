using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using MPCore.Audit.EntityFrameworkCore;
using Npgsql;

namespace MPAudit.Publishing;

/// <summary>A digest this service has sent. Its number continues the one before, and it can be sent again.</summary>
public sealed class AuditSentDigest
{
    /// <summary>Its number, from 1 without a gap.</summary>
    public long Number { get; set; }
    /// <summary>Its identity.</summary>
    public Guid Id { get; set; }
    /// <summary>When its events were handed over.</summary>
    public DateTimeOffset SentAtUtc { get; set; }
    /// <summary>The hash of each event by its id, as JSON.</summary>
    public string Events { get; set; } = "{}";
    /// <summary>When the audit log confirmed that it has all of these events. Null while it has not.</summary>
    public DateTimeOffset? ConfirmedAtUtc { get; set; }
    /// <summary>When it is sent again unless it is confirmed before. Null once it is.</summary>
    public DateTimeOffset? SendAgainAtUtc { get; set; }
}

/// <summary>A record that waits to be sent again. A digest names it already, so it does not go into another one.</summary>
public sealed class AuditRepeatedRecord
{
    /// <summary>The identity of its event.</summary>
    public Guid EventId { get; set; }
}

/// <summary>Model configuration of the relay. Schema <c>mpaudit</c>, tables <c>sent_digests</c> and <c>repeated_records</c>.</summary>
public static class AuditPublishingModelBuilderExtensions
{
    /// <summary>
    /// Adds the tables of the relay. Call it next to <c>ApplyMPCoreAudit</c>, in the context whose records are sent, and
    /// add a migration.
    /// </summary>
    public static ModelBuilder ApplyMPAuditPublishing(this ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.Entity<AuditSentDigest>(entity =>
        {
            entity.ToTable("sent_digests", "mpaudit");
            entity.HasKey(digest => digest.Number);
            entity.Property(digest => digest.Number).ValueGeneratedNever();
            entity.Property(digest => digest.Events).HasColumnType("jsonb").IsRequired();
            entity.HasIndex(digest => digest.Id).IsUnique();
            entity.HasIndex(digest => digest.ConfirmedAtUtc);
            entity.HasIndex(digest => digest.SendAgainAtUtc);
        }).Entity<AuditRepeatedRecord>(entity =>
        {
            entity.ToTable("repeated_records", "mpaudit");
            entity.HasKey(record => record.EventId);
        });
    }
}

/// <summary>
/// The tables the relay works with, on a connection of its own. It also carries a transaction to Wolverine's outbox.
/// </summary>
internal sealed class RelayContext(DbConnection connection) : DbContext
{
    /// <summary>Same server and same credentials as the business context, and never part of its transaction.</summary>
    public static NpgsqlConnection ConnectionOf(DbContext business) => business.Database.GetDbConnection() is NpgsqlConnection shared
        ? shared.CloneWith(shared.ConnectionString)
        : throw new InvalidOperationException("MP Audit needs the PostgreSQL provider: the context with the audit records must use UseNpgsql.");

    protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder) => optionsBuilder.UseNpgsql(connection);

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyMPCoreAudit(AuditTableShape.Collected);
        modelBuilder.ApplyMPAuditPublishing();
    }
}
