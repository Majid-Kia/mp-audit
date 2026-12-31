using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Migrations;
using MPCore.Audit.EntityFrameworkCore;

namespace MPAudit.Publishing;

/// <summary>
/// Protects the audit records in the database of a service, before they are in the audit log. Without this a statement
/// could change one that is not sent yet, and nobody would notice: its hash is computed when it is sent.
/// </summary>
public static class AuditProtection
{
    private const string Table = $"{AuditModelBuilderExtensions.Schema}.{AuditModelBuilderExtensions.Table}";
    internal const string Trigger = "mpaudit_protect";

    /// <summary>
    /// Lets PostgreSQL refuse every change of an audit record but its sent mark, and every deletion but the one of the
    /// relay, which deletes what the audit log has confirmed. Call it in a migration, after the tables of
    /// <c>ApplyMPCoreAudit</c> and <c>ApplyMPAuditPublishing</c> are there. Safe to repeat.
    /// </summary>
    /// <remarks>
    /// Run the service with another database user than the migration. The owner of the table can take the trigger away.
    /// Any user can still say that it cleans up, so this stops mistakes and careless repairs, and not somebody who has
    /// read this. What only the audit log can tell, its seals tell.
    /// </remarks>
    public static void ProtectMPAuditRecords(this MigrationBuilder migration)
    {
        ArgumentNullException.ThrowIfNull(migration);
        migration.Sql(Sql);
    }

    /// <summary>Takes the protection away again. For the way back of a migration.</summary>
    public static void UnprotectMPAuditRecords(this MigrationBuilder migration)
    {
        ArgumentNullException.ThrowIfNull(migration);
        migration.Sql($"DROP TRIGGER IF EXISTS {Trigger} ON {Table}; DROP TRIGGER IF EXISTS {Trigger}_truncate ON {Table}; DROP FUNCTION IF EXISTS mpaudit.protect_records();");
    }

    /// <summary>The same as SQL, for a product that does not write its migrations with Entity Framework.</summary>
    public static string Sql { get; } = $"""
        CREATE SCHEMA IF NOT EXISTS mpaudit;
        CREATE OR REPLACE FUNCTION mpaudit.protect_records() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            changed record;
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                changed := NEW;
                changed."SentAtUtc" := OLD."SentAtUtc";
                IF changed IS NOT DISTINCT FROM OLD THEN
                    RETURN NEW;
                END IF;
            ELSIF TG_OP = 'DELETE' THEN
                IF OLD."SentAtUtc" IS NOT NULL AND current_setting('mpaudit.cleanup', true) = 'on' THEN
                    RETURN OLD;
                END IF;
            END IF;
            RAISE EXCEPTION 'an audit record is never changed or deleted (%)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END $$;
        DROP TRIGGER IF EXISTS {Trigger} ON {Table};
        CREATE TRIGGER {Trigger} BEFORE UPDATE OR DELETE ON {Table} FOR EACH ROW EXECUTE FUNCTION mpaudit.protect_records();
        DROP TRIGGER IF EXISTS {Trigger}_truncate ON {Table};
        CREATE TRIGGER {Trigger}_truncate BEFORE TRUNCATE ON {Table} FOR EACH STATEMENT EXECUTE FUNCTION mpaudit.protect_records();
        """;

    /// <summary>For the rest of the transaction.</summary>
    internal static Task AllowCleanupAsync(DbContext context, CancellationToken cancellationToken) =>
        context.Database.ExecuteSqlRawAsync("SELECT set_config('mpaudit.cleanup', 'on', true)", cancellationToken);

    /// <summary>Whether PostgreSQL protects the records.</summary>
    internal static Task<bool> IsOnAsync(DbContext context, CancellationToken cancellationToken) =>
        context.Database.SqlQueryRaw<bool>($"SELECT EXISTS (SELECT FROM pg_trigger WHERE tgrelid = to_regclass('{Table}') AND tgname = '{Trigger}' AND tgenabled <> 'D') AS \"Value\"").SingleAsync(cancellationToken);
}
