using Npgsql;

namespace MPAudit.Collector;

/// <summary>Connections to the audit database.</summary>
internal static class AuditConnections
{
    /// <summary>
    /// Begins once more when the first try met a pooled connection that died with a restart of PostgreSQL. Only for the
    /// first statement of a transaction, which has changed nothing yet.
    /// </summary>
    public static async Task<T> BeginAsync<T>(NpgsqlDataSource source, Func<Task<T>> begin)
    {
        try
        {
            return await begin().ConfigureAwait(false);
        }
        catch (NpgsqlException exception) when (exception is PostgresException { SqlState: PostgresErrorCodes.AdminShutdown or PostgresErrorCodes.CrashShutdown } || exception.InnerException is IOException)
        {
            // The others in the pool are as old. A server that does not answer at all is a timeout, and is not waited for twice.
            source.Clear();
            return await begin().ConfigureAwait(false);
        }
    }
}
