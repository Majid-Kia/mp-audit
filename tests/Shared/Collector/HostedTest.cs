using MPAudit.Tests;
using Xunit;

namespace MPAudit.Collector.Tests;

/// <summary>A test with a product of its own.</summary>
public abstract class HostedTest : IAsyncLifetime
{
    protected AuditHost Audit { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        if (Service.Postgres is not null && Service.Kafka is not null) Audit = await AuditHost.CreateAsync();
    }

    public async Task DisposeAsync()
    {
        if (Audit is not null) await Audit.DisposeAsync();
    }
}
