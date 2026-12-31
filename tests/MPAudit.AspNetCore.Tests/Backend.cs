using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using MPAudit.Collector;
using MPAudit.Collector.Kafka;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Grpc;
using MPAudit.Publishing;
using MPAudit.Tests;
using MPCore.Audit.EntityFrameworkCore;
using MPCore.Messaging.Wolverine;
using MPCore.Messaging.Wolverine.Kafka;
using MPCore.Persistence.EntityFrameworkCore.PostgreSql;
using MPCore.Security.AspNetCore;
using MPCore.Transport.Grpc;
using Wolverine;
using Wolverine.Kafka;

namespace MPAudit.AspNetCore.Tests;

public sealed class BackendContext(DbContextOptions<BackendContext> options, TimeProvider clock) : MPCoreDbContext(options, clock)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.ApplyMPCoreAudit(AuditTableShape.Collected).ApplyMPAuditPublishing();
}

/// <summary>
/// A backend of the product that serves the audit search over real HTTP, with the bearer security of MP Core and real
/// signed tokens. Only the identity provider is replaced, by a key of the test.
/// </summary>
public sealed class Backend : IAsyncDisposable
{
    private const string Issuer = "https://identity.invalid";
    private static readonly RsaSecurityKey Key = new(RSA.Create(2048)) { KeyId = "test" };
    private readonly WebApplication _application;

    private Backend(WebApplication application) => _application = application;

    internal AuditHolds Holds => _application.Services.GetRequiredService<AuditHolds>();

    public Uri Address => new(_application.Urls.First());

    /// <summary>Where it answers gRPC: HTTP/2 without TLS needs a port of its own.</summary>
    public Uri GrpcAddress => new(_application.Urls.Last());

    /// <param name="audit">The product and its audit database.</param>
    /// <param name="configure">Changes the options of the search.</param>
    /// <param name="services">Changes the services of the host, last.</param>
    /// <param name="messaging">Also runs the collector and the relay here, as a producer named "backend".</param>
    /// <param name="profile">The audit profile. It then takes the place of everything the host says in code.</param>
    /// <param name="tenantClaim">The claim the host reads the tenant from.</param>
    /// <param name="defaultTenant">The tenant of a record that has none, for a single-tenant product.</param>
    public static async Task<Backend> StartAsync(AuditHost audit, Action<AuditApiOptions>? configure = null, Action<IServiceCollection>? services = null, Action<AuditCollectorOptions>? messaging = null, string? defaultTenant = null, AuditProfile? profile = null, string? tenantClaim = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders().AddProvider(audit.LogProvider);
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, 0, listener => listener.Protocols = HttpProtocols.Http1);
            kestrel.Listen(IPAddress.Loopback, 0, listener => listener.Protocols = HttpProtocols.Http2);
        });
        builder.Services.AddGrpc().AddMPCoreFailureHandling().AddMPAudit();
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddMPCoreBearerAuthentication(bearer =>
        {
            bearer.Authority = Issuer;
            bearer.ValidAudiences.Add("audit");
        });
        builder.Services.AddMPCoreAuthorization();
        builder.Services.AddMPCoreTenancyFromClaim(tenantClaim ?? "tenant_id");
        builder.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, bearer =>
        {
            var configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            configuration.SigningKeys.Add(Key);
            bearer.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
        });
        // A host with JSON settings of its own, which must not change the answers of the package.
        builder.Services.ConfigureHttpJsonOptions(json =>
            (json.SerializerOptions.PropertyNamingPolicy, json.SerializerOptions.DefaultIgnoreCondition) = (JsonNamingPolicy.SnakeCaseUpper, JsonIgnoreCondition.WhenWritingNull));
        builder.Services.AddMPCoreAudit<BackendContext>(_ => { }, capture => (capture.DefaultRetentionClass, capture.DefaultTenantId) = ("standard", defaultTenant));
        builder.Services.AddMPAuditApi(api =>
        {
            api.ConnectionString = audit.ReaderConnection;
            if (profile is not null)
            {
                api.UseProfile(profile).UseLegalHolds(holds => holds.ConnectionString = audit.HoldConnection);
                configure?.Invoke(api);
                return;
            }

            api.AllowRole("auditor", AuditOperations.Search | AuditOperations.History | AuditOperations.Export);
            api.AllowRole("searcher", AuditOperations.Search);
            api.PlatformRoles.Add("platform-auditor");
            api.AllowRole("operator", AuditOperations.Quarantine | AuditOperations.Completeness).AllowRole("legal", AuditOperations.RequestHolds).AllowRole("lead", AuditOperations.ApproveHolds).AllowRole("viewer", AuditOperations.ViewHolds);
            api.UseLegalHolds(holds => (holds.ConnectionString, holds.Product, holds.RetentionClass) = (audit.HoldConnection, audit.Product, "legal"));
            configure?.Invoke(api);
        });
        if (messaging is null)
        {
            builder.Services.AddDbContext<BackendContext>((provider, options) => options.UseNpgsql(audit.Business).UseMPCoreAudit(provider));
        }
        else
        {
            builder.Services.AddMPCoreWolverineDbContext<BackendContext>((provider, options) => options.UseNpgsql(audit.Business).UseMPCoreAudit(provider));
            builder.Services.AddMPAuditPublishing<BackendContext>(relay => (relay.Product, relay.Producer, relay.PollInterval) = (audit.Product, "backend", TimeSpan.FromMilliseconds(100)));
            builder.Host.UseMPCoreWolverine<BackendContext>(
                new WolverineFoundationOptions { ServiceName = "backend", PersistenceConnectionString = audit.Business, PersistenceSchemaName = "wolverine", ApplicationAssembly = typeof(Backend).Assembly },
                options =>
                {
                    options.Durability.Mode = DurabilityMode.Solo;
                    // The handler of the other service is in this assembly too.
                    options.Discovery.DisableConventionalDiscovery();
                    options.UseMPCoreKafka(new KafkaTransportOptions { BootstrapServers = Service.Kafka!, AutoProvision = true });
                    options.PublishMessage<AuditEvent>().ToKafkaTopic(AuditContract.EventsDestination(audit.Product, "backend")).UseDurableOutbox();
                    options.PublishMessage<AuditDigest>().ToKafkaTopic(AuditContract.EventsDestination(audit.Product, "backend")).UseDurableOutbox();
                    options.ListenToKafkaTopic(AuditContract.ReceiptsDestination(audit.Product));
                    options.ListenToMPAuditOnKafka(options.AddMPAuditCollector(collector =>
                    {
                        if (profile is not null)
                        {
                            collector.UseProfile(profile).ConnectionString = audit.CollectorConnection;
                            return;
                        }

                        (collector.Product, collector.ConnectionString) = (audit.Product, audit.CollectorConnection);
                        collector.RetentionClasses.UnionWith(["standard", "legal"]);
                        collector.AddProducer("backend", [], mayUsePlatformScope: true);
                        messaging(collector);
                    }));
                });
        }

        services?.Invoke(builder.Services);
        var application = builder.Build();
        var backend = new Backend(application);
        try
        {
            await using (var scope = application.Services.CreateAsyncScope())
            {
                var context = scope.ServiceProvider.GetRequiredService<BackendContext>();
                if (await audit.BusinessCountAsync("pg_tables WHERE schemaname = 'audit'") == 0) await AuditHost.RunAsync(audit.Business, context.Database.GenerateCreateScript());
            }

            application.UseAuthentication();
            application.UseAuthorization();
            application.MapMPAudit();
            application.MapMPAuditGrpc();
            await application.StartAsync();
            return backend;
        }
        catch
        {
            await backend.DisposeAsync();
            throw;
        }
    }

    public static string Token(string[] roles, string? tenant = "a", params (string Name, object Value)[] claims)
    {
        var all = new Dictionary<string, object> { ["sub"] = "auditor-1", ["azp"] = "web", ["realm_access"] = new Dictionary<string, object> { ["roles"] = roles } };
        if (tenant is not null) all["tenant_id"] = tenant;
        foreach (var (name, value) in claims) all[name] = value;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer, Audience = "audit", Expires = DateTime.UtcNow.AddMinutes(5), Claims = all, SigningCredentials = new(Key, SecurityAlgorithms.RsaSha256),
        });
    }

    /// <summary>An auditor of tenant "a" unless a token is given; an empty one sends none.</summary>
    public async Task<(HttpStatusCode Status, string Body)> GetAsync(string path, string? token = null)
    {
        using var client = new HttpClient { BaseAddress = Address };
        if (token != "") client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token ?? Token(["auditor"]));
        using var response = await client.GetAsync("/v1/audit/" + path);
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    /// <summary>Posts JSON, given as text or as an object.</summary>
    public async Task<(HttpStatusCode Status, string Body)> PostAsync(string path, object body, string token, string type = "application/json")
    {
        using var client = new HttpClient { BaseAddress = Address };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var content = new StringContent(body as string ?? JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, type);
        using var response = await client.PostAsync("/v1/audit/" + path, content);
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    public async Task<AuditSearchPage> SearchAsync(string query = "", string? token = null) => await ReadAsync<AuditSearchPage>("search?" + query, token);

    public async Task<AuditHistoryPage> HistoryAsync(string query, string? token = null) => await ReadAsync<AuditHistoryPage>("history?" + query, token);

    /// <summary>The entity ids of everything a caller finds, in order, for short comparisons.</summary>
    public async Task<string> FoundAsync(string query = "", string? token = null) => string.Join(",", (await SearchAsync(query, token)).Items.Select(item => item.Event.Data.Entity?.Id));

    private async Task<T> ReadAsync<T>(string path, string? token)
    {
        var (status, body) = await GetAsync(path, token);
        Xunit.Assert.True(status == HttpStatusCode.OK, $"{status}: {body}");
        return JsonSerializer.Deserialize<T>(body)!;
    }

    public async ValueTask DisposeAsync() => await _application.DisposeAsync();
}
