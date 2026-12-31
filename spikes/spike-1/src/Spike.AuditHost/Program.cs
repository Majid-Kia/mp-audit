using MPCore.Domain.Events;
using MPCore.Application.Results;
using Microsoft.EntityFrameworkCore;
using MPCore.Messaging.Wolverine;
using MPCore.Messaging.Wolverine.Kafka;
using MPCore.Persistence.Abstractions;
using MPCore.Persistence.EntityFrameworkCore.PostgreSql;
using Npgsql;
using Spike.AuditHost;
using Spike.Collector;
using Spike.Contracts;
using Wolverine;
using Wolverine.ErrorHandling;
using Wolverine.Kafka;
using Wolverine.Runtime;
using static Spike.Contracts.SpikeSettings;

// A backend that already has a business of its own, and hosts the collector beside it (HLD 5.4).
var hostDatabase = Env("HOST_DB");
var auditDatabase = Env("AUDIT_DB");
foreach (var (database, ddl) in new[] { (hostDatabase, "CREATE TABLE IF NOT EXISTS notes (\"Id\" text PRIMARY KEY);"), (auditDatabase, AuditStore.Ddl) })
{
    await using var setup = new NpgsqlConnection(database);
    await setup.OpenAsync();
    await using var command = new NpgsqlCommand("SELECT pg_advisory_xact_lock(1);" + ddl, setup);
    await command.ExecuteNonQueryAsync();
}

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddMPCoreWolverineDbContext<HostDbContext>((_, o) => o.UseNpgsql(hostDatabase));
builder.Services.AddScoped<INotes, Notes>();
builder.Services.AddSingleton(new AuditStore(auditDatabase, Env("REGISTRY", "true") == "true", Env("CRASH_AFTER_STORING", "-")));

builder.Host.UseMPCoreWolverine<HostDbContext>(
    new WolverineFoundationOptions { ServiceName = "spike-audit-host", PersistenceConnectionString = hostDatabase, ApplicationAssembly = typeof(Program).Assembly },
    wolverine =>
    {
        wolverine.DiscoverHandlersIn(typeof(AuditEventHandler).Assembly);
        wolverine.UseMPCoreKafka(new KafkaTransportOptions { BootstrapServers = Env("KAFKA") });
        // Inline: the offset moves only after the handler has committed to the audit database.
        wolverine.ListenToKafkaTopic(Env("TOPIC")).DefaultIncomingMessage<AuditEvent>().ProcessInline().ConfigureConsumer(consumer =>
        {
            consumer.GroupId = Env("TOPIC") + ".collector"; // per product: a fixed name would make products on one broker rebalance each other
            consumer.AutoOffsetReset = Confluent.Kafka.AutoOffsetReset.Earliest;
            consumer.SessionTimeoutMs = 6000;
            consumer.MaxPollIntervalMs = int.Parse(Env("MAX_POLL_MS", "300000"));
        });

        if (Env("OUTAGE_POLICY", "wait") == "wait")
        {
            // The audit database is away: hold the event and try again, for as long as it takes. The offset stays.
            wolverine.OnException<NpgsqlException>().CustomActionIndefinitely(async (_, lifecycle, _) =>
            {
                await Task.Delay(TimeSpan.FromSeconds(1));
                await lifecycle.DeferAsync();
            }, "wait for the audit database");
        }
    });

var app = builder.Build();
app.MapGet("/ready", () => "ok");
app.MapPost("/notes/{id}", async (string id, string? end, IMessageBus bus) =>
{
    try { return (await bus.InvokeAsync<Result<string>>(new WriteNote(id, end ?? "ok"))).IsSuccess ? Results.Ok() : Results.Conflict(); }
    catch (Exception exception) { return Results.Text(exception.Message, statusCode: 500); }
});
app.MapGet("/code/{message}", (string message, IWolverineRuntime runtime) =>
    ((WolverineRuntime)runtime).Handlers.ChainFor(message == "audit" ? typeof(AuditEvent) : typeof(WriteNote)) is { } chain ? "transactional=" + chain.IsTransactional : "none");
app.Run();

public partial class Program;

namespace Spike.AuditHost
{
    public sealed class Note { public string Id { get; set; } = ""; }

    public sealed class HostDbContext(DbContextOptions<HostDbContext> options, TimeProvider clock, IAggregateEventSink events) : MPCoreDbContext(options, clock, events)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Note>().ToTable("notes");
    }

    public interface INotes { void Add(Note note); }
    public sealed class Notes(HostDbContext context) : INotes { public void Add(Note note) => context.Set<Note>().Add(note); }

    public sealed record WriteNote(string Id, string End);

    public static class WriteNoteHandler
    {
        public static Result<string> Handle(WriteNote command, INotes notes, IUnitOfWork unitOfWork)
        {
            notes.Add(new Note { Id = command.Id });
            return command.End == "throw" ? throw new InvalidOperationException("the note failed") : Result<string>.Success(command.Id);
        }
    }
}
