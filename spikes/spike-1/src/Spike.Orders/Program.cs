using MPCore.Application.Results;
using Microsoft.EntityFrameworkCore;
using MPCore.Audit;
using MPCore.Messaging.Wolverine;
using MPCore.Messaging.Wolverine.Kafka;
using Npgsql;
using Spike.Capture;
using Spike.Contracts;
using Spike.Orders;
using Wolverine;
using Wolverine.Kafka;
using static Spike.Contracts.SpikeSettings;

var database = Env("SERVICE_DB");
var options = new CaptureOptions("ordering", database, Enum.Parse<DeliveryMode>(Env("MODE"), true), Enum.Parse<DirectSave>(Env("DIRECT", "naive"), true));

await using (var setup = new NpgsqlConnection(database))
{
    await setup.OpenAsync();
    await using var ddl = new NpgsqlCommand("SELECT pg_advisory_xact_lock(1);" + LocalAuditModel.Ddl + OrdersDbContext.Ddl, setup);
    await ddl.ExecuteNonQueryAsync();
}

var builder = WebApplication.CreateBuilder(args);
var policy = new AuditPolicy();
policy.Entity<Order>("orders").Include(o => o.Status).Include(o => o.Phone);
policy.Entity<DashboardLayout>("orders").Include(l => l.Theme).BestEffort();
builder.Services.AddSingleton(options).AddSingleton(policy).AddSingleton<IAccessAttributes, Attributes>().AddSingleton<CaptureMetrics>()
    .AddSingleton(TimeProvider.System).AddScoped<CaptureServices>().AddScoped<DetachedAudit>().AddScoped<IOrders, OrdersRepository>();
builder.Services.AddMPCoreWolverineDbContext<OrdersDbContext>((_, o) => o.UseNpgsql(database));
if (options.Mode == DeliveryMode.Relay) builder.Services.AddHostedService<AuditRelay>();

builder.Host.UseMPCoreWolverine<OrdersDbContext>(
    new WolverineFoundationOptions { ServiceName = "spike-orders", PersistenceConnectionString = database, ApplicationAssembly = typeof(Program).Assembly },
    wolverine =>
    {
        wolverine.UseMPCoreKafka(new KafkaTransportOptions { BootstrapServers = Env("KAFKA") });
        var route = wolverine.PublishMessage<AuditEvent>().ToKafkaTopic(Env("TOPIC"));
        if (Env("DURABLE", "true") == "true") route.UseDurableOutbox();
        if (Env("FAST_RECOVERY", "true") == "true") FastRecovery.Apply(wolverine);
    });

var app = builder.Build();
app.MapGet("/ready", () => "ok");
app.MapGet("/metrics", (CaptureMetrics m) => new { m.LostAttempts, m.LostGaps, m.Gaps });

app.MapPost("/orders/{id}", (string id, string? phone, string? end, IMessageBus bus) => Run(bus, new PlaceOrder(id, phone ?? "+90 555 000 1234", end ?? "ok")));
app.MapPost("/layouts/{id}", (string id, string theme, IMessageBus bus) => Run(bus, new SaveLayout(id, theme)));
app.MapPost("/orders/{id}/refund", (string id, string? end, IMessageBus bus) => Run(bus, new RefundOrder(id, end ?? "ok")));
app.MapGet("/orders/{id}/phone", (string id, IMessageBus bus) => Run(bus, new ReadPhone(id)));

// An authorization denial has no handler and no unit of work: the record stands alone, and the answer never depends on it.
app.MapPost("/orders/{id}/denied", async (string id, DetachedAudit audit) =>
{
    await audit.TryAsync(LocalAuditRow.New("denial", "Order", id, "order.delete", "Rejected"));
    return Results.StatusCode(403);
});

// A save outside a Wolverine handler: a background job, a console command, a seeding step.
app.MapPost("/direct/{id}", async (string id, string end, OrdersDbContext context) =>
{
    if (end == "save") { context.Orders.Add(new Order { Id = id, Phone = "1" }); await context.SaveChangesAsync(); return Results.Ok(); }
    await using var transaction = await context.Database.BeginTransactionAsync();
    context.Orders.Add(new Order { Id = id, Phone = "1" });
    await context.SaveChangesAsync();
    if (end == "commit") await transaction.CommitAsync(); else await transaction.RollbackAsync();
    return Results.Ok();
});
app.Run();

static async Task<IResult> Run(IMessageBus bus, object command)
{
    try
    {
        var result = await bus.InvokeAsync<Result<string>>(command);
        return result.IsSuccess ? Results.Text(result.Value) : Results.Conflict("refused");
    }
    catch (Exception exception) { return Results.Text(exception.GetType().Name + ": " + exception.Message, statusCode: 500); }
}

public partial class Program;
