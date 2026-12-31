using MPCore.Domain.Events;
using Microsoft.EntityFrameworkCore;
using MPCore.Application.Results;
using MPCore.Persistence.Abstractions;
using Spike.Capture;

namespace Spike.Orders;

public sealed class Order { public string Id { get; set; } = ""; public string Status { get; set; } = "Placed"; public string Phone { get; set; } = ""; }
public sealed class DashboardLayout { public string Id { get; set; } = ""; public string Theme { get; set; } = ""; }

public sealed class OrdersDbContext(DbContextOptions<OrdersDbContext> options, TimeProvider clock, IAggregateEventSink events, CaptureServices capture)
    : AuditedDbContext(options, clock, events, capture)
{
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<DashboardLayout> Layouts => Set<DashboardLayout>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.Entity<Order>().ToTable("orders");
        modelBuilder.Entity<DashboardLayout>().ToTable("layouts");
    }

    public const string Ddl = """
        CREATE TABLE IF NOT EXISTS orders ("Id" text PRIMARY KEY, "Status" text NOT NULL, "Phone" text NOT NULL);
        CREATE TABLE IF NOT EXISTS layouts ("Id" text PRIMARY KEY, "Theme" text NOT NULL);
        """;
}

/// <summary>The port handlers use, as an MP Core application layer does.</summary>
public interface IOrders
{
    void Add(Order order);
    void Add(DashboardLayout layout);
    Task<Order?> FindAsync(string id, CancellationToken cancellationToken);
    void Record(LocalAuditRow row);
}

public sealed class OrdersRepository(OrdersDbContext context) : IOrders
{
    public void Add(Order order) => context.Orders.Add(order);
    public void Add(DashboardLayout layout) => context.Layouts.Add(layout);
    public Task<Order?> FindAsync(string id, CancellationToken cancellationToken) => context.Orders.FirstOrDefaultAsync(o => o.Id == id, cancellationToken);
    public void Record(LocalAuditRow row) => context.Record(row);
}

/// <summary>The product's resolver. A value it cannot handle is the "mapping bug" of 13.2.</summary>
public sealed class Attributes : IAccessAttributes
{
    public string For(object entity) => entity switch
    {
        Order { Phone: "mapping-bug" } or DashboardLayout { Theme: "mapping-bug" } => throw new FormatException("the resolver cannot handle this value"),
        _ => "city=izmir",
    };
}

public sealed record PlaceOrder(string Id, string Phone, string End);
public sealed record SaveLayout(string Id, string Theme);
public sealed record RefundOrder(string Id, string End);
public sealed record ReadPhone(string Id);

public static class PlaceOrderHandler
{
    public static readonly FailureDescriptor Refused = new(new ErrorIdentity("orders", "REFUSED"), ErrorCategory.Conflict, new FailureMessageDescriptor("orders.refused"));

    public static async Task<Result<string>> Handle(PlaceOrder command, IOrders orders, IUnitOfWork unitOfWork, DetachedAudit detached, CancellationToken cancellationToken)
    {
        orders.Add(new Order { Id = command.Id, Phone = command.Phone });
        orders.Record(LocalAuditRow.New("action", "Order", command.Id, "order.place", "Succeeded"));
        switch (command.End)
        {
            case "throw": throw new InvalidOperationException("the handler failed after its change");
            case "refuse":
                await detached.TryAsync(LocalAuditRow.New("attempt", "Order", command.Id, "order.place", "Rejected"));
                return Result<string>.FromFailure(Refused);
            default: return Result<string>.Success(command.Id);
        }
    }
}

public static class SaveLayoutHandler
{
    public static Result<string> Handle(SaveLayout command, IOrders orders, IUnitOfWork unitOfWork)
    {
        orders.Add(new DashboardLayout { Id = command.Id, Theme = command.Theme });
        return Result<string>.Success(command.Id);
    }
}

/// <summary>A critical action: its start is committed before anything happens.</summary>
public static class RefundOrderHandler
{
    public static async Task<Result<string>> Handle(RefundOrder command, IOrders orders, IUnitOfWork unitOfWork, DetachedAudit detached, CancellationToken cancellationToken)
    {
        var attempt = Guid.NewGuid().ToString("N");
        await detached.RequireAsync(LocalAuditRow.New("critical", "Order", command.Id, "order.refund", "Started", attempt), cancellationToken);

        if (command.End == "crash") System.Diagnostics.Process.GetCurrentProcess().Kill();
        var order = await orders.FindAsync(command.Id, cancellationToken);
        order!.Status = "Refunded";
        orders.Record(LocalAuditRow.New("critical", "Order", command.Id, "order.refund", "Succeeded", attempt));
        return Result<string>.Success(command.Id);
    }
}

/// <summary>A marked read: no record, no data.</summary>
public static class ReadPhoneHandler
{
    public static async Task<Result<string>> Handle(ReadPhone query, IOrders orders, DetachedAudit detached, CancellationToken cancellationToken)
    {
        var order = await orders.FindAsync(query.Id, cancellationToken);
        await detached.RequireAsync(LocalAuditRow.New("read", "Order", query.Id, "order.phone.read", "Succeeded"), cancellationToken);
        return Result<string>.Success(order!.Phone);
    }
}
