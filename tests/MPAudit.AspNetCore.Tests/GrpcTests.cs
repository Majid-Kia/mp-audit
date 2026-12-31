using System.Collections.Concurrent;
using System.Text.Json;
using Google.Protobuf;
using Google.Rpc;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using MPAudit.Contracts;
using MPAudit.Grpc;
using MPAudit.Grpc.V1;
using MPAudit.Tests;
using MPCore.Audit;
using MPCore.Transport.Grpc;
using Xunit;
using static MPAudit.AspNetCore.Tests.Backend;

namespace MPAudit.AspNetCore.Tests;

/// <summary>The gRPC search against the REST API of the same host: the same question must have the same answer.</summary>
public sealed class GrpcTests : SearchTest
{
    private sealed class Caller(Backend backend, string? token = null) : IDisposable
    {
        private readonly GrpcChannel _channel = GrpcChannel.ForAddress(backend.GrpcAddress);
        public AuditLog.AuditLogClient Log => new(_channel);
        public Metadata Headers { get; } = token == "" ? [] : new() { { "authorization", "Bearer " + (token ?? Token(["auditor"])) } };
        public async Task<SearchResponse> SearchAsync(Filter? filter = null, Action<SearchRequest>? change = null)
        {
            var request = new SearchRequest { Filter = filter };
            change?.Invoke(request);
            return await Log.SearchAsync(request, Headers);
        }

        public async Task<string> FoundAsync(Filter? filter = null) => Ids((await SearchAsync(filter)).Items.Select(item => item.EventJson));

        public async Task<List<string>> ExportAsync(Filter filter, CancellationToken cancellationToken = default)
        {
            using var call = Log.Export(new ExportRequest { Filter = filter }, Headers, cancellationToken: cancellationToken);
            List<string> events = [];
            await foreach (var item in call.ResponseStream.ReadAllAsync(cancellationToken)) events.Add(item.EventJson);
            return events;
        }

        public void Dispose() => _channel.Dispose();
    }

    private static readonly Filter Year = new() { From = "2026-01-01", To = "2027-01-01" };

    private static string Ids(IEnumerable<string> events) => string.Join(",", events.Select(json => JsonSerializer.Deserialize<AuditEvent>(json)!.Data.Entity?.Id));

    private static async Task RefusedAsync(StatusCode expected, string? code, Func<Task> call)
    {
        var refused = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal(expected, refused.StatusCode);
        if (code is null) return;
        var status = refused.GetRpcStatus();
        Assert.True(status is not null, refused.ToString());
        Assert.Contains(code, new[] { status.GetDetail<ErrorInfo>()?.Reason }.Concat(status.GetDetail<BadRequest>()?.FieldViolations.Select(field => field.Reason) ?? []));
    }

    [IntegrationFact]
    public async Task Whoever_asks_sees_the_same_events_as_over_rest()
    {
        await Audit.StoreAsync(Event("mine", 3), Event("theirs", 2, "b"), Event("platform", 1, null), Event("hidden", 0, change: d => With(d, ("region", "x"))));
        await using var backend = await StartAsync(Audit, options => options.AddDimension("region", "region", showUnknown: true));
        foreach (var (token, expected) in new[]
        {
            (Token(["auditor"]), "mine"), (Token(["auditor"], "b"), "theirs"), (Token(["auditor", "platform-auditor"]), "mine,platform"),
            (Token(["auditor", "platform-auditor"], null), "platform"), (Token(["auditor"], "a", ("region", "x")), "mine,hidden"),
        })
        {
            using var caller = new Caller(backend, token);
            Assert.Equal((expected, expected), (await caller.FoundAsync(), await backend.FoundAsync(token: token)));
            Assert.Equal(expected.Split(',').Order(), Ids(await caller.ExportAsync(Year)).Split(',').Order());
        }

        async Task Everything(string token, StatusCode expected, string? code)
        {
            using var caller = new Caller(backend, token);
            await RefusedAsync(expected, code, () => caller.SearchAsync());
            await RefusedAsync(expected, code, () => caller.Log.HistoryAsync(new HistoryRequest { Producer = "orders", EntityType = "Order", EntityId = "mine" }, caller.Headers).ResponseAsync);
            await RefusedAsync(expected, code, () => caller.ExportAsync(Year));
        }

        await Everything("", StatusCode.Unauthenticated, null);
        await Everything(Token(["operator", "platform-auditor"]), StatusCode.PermissionDenied, null);
        await Everything(Token(["auditor"], null), StatusCode.PermissionDenied, "NO_READABLE_SCOPE");
        // The role for one of the three is no role for the others.
        using var searcher = new Caller(backend, Token(["searcher"]));
        Assert.Equal("mine", await searcher.FoundAsync());
        await RefusedAsync(StatusCode.PermissionDenied, null, () => searcher.ExportAsync(Year));
    }

    [IntegrationFact]
    public async Task Every_filter_and_every_page_answers_like_rest()
    {
        await Audit.StoreAsync([.. Enumerable.Range(0, 7).Select(i => Event(i.ToString(), i, change: d => i % 2 == 0 ? d : d with
        {
            Producer = "billing", Module = "Billing", Category = AuditCategories.Action, Action = "pay", Outcome = AuditOutcomes.Rejected, Actor = new("user", "s-2", "app", null),
            Entity = new("Invoice", i.ToString(), 1), TraceId = "4bf92f3577b34da6a3ce929d0e0e4736",
        }))]);
        await using var backend = await StartAsync(Audit);
        using var caller = new Caller(backend);
        Dictionary<string, string> values = new()
        {
            ["from"] = "2026-05-31T23:03:00Z", ["to"] = "2026-05-31T23:04:00Z", ["producer"] = "billing", ["module"] = "Billing", ["category"] = "action", ["action"] = "pay", ["outcome"] = "rejected",
            ["actor"] = "s-2", ["client"] = "app", ["entityType"] = "Invoice", ["entityId"] = "3", ["traceId"] = "4bf92f3577b34da6a3ce929d0e0e4736",
        };
        // A filter that is added to one of the two must come to the other.
        Assert.Equal(FilterParameters.Names.Order(), Filter.Descriptor.Fields.InDeclarationOrder().Select(field => field.JsonName).Order());
        Assert.Equal(FilterParameters.Names.Order(), values.Keys.Order());
        foreach (var (name, value) in values)
        {
            var filter = new Filter();
            Filter.Descriptor.Fields.InDeclarationOrder().Single(field => field.JsonName == name).Accessor.SetValue(filter, value);
            if (name == "entityId") filter.EntityType = "Invoice";
            var found = await caller.FoundAsync(filter);
            Assert.Equal((name, await backend.FoundAsync($"{name}={value}{(name == "entityId" ? "&entityType=Invoice" : "")}")), (name, found));
            Assert.NotEqual("6,5,4,3,2,1,0", found);
        }

        // The page of one goes on in the other, and every item is the same.
        var (first, rest) = (await caller.SearchAsync(change: request => request.Limit = 3), await backend.SearchAsync("limit=3"));
        Assert.Equal((3, rest.Next), (first.Items.Count, first.Next));
        foreach (var (one, other) in first.Items.Zip(rest.Items))
        {
            var auditEvent = JsonSerializer.Deserialize<AuditEvent>(one.EventJson)!;
            Assert.True(PayloadHash.IsValid(auditEvent));
            Assert.Equal((other.Event.Id, other.Event.Hash, other.StoredAt), (auditEvent.Id, auditEvent.Hash, one.StoredAt.ToDateTimeOffset()));
        }

        var last = await caller.SearchAsync(change: request => (request.Limit, request.Cursor) = (10, first.Next));
        Assert.Equal(("3,2,1,0", false), (Ids(last.Items.Select(item => item.EventJson)), last.HasNext));
    }

    [IntegrationFact]
    public async Task A_question_that_is_not_understood_is_refused_and_not_answered_with_more()
    {
        await Audit.StoreAsync(Event("1"));
        await using var backend = await StartAsync(Audit);
        using var caller = new Caller(backend);
        foreach (var request in new SearchRequest[]
        {
            new() { Limit = 0 }, new() { Limit = 201 }, new() { Limit = -1 }, new() { Cursor = "x" }, new() { Cursor = "" }, new() { Filter = new() { Producer = "" } }, new() { Filter = new() { Actor = "a\0" } },
            new() { Filter = new() { Actor = new('a', 501) } }, new() { Filter = new() { Category = "changes" } }, new() { Filter = new() { From = "yesterday" } }, new() { Filter = new() { EntityId = "1" } },
            new() { Filter = new() { From = "2026-02-01", To = "2026-01-01" } },
        }) await RefusedAsync(StatusCode.InvalidArgument, "INVALID_QUERY", () => caller.Log.SearchAsync(request, caller.Headers).ResponseAsync);
        await RefusedAsync(StatusCode.InvalidArgument, "REQUIRED", () => caller.ExportAsync(new() { From = "2026-01-01" }));
        await RefusedAsync(StatusCode.InvalidArgument, "REQUIRED", () => caller.Log.HistoryAsync(new HistoryRequest { Producer = "orders", EntityType = "Order" }, caller.Headers).ResponseAsync);

        // A client of a newer contract, whose filter this version does not have: field 100, in the filter and beside it.
        byte[] unknown = [0xA2, 0x06, 0x01, (byte)'x'];
        await RefusedAsync(StatusCode.InvalidArgument, "UNKNOWN_PARAMETER", () => caller.Log.SearchAsync(SearchRequest.Parser.ParseFrom(unknown), caller.Headers).ResponseAsync);
        await RefusedAsync(StatusCode.InvalidArgument, "UNKNOWN_PARAMETER", () => caller.Log.SearchAsync(new SearchRequest { Filter = Filter.Parser.ParseFrom(unknown) }, caller.Headers).ResponseAsync);
    }

    [IntegrationFact]
    public async Task The_history_shows_the_same_gaps_and_an_owner_that_does_not_answer_closes_it()
    {
        AuditEvent Version(int minute, long? version) => Event("42", minute, change: d => d with { Entity = new("Order", "42", version) });
        await Audit.StoreAsync(Version(0, 1), Version(1, null), Version(2, 5));
        await using (var backend = await StartAsync(Audit))
        {
            using var caller = new Caller(backend);
            var request = new HistoryRequest { Producer = "orders", EntityType = "Order", EntityId = "42", Limit = 2 };
            var page = await caller.Log.HistoryAsync(request, caller.Headers);
            request.Cursor = page.Next;
            var all = page.Items.Concat((await caller.Log.HistoryAsync(request, caller.Headers)).Items).ToList();
            var rest = (await backend.HistoryAsync("producer=orders&entityType=Order&entityId=42")).Items;
            Assert.Equal(rest.Select(item => (item.Event.Id, item.Approximate, item.MissingBefore?.From, item.MissingBefore?.To, item.Reduced)),
                all.Select(item => (JsonSerializer.Deserialize<AuditEvent>(item.EventJson)!.Id, item.Approximate, item.MissingBefore?.From, item.MissingBefore?.To, item.Reduced)));
            Assert.Contains(all, item => item.MissingBefore is { From: 2, To: 4 });
        }

        await using var closed = await StartAsync(Audit, options => options.AskHistoryOwner("orders", new("https://127.0.0.1:1/permission")));
        using var other = new Caller(closed);
        await RefusedAsync(StatusCode.Unavailable, "HISTORY_OWNER_UNAVAILABLE", () => other.Log.HistoryAsync(new HistoryRequest { Producer = "orders", EntityType = "Order", EntityId = "42" }, other.Headers).ResponseAsync);
    }

    [IntegrationFact]
    public async Task Every_read_is_recorded_as_over_rest_and_a_broken_export_is_no_whole_one()
    {
        var filler = new string('x', 100_000);
        await Audit.StoreAsync([.. Enumerable.Range(0, 200).Select(i => Event(i.ToString(), i, change: d => d with { Reason = filler }))]);
        var recorder = new Recorder();
        await using var backend = await StartAsync(Audit, options => options.MaxExportEvents = 200, services => services.AddSingleton<IAuditReadRecorder>(recorder));
        using var caller = new Caller(backend);
        await caller.SearchAsync(new() { EntityType = "Order", EntityId = "7" }, request => request.Limit = 5);
        await backend.GetAsync("search?entityType=Order&entityId=7&limit=5");
        await caller.Log.HistoryAsync(new HistoryRequest { Producer = "orders", EntityType = "Order", EntityId = "7" }, caller.Headers);
        await backend.GetAsync("history?producer=orders&entityType=Order&entityId=7");
        var records = recorder.Records.ToArray();
        Assert.Equal("audit.search events=1;query.entityId=7;query.entityType=Order;query.limit=5", records[0]);
        Assert.Equal((records[1], records[3]), (records[0], records[2]));

        Assert.Equal(Enumerable.Range(0, 200).Select(i => i.ToString()), Ids(await caller.ExportAsync(Year)).Split(','));
        Assert.Equal(["audit.export events=200;query.from=2026-01-01;query.to=2027-01-01", "Succeeded events=200"], recorder.Records.Skip(4));

        using var call = caller.Log.Export(new ExportRequest { Filter = Year }, caller.Headers);
        Assert.True(await call.ResponseStream.MoveNext(default));
        await Audit.TakeDatabaseAwayAsync();
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var end = await Assert.ThrowsAsync<RpcException>(async () => { while (await call.ResponseStream.MoveNext(patience.Token)) { } });
        Assert.Equal(StatusCode.Unavailable, end.StatusCode);
        Assert.StartsWith("Failed ", recorder.Records.Last());
        await RefusedAsync(StatusCode.Unavailable, "AUDIT_DATABASE_UNAVAILABLE", () => caller.SearchAsync());
        await Audit.GiveDatabaseBackAsync();

        await Audit.StoreAsync(Event("201", 201));
        await RefusedAsync(StatusCode.FailedPrecondition, "EXPORT_TOO_LARGE", () => caller.ExportAsync(Year));
        recorder.Fails = true;
        await RefusedAsync(StatusCode.Internal, null, () => caller.SearchAsync(new() { EntityType = "Order", EntityId = "7" }));
    }

    [Fact]
    public void A_host_that_lacks_a_part_is_refused()
    {
        void Refused(string expected, Action<WebApplicationBuilder> configure)
        {
            var builder = WebApplication.CreateBuilder();
            configure(builder);
            Assert.Contains(expected, Assert.Throws<InvalidOperationException>(() => builder.Build().MapMPAuditGrpc()).Message);
        }

        Refused("AddMPAuditApi", builder => builder.Services.AddGrpc().AddMPCoreFailureHandling().AddMPAudit());
        void Api(WebApplicationBuilder builder) => builder.Services.AddMPAuditApi(api => (api.AllowRole("auditor", AuditOperations.Search).ConnectionString, api.SingleTenantId, api.RecordReads) = ("Host=x", "only", false));
        Refused("AddMPCoreAuthorization", builder => { Api(builder); builder.Services.AddGrpc().AddMPCoreFailureHandling().AddMPAudit(); });
    }

    private sealed class Recorder : IAuditReadRecorder
    {
        public bool Fails { get; set; }
        public ConcurrentQueue<string> Records { get; } = [];

        private void Add(string what, IReadOnlyDictionary<string, string>? metadata)
        {
            if (Fails) throw new TimeoutException("no record");
            Records.Enqueue($"{what} {string.Join(";", metadata!.OrderBy(entry => entry.Key, StringComparer.Ordinal).Select(entry => $"{entry.Key}={entry.Value}"))}");
        }

        public ValueTask RecordReadAsync(string module, string action, string? entityType, string? entityId, IReadOnlyDictionary<string, string>? metadata, CancellationToken cancellationToken)
        {
            Add(action, metadata);
            return ValueTask.CompletedTask;
        }

        public ValueTask<AuditReadAttempt> StartReadAsync(string module, string action, string? entityType, string? entityId, IReadOnlyDictionary<string, string>? metadata, CancellationToken cancellationToken)
        {
            Add(action, metadata);
            return ValueTask.FromResult(new AuditReadAttempt(Guid.NewGuid(), module, action, entityType, entityId));
        }

        public ValueTask CompleteReadAsync(AuditReadAttempt attempt, AuditOutcome outcome, AuditFailure? failure, IReadOnlyDictionary<string, string>? metadata, CancellationToken cancellationToken)
        {
            Add(outcome.ToString(), metadata);
            return ValueTask.CompletedTask;
        }
    }
}
