using System.Globalization;
using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.AspNetCore.Server;
using Grpc.Core;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MPAudit.AspNetCore;
using MPAudit.Grpc.V1;
using MPCore.Transport.Grpc;

namespace MPAudit.Grpc;

/// <summary>Registration of the audit search over gRPC.</summary>
public static class AuditGrpcExtensions
{
    /// <summary>
    /// Adds the audit search to the gRPC services of the host, after <c>AddGrpc().AddMPCoreFailureHandling()</c>. The rules
    /// come from <c>AddMPAuditApi</c>, which the host calls too. Its messages stay out of the logs.
    /// </summary>
    public static IGrpcServerBuilder AddMPAudit(this IGrpcServerBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddSingleton<Marker>();
        return builder.AddMPCoreSensitiveMessages(AuditLog.Descriptor.FullName);
    }

    /// <summary>Maps the service <c>mpaudit.v1.AuditLog</c>. Refuses a host that lacks a part the checks depend on.</summary>
    public static GrpcServiceEndpointConventionBuilder MapMPAuditGrpc(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        _ = AuditApiExtensions.Require(endpoints.ServiceProvider);
        if (endpoints.ServiceProvider.GetService<Marker>() is null) throw new InvalidOperationException("The audit search over gRPC is not registered: call AddMPAudit on AddGrpc().");
        // Otherwise a refusal would reach the caller as an unknown error, and its text might tell too much.
        if (endpoints.ServiceProvider.GetService<IGrpcRetrySafetyPolicy>() is null) throw new InvalidOperationException("The audit search over gRPC needs the failure handling of MP Core: call AddMPCoreFailureHandling on AddGrpc().");
        return endpoints.MapGrpcService<AuditLogService>();
    }

    private sealed class Marker;
}

/// <summary>The service. Everything but the messages is shared with the REST API.</summary>
[Authorize]
internal sealed class AuditLogService(AuditApi api) : AuditLog.AuditLogBase
{
    [Authorize(AuditApiExtensions.SearchPolicy)]
    public override Task<SearchResponse> Search(SearchRequest request, ServerCallContext context)
    {
        var http = context.GetHttpContext();
        return api.GuardAsync(http, async view =>
        {
            var asked = Asked(request, request.Filter);
            var page = await api.FindAsync(http, Described(asked), view, FilterOf(asked), asked.GetValueOrDefault("limit"), asked.GetValueOrDefault("cursor")).ConfigureAwait(false);
            var response = new SearchResponse { Items = { page.Items.Select(item => new SearchItem { StoredAt = item.StoredAt.ToTimestamp(), EventJson = JsonSerializer.Serialize(item.Event) }) } };
            if (page.Next is not null) response.Next = page.Next;
            return response;
        });
    }

    [Authorize(AuditApiExtensions.HistoryPolicy)]
    public override Task<HistoryResponse> History(HistoryRequest request, ServerCallContext context)
    {
        var http = context.GetHttpContext();
        return api.GuardAsync(http, async view =>
        {
            var asked = Asked(request);
            var page = await api.FollowAsync(http, Described(asked), view, asked.GetValueOrDefault("producer"), asked.GetValueOrDefault("entityType"), asked.GetValueOrDefault("entityId"), asked.GetValueOrDefault("limit"), asked.GetValueOrDefault("cursor")).ConfigureAwait(false);
            var response = new HistoryResponse
            {
                Items =
                {
                    page.Items.Select(item => new HistoryItem
                    {
                        StoredAt = item.StoredAt.ToTimestamp(), EventJson = JsonSerializer.Serialize(item.Event), Approximate = item.Approximate, Reduced = item.Reduced,
                        MissingBefore = item.MissingBefore is { } missing ? new() { From = missing.From, To = missing.To } : null,
                    }),
                },
            };
            if (page.Next is not null) response.Next = page.Next;
            return response;
        });
    }

    [Authorize(AuditApiExtensions.ExportPolicy)]
    public override async Task Export(ExportRequest request, IServerStreamWriter<ExportResponse> responseStream, ServerCallContext context)
    {
        var http = context.GetHttpContext();
        var (export, attempt) = await api.GuardAsync(http, view =>
        {
            var asked = Asked(request, request.Filter);
            return api.OpenAsync(http, Described(asked), view, FilterOf(asked));
        }).ConfigureAwait(false);
        if (!await api.SendAsync(http, export, attempt, line => responseStream.WriteAsync(new ExportResponse { EventJson = line }, context.CancellationToken)).ConfigureAwait(false))
        {
            // The status OK would say that this was all of it.
            throw new RpcException(new Status(StatusCode.Unavailable, "The export broke off."));
        }
    }

    /// <summary>The fields that were given, by the names the REST API has for them, each checked like a parameter there.</summary>
    private static Dictionary<string, string> Asked(params IMessage?[] messages)
    {
        Dictionary<string, string> asked = [];
        foreach (var message in messages.OfType<IMessage>())
        {
            // Of a newer version of the contract. To ignore a filter would answer more than was asked for.
            if (message is SearchRequest or HistoryRequest or ExportRequest or Filter && UnknownFields(message)) throw new InvalidAuditRequestException("filter", "UNKNOWN_PARAMETER");
            foreach (var field in message.Descriptor.Fields.InDeclarationOrder().Where(field => field.FieldType != Google.Protobuf.Reflection.FieldType.Message && field.Accessor.HasValue(message)))
            {
                var value = Convert.ToString(field.Accessor.GetValue(message), CultureInfo.InvariantCulture)!;
                AuditRequests.RequireValue(field.JsonName, value);
                asked[field.JsonName] = value;
            }
        }

        return asked;
    }

    /// <summary>Whether the message has fields this version does not know: they are in its bytes and in none of its fields.</summary>
    private static bool UnknownFields(IMessage message)
    {
        var known = message.Descriptor.Parser.WithDiscardUnknownFields(true).ParseFrom(message.ToByteString());
        return known.CalculateSize() != message.CalculateSize();
    }

    private static FilterParameters FilterOf(Dictionary<string, string> asked)
    {
        string? Of(string name) => asked.GetValueOrDefault(name);
        return new(Of("from"), Of("to"), Of("producer"), Of("module"), Of("category"), Of("action"), Of("outcome"), Of("actor"), Of("client"), Of("entityType"), Of("entityId"), Of("traceId"));
    }

    /// <summary>As the REST API records it, so that both are found with one question.</summary>
    private static Dictionary<string, string> Described(Dictionary<string, string> asked) => asked.Where(field => field.Key != "cursor").ToDictionary(field => "query." + field.Key, field => field.Value);
}
