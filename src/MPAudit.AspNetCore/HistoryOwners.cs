using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;

namespace MPAudit.AspNetCore;

/// <summary>Asks the service that owns a record whether the caller may see its history. Nothing is remembered, so a permission that was taken away is gone at once.</summary>
internal sealed class HistoryOwners(AuditApiOptions options, IHttpClientFactory clients, ILogger<HistoryOwners> logger)
{
    public const string Client = "MPAudit.HistoryOwner";
    private static readonly JsonSerializerOptions Json = new() { AllowDuplicateProperties = false };

    public enum Verdict { Allowed, Denied, Unknown }

    public async Task<(Verdict Verdict, IReadOnlySet<string>? VisibleFields)> AskAsync(HttpContext context, string producer, string entityType, string entityId)
    {
        if (options.HistoryOwners.Count == 0) return (Verdict.Allowed, null);
        if (!options.HistoryOwners.TryGetValue(producer, out var endpoint))
        {
            logger.LogWarning("The history of {EntityType} is closed: nobody said who decides about producer {Producer}. Call AskHistoryOwner or HistoryByRoleOnly.", entityType, producer);
            return (Verdict.Unknown, null);
        }

        if (endpoint is null) return (Verdict.Allowed, null);
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        patience.CancelAfter(options.HistoryOwnerTimeout);
        try
        {
            using var client = clients.CreateClient(Client);
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = JsonContent.Create(new AuditHistoryQuestion(entityType, entityId), options: JsonSerializerOptions.Default) };
            // The token this host has validated. The owner judges the caller, not this host.
            request.Headers.Authorization = AuthenticationHeaderValue.Parse(context.Request.Headers.Authorization.ToString());
            using var response = await client.SendAsync(request, patience.Token).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.Forbidden) return (Verdict.Denied, null);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                logger.LogWarning("The history of {EntityType} is closed: its owner {Producer} answered {Status}.", entityType, producer, (int)response.StatusCode);
                return (Verdict.Unknown, null);
            }

            var answer = await response.Content.ReadFromJsonAsync<AuditHistoryAnswer>(Json, patience.Token).ConfigureAwait(false);
            return answer is { Allowed: true } ? (Verdict.Allowed, answer.VisibleFields?.ToHashSet(StringComparer.Ordinal)) : (Verdict.Denied, null);
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or OperationCanceledException && !context.RequestAborted.IsCancellationRequested)
        {
            logger.LogWarning(exception, "The history of {EntityType} is closed: its owner {Producer} gave no usable answer.", entityType, producer);
            return (Verdict.Unknown, null);
        }
    }

    /// <summary>
    /// Leaves out what the owner did not name. Anything else that may repeat a value of a field goes too: the reason, the
    /// metadata, the access labels, and members this version does not know. And the hash: whoever has it can try values
    /// until one fits.
    /// </summary>
    public static AuditHistoryItem Reduce(AuditHistoryItem item, IReadOnlySet<string> visible)
    {
        var data = item.Event.Data;
        AuditEventChange[] changes = [.. data.Changes.Where(change => visible.Contains(change.Name))];
        if (changes.Length == data.Changes.Count && data.Reason is null && data.Metadata.Count == 0 && data.Access.Count == 0 && data.Unknown is null && item.Event.Unknown is null) return item;
        return item with
        {
            Reduced = true,
            Event = item.Event with { Hash = null, Unknown = null, Data = data with { Changes = changes, Reason = null, Metadata = new Dictionary<string, string>(), Access = new Dictionary<string, string?>(), Unknown = null } },
        };
    }
}
