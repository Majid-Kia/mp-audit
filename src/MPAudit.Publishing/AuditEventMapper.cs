using MPAudit.Contracts;
using MPCore.Audit;

namespace MPAudit.Publishing;

/// <summary>
/// Turns a stored record of MP Core into an event of the contract. The same record always gives the same event and
/// the same hash, so one that is sent again is recognised as a repeat.
/// </summary>
internal static class AuditEventMapper
{
    public static AuditEvent Map(AuditEntry entry, string product, string producer)
    {
        var category = Category(entry.Category);
        return PayloadHash.Seal(AuditEventSize.Fit(new AuditEvent
        {
            Id = Required(entry.EventId, nameof(entry.EventId)).ToString(),
            Source = AuditContract.SourceOf(product, producer),
            Type = AuditContract.TypeOf(category),
            Time = entry.OccurredAtUtc.ToUniversalTime(),
            Data = new AuditEventData
            {
                Product = product,
                Producer = producer,
                Category = category,
                Module = entry.Module,
                Action = entry.Action,
                Outcome = Outcome(entry.Outcome),
                Scope = Required(entry.Scope, nameof(entry.Scope)) == AuditScopeKind.Platform
                    ? new AuditEventScope(AuditEventScope.Platform, null)
                    : new AuditEventScope(AuditEventScope.Tenant, entry.TenantId ?? throw Incomplete(nameof(entry.TenantId))),
                Actor = Actor(entry.Actor),
                RetentionClass = entry.RetentionClass ?? throw Incomplete(nameof(entry.RetentionClass)),
                Access = entry.AccessAttributes,
                Entity = entry.EntityType is null ? null : new AuditEventEntity(entry.EntityType, entry.EntityId, entry.RecordVersion),
                Changes = [.. entry.Changes.Select(change => new AuditEventChange(change.Name, change.Before, change.After))],
                Failure = entry.Failure is null ? null : new AuditEventFailure(entry.Failure.Domain, entry.Failure.Code),
                Reason = entry.Reason,
                TraceId = entry.CorrelationId,
                SpanId = entry.OperationId,
                Position = entry.Position,
                Metadata = entry.Metadata,
            },
        }));
    }

    /// <summary>The user name stays in the service. For a system actor the same field names a process, not a person.</summary>
    private static AuditEventActor Actor(AuditActor actor) => actor.Kind switch
    {
        AuditActorKind.Anonymous => new("anonymous", actor.SubjectId, actor.ClientId, null),
        AuditActorKind.User => new("user", actor.SubjectId, actor.ClientId, null),
        AuditActorKind.Service => new("service", actor.SubjectId, actor.ClientId, null),
        AuditActorKind.System => new("system", actor.SubjectId, actor.ClientId, actor.UserName),
        _ => throw Unknown(actor.Kind),
    };

    private static string Category(AuditCategory category) => category switch
    {
        AuditCategory.EntityChange => AuditCategories.Change,
        AuditCategory.BusinessAction => AuditCategories.Action,
        AuditCategory.Read => AuditCategories.Read,
        AuditCategory.CaptureGap => AuditCategories.Gap,
        _ => throw Unknown(category),
    };

    private static string Outcome(AuditOutcome outcome) => outcome switch
    {
        AuditOutcome.Succeeded => AuditOutcomes.Succeeded,
        AuditOutcome.Rejected => AuditOutcomes.Rejected,
        AuditOutcome.Failed => AuditOutcomes.Failed,
        AuditOutcome.Started => AuditOutcomes.Started,
        _ => throw Unknown(outcome),
    };

    private static T Required<T>(T? value, string name) where T : struct => value ?? throw Incomplete(name);

    private static InvalidOperationException Incomplete(string name) => new($"An audit record has no {name}.");

    private static NotSupportedException Unknown<T>(T value) where T : struct, Enum =>
        new($"This version of MPAudit.Publishing does not know the {typeof(T).Name} {value}. Update it together with MP Core.");
}
