using MPAudit.Contracts;
using RabbitMQ.Client;
using Wolverine;
using Wolverine.RabbitMQ;
using Wolverine.RabbitMQ.Internal;

namespace MPAudit.Collector.RabbitMQ;

/// <summary>Registration of the RabbitMQ listeners of the collector.</summary>
public static class RabbitMqAuditListenerExtensions
{
    /// <summary>
    /// Listens to the queue of every registered producer, and answers the services through the fanout exchange
    /// <see cref="AuditContract.ReceiptsDestination"/>, to which each service binds a queue of its own. The host
    /// configures RabbitMQ itself, with <c>UseMPCoreRabbitMq</c> or <c>UseRabbitMq</c>.
    /// </summary>
    /// <remarks>
    /// When this backend reports events too, it has to send them to an exchange with the name of its queue, bound to that
    /// queue. A queue has one mode for both directions, so sending to the queue itself would not be durable, and the
    /// relay refuses to start.
    /// </remarks>
    public static WolverineOptions ListenToMPAuditOnRabbitMq(this WolverineOptions wolverine, AuditCollectorOptions collector)
    {
        ArgumentNullException.ThrowIfNull(wolverine);
        ArgumentNullException.ThrowIfNull(collector);
        foreach (var queue in collector.Producers.Select(collector.DestinationOf))
        {
            // Inline: RabbitMQ hears that a message was received only after the event is stored.
            wolverine.ListenToRabbitQueue(queue).ProcessInline().UseInterop(new RawAuditMapper(queue));
        }

        // One that gets lost is written again, so this route needs no outbox.
        wolverine.PublishMessage<AuditReceipt>().ToRabbitExchange(AuditContract.ReceiptsDestination(collector.Product), exchange => exchange.ExchangeType = Wolverine.RabbitMQ.ExchangeType.Fanout);
        return wolverine;
    }

    /// <summary>
    /// Hands the bytes on unread. The collector judges them, so a message it cannot read is quarantined and not lost
    /// in the serializer, and no property of the sender is believed.
    /// </summary>
    private sealed class RawAuditMapper(string queue) : IRabbitMqEnvelopeMapper
    {
        public void MapIncomingToEnvelope(Envelope envelope, IReadOnlyBasicProperties incoming) =>
            envelope.Message = new ReceivedAuditMessage(queue, envelope.Data ?? []);

        public void MapEnvelopeToOutgoing(Envelope envelope, IBasicProperties outgoing) =>
            throw new NotSupportedException("The audit collector only receives.");
    }
}
