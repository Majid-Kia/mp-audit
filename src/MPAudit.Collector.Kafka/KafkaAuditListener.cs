using Confluent.Kafka;
using MPAudit.Contracts;
using Wolverine;
using Wolverine.Kafka;

namespace MPAudit.Collector.Kafka;

/// <summary>Registration of the Kafka listeners of the collector.</summary>
public static class KafkaAuditListenerExtensions
{
    /// <summary>
    /// Listens to the topic of every registered producer, as one consumer group for each product, and answers the
    /// services on <see cref="AuditContract.ReceiptsDestination"/>. The host configures
    /// Kafka itself, with <c>UseMPCoreKafka</c> or <c>UseKafka</c>; its broker addresses and credentials are used here.
    /// </summary>
    public static WolverineOptions ListenToMPAuditOnKafka(this WolverineOptions wolverine, AuditCollectorOptions collector)
    {
        ArgumentNullException.ThrowIfNull(wolverine);
        ArgumentNullException.ThrowIfNull(collector);
        foreach (var topic in collector.Producers.Select(collector.DestinationOf)) wolverine.ListenToAuditTopic(collector, topic, static (topic, body) => new(topic, body));

        // One that gets lost is written again, so this route needs no outbox.
        wolverine.PublishMessage<AuditReceipt>().ToKafkaTopic(AuditContract.ReceiptsDestination(collector.Product));
        return wolverine;
    }

    /// <param name="wolverine">The host.</param>
    /// <param name="collector">The collector.</param>
    /// <param name="topic">The topic.</param>
    /// <param name="read">What the collector gets for the bytes of a message on that topic. It must not throw.</param>
    internal static void ListenToAuditTopic(this WolverineOptions wolverine, AuditCollectorOptions collector, string topic, Func<string, byte[], ReceivedAuditMessage> read)
    {
        // As a group of one topic, which Wolverine keeps apart from the topic itself. The backend may be a producer
        // too, and sends to its own topic with the durable outbox. A topic has one mode for both directions, so
        // listening to the topic itself would make that outbox inline, and events would be lost when Kafka is away.
        wolverine.ListenToKafkaTopics(topic);
        var group = wolverine.Transports.AllEndpoints().OfType<KafkaTopicGroup>().Single(group => group.TopicNames.SequenceEqual([topic]));
        new KafkaListenerConfiguration(group)
            // Inline: the offset moves only after the event is stored.
            .ProcessInline()
            .UseInterop(new RawAuditMapper(topic, read))
            // Extend, not Configure, which would drop the credentials the host has set.
            .ExtendConsumerConfiguration(consumer =>
            {
                consumer.GroupId = GroupOf(collector);
                // A new group reads what was sent before the collector first ran.
                consumer.AutoOffsetReset = AutoOffsetReset.Earliest;
                // Kafka's client can lose its first question about the topic, when the connection it was sent on is
                // replaced at that moment. It then reads nothing until it asks again: after five minutes by default.
                consumer.TopicMetadataRefreshIntervalMs ??= 10_000;
            });
    }

    /// <summary>The consumer group. It holds the product key, so two products on one broker do not disturb each other.</summary>
    public static string GroupOf(AuditCollectorOptions collector)
    {
        ArgumentNullException.ThrowIfNull(collector);
        return $"{collector.Product}.audit-collector";
    }

    /// <summary>
    /// Hands the bytes on unread. The collector judges them, so a message it cannot read is quarantined and not lost
    /// in the serializer, and no header of the sender is believed.
    /// </summary>
    private sealed class RawAuditMapper(string topic, Func<string, byte[], ReceivedAuditMessage> read) : IKafkaEnvelopeMapper
    {
        public void MapIncomingToEnvelope(Envelope envelope, Message<string, byte[]> incoming) =>
            envelope.Message = read(topic, incoming.Value ?? []);

        public void MapEnvelopeToOutgoing(Envelope envelope, Message<string, byte[]> outgoing) =>
            throw new NotSupportedException("The audit collector only receives.");
    }
}
