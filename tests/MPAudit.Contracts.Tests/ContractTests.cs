using System.Text.Json;
using Xunit;

namespace MPAudit.Contracts.Tests;

public sealed class ContractTests
{
    /// <summary>Every member filled, with text that encoders treat differently.</summary>
    private static readonly AuditEvent Full = new()
    {
        Id = "0198c0de-0000-7000-8000-000000000001",
        Source = AuditContract.SourceOf("shop", "ordering"),
        Type = AuditContract.TypeOf(AuditCategories.Change),
        Time = new DateTimeOffset(2026, 12, 29, 10, 0, 0, TimeSpan.Zero).AddTicks(1234560),
        Data = new AuditEventData
        {
            Product = "shop", Producer = "ordering", Category = AuditCategories.Change, Module = "Orders", Action = "Updated", Outcome = AuditOutcomes.Succeeded,
            Scope = new(AuditEventScope.Tenant, "t-1"), Actor = new("user", "s-1", "web", null), RetentionClass = "standard",
            Access = new Dictionary<string, string?> { ["city"] = "İzmir", ["Unit"] = null }, Entity = new("Order", "42", 7),
            Changes = [new("Note", "a\"b\\c/<é>\u2028", "😀\t\n\u0001")], Failure = new("d", "c"), Reason = "r", TraceId = "t", SpanId = "s", Position = 0,
            Metadata = new Dictionary<string, string> { ["b"] = "2", ["a"] = "1" },
        },
    };

    /// <summary>
    /// The expected hash was computed outside .NET, by eng/check-canonical-hash.py, from the rules of RFC 8785. A
    /// change of this value breaks every stored event: it needs a new contract version.
    /// </summary>
    [Fact]
    public void The_canonical_hash_is_the_one_another_implementation_computes() =>
        Assert.Equal("sha256:53b262bffc145626de4a29b960e039bea190b79ebd36f4ad69053597f2b155f7", PayloadHash.Compute(Full));

    [Fact]
    public void An_event_keeps_its_hash_through_the_wire_and_any_change_breaks_it()
    {
        var sealedEvent = PayloadHash.Seal(Full);
        Assert.True(PayloadHash.IsValid(sealedEvent));
        Assert.False(PayloadHash.IsValid(Full));

        foreach (var options in new[] { JsonSerializerOptions.Default, JsonSerializerOptions.Web, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseUpper, WriteIndented = true } })
        {
            var received = JsonSerializer.Deserialize<AuditEvent>(JsonSerializer.Serialize(sealedEvent, options), options)!;
            Assert.True(PayloadHash.IsValid(received));
        }

        Assert.False(PayloadHash.IsValid(sealedEvent with { Id = "0198c0de-0000-7000-8000-000000000002" }));
        Assert.False(PayloadHash.IsValid(sealedEvent with { Time = sealedEvent.Time.AddMicroseconds(1) }));
        Assert.False(PayloadHash.IsValid(sealedEvent with { Data = sealedEvent.Data with { Scope = new(AuditEventScope.Tenant, "t-2") } }));
        Assert.False(PayloadHash.IsValid(sealedEvent with { Data = sealedEvent.Data with { Changes = [] } }));
    }

    /// <summary>A sender of a later 2.x adds a member. This receiver does not know it, and must neither lose it nor call the event forged.</summary>
    [Fact]
    public void A_member_added_later_survives_and_is_covered_by_the_hash()
    {
        var json = JsonSerializer.Serialize(PayloadHash.Seal(Full));
        var later = JsonSerializer.Deserialize<AuditEvent>(json.Insert(1, "\"traceparent\":\"x\",").Replace("\"product\":", "\"bulk\":{\"id\":\"b\",\"chunk\":3},\"product\":"))!;
        Assert.False(PayloadHash.IsValid(later));
        var received = JsonSerializer.Deserialize<AuditEvent>(JsonSerializer.Serialize(PayloadHash.Seal(later)))!;
        Assert.True(PayloadHash.IsValid(received));
        Assert.Contains("\"bulk\":{\"chunk\":3,\"id\":\"b\"}", PayloadHash.Canonical(received));
    }

    /// <summary>The schema and the C# types are written by hand, twice. This holds them together.</summary>
    [Fact]
    public void The_schema_names_exactly_the_members_the_types_write()
    {
        using var schema = JsonDocument.Parse(AuditContract.OpenSchema());
        var written = JsonSerializer.SerializeToElement(PayloadHash.Seal(Full) with { Data = Full.Data with { Actor = new("system", "s", "c", "job"), Shortened = true } });
        Compare(schema.RootElement, written, "$");
        Assert.Equal(AuditContract.Schema, schema.RootElement.GetProperty("$id").GetString());
        using var digest = JsonDocument.Parse(AuditContract.OpenDigestSchema());
        Compare(digest.RootElement, JsonSerializer.SerializeToElement(new AuditDigest { Id = "1", Source = "s", Time = default, Data = new(1, new Dictionary<string, string>()) { Settings = new Dictionary<string, string>() } }), "$");
        using var receipt = JsonDocument.Parse(AuditContract.OpenReceiptSchema());
        Compare(receipt.RootElement, JsonSerializer.SerializeToElement(new AuditReceipt { Id = "1", Source = "s", Time = default, Data = new("p", [], [new(1, 2)], new Dictionary<Guid, IReadOnlyList<Guid>>()) }), "$");
        Assert.Equal((AuditContract.ReceiptSchema, AuditContract.ReceiptType), (receipt.RootElement.GetProperty("$id").GetString(), receipt.RootElement.GetProperty("properties").GetProperty("type").GetProperty("const").GetString()));
        Assert.Equal((AuditContract.DigestSchema, AuditContract.DigestType), (digest.RootElement.GetProperty("$id").GetString(), digest.RootElement.GetProperty("properties").GetProperty("type").GetProperty("const").GetString()));

        static void Compare(JsonElement schema, JsonElement value, string path)
        {
            if (schema.TryGetProperty("oneOf", out var choices)) schema = choices[0];
            if (schema.TryGetProperty("properties", out var properties))
            {
                Assert.Equal((path, string.Join(",", properties.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal))),
                    (path, string.Join(",", value.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal))));
                foreach (var member in value.EnumerateObject()) Compare(properties.GetProperty(member.Name), member.Value, $"{path}.{member.Name}");
            }
            else if (schema.TryGetProperty("items", out var items))
            {
                foreach (var item in value.EnumerateArray()) Compare(items, item, path + "[]");
            }
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("Shop")]
    [InlineData("shop.eu")]
    [InlineData("1shop")]
    [InlineData("shop\n")]
    [InlineData("shop/ordering")]
    public void A_key_that_could_blur_two_producers_is_refused(string key)
    {
        Assert.Throws<ArgumentException>(() => AuditContract.EventsDestination(key, "ordering"));
        Assert.Throws<ArgumentException>(() => AuditContract.SourceOf("shop", key));
    }
}
