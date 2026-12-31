using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace MPAudit.Collector;

/// <summary>
/// Reads YAML by a JSON Schema: the schema says what may stand where and what a value means, so a role called
/// <c>no</c> stays a word. It knows the part of JSON Schema that the profile uses, and throws at any other keyword.
/// </summary>
internal sealed class AuditProfileReader(JsonElement root)
{
    private readonly List<(long Line, string Text)> _problems = [];

    /// <summary>What is wrong, in the order of the file.</summary>
    public IReadOnlyList<string> Problems => [.. _problems.OrderBy(problem => problem.Line).Select(problem => problem.Text)];

    /// <summary>The content as JSON. Use it only when there are no problems.</summary>
    public JsonNode? Read(string yaml)
    {
        var stream = new YamlStream();
        try
        {
            stream.Load(new StringReader(yaml));
        }
        catch (YamlException exception)
        {
            _problems.Add((exception.Start.Line, $"line {exception.Start.Line}: {exception.InnerException?.Message ?? exception.Message}"));
            return null;
        }

        if (stream.Documents.Count == 1) return Read(stream.Documents[0].RootNode, root, "");
        _problems.Add((1, stream.Documents.Count == 0 ? "The file is empty." : "The file holds more than one document."));
        return null;
    }

    private JsonNode? Read(YamlNode node, JsonElement schema, string path)
    {
        if (schema.TryGetProperty("$ref", out var reference)) schema = root.GetProperty("$defs").GetProperty(reference.GetString()!["#/$defs/".Length..]);
        string? type = null, pattern = null;
        long? minimum = null, maximum = null;
        List<string>? choices = null;
        var (least, unique, open) = (0, false, true);
        JsonElement properties = default, names = default, others = default, items = default;
        string[] required = [], planned = [];
        foreach (var keyword in schema.EnumerateObject())
        {
            switch (keyword.Name)
            {
                case "type": type = keyword.Value.GetString(); break;
                case "pattern": pattern = keyword.Value.GetString(); break;
                case "minimum": minimum = keyword.Value.GetInt64(); break;
                case "maximum": maximum = keyword.Value.GetInt64(); break;
                case "const": choices = [keyword.Value.ToString().ToLowerInvariant()]; type = keyword.Value.ValueKind == JsonValueKind.True ? "boolean" : "string"; break;
                case "enum": choices = [.. keyword.Value.EnumerateArray().Select(value => value.GetString()!)]; type = "string"; break;
                case "properties": properties = keyword.Value; break;
                case "propertyNames": names = keyword.Value; break;
                case "additionalProperties": (open, others) = (keyword.Value.ValueKind != JsonValueKind.False, keyword.Value); break;
                case "items": items = keyword.Value; break;
                case "minItems" or "minProperties": least = keyword.Value.GetInt32(); break;
                case "uniqueItems": unique = keyword.Value.GetBoolean(); break;
                case "required": required = Strings(keyword.Value); break;
                case "x-planned": planned = Strings(keyword.Value); break;
                case "$schema" or "$id" or "$defs" or "title" or "description": break;
                default: throw new NotSupportedException($"The profile schema uses '{keyword.Name}', which this reader does not know.");
            }
        }

        switch (type)
        {
            case "object" when node is YamlMappingNode map:
                var result = new JsonObject();
                foreach (var (key, value) in map.Children)
                {
                    if (key is not YamlScalarNode { Value: { } name })
                    {
                        Problem(key, path, "a name must be a word");
                        continue;
                    }

                    var at = path.Length == 0 ? name : $"{path}.{name}";
                    if (properties.ValueKind == JsonValueKind.Object && properties.TryGetProperty(name, out var known)) result[name] = Read(value, known, at);
                    else if (planned.Contains(name)) Problem(key, at, "is part of the design and not built yet. Leave it out: it would do nothing");
                    else if (!open) Problem(key, at, "is not known. Known here: " + string.Join(", ", properties.EnumerateObject().Select(property => property.Name)));
                    else if (!IsText(name) || (names.ValueKind == JsonValueKind.Object && !Regex.IsMatch(name, names.GetProperty("pattern").GetString()!))) Problem(key, at, "is not a valid name");
                    else result[name] = Read(value, others, at);
                }

                foreach (var name in required.Where(name => !map.Children.Keys.OfType<YamlScalarNode>().Any(key => key.Value == name))) Problem(node, path.Length == 0 ? name : $"{path}.{name}", "is missing");
                if (map.Children.Count < least) Problem(node, path, "is empty");
                return result;
            case "array" when node is YamlSequenceNode sequence:
                var list = new JsonArray([.. sequence.Children.Select((item, i) => Read(item, items, $"{path}[{i + 1}]"))]);
                if (list.Count < least) Problem(node, path, "is empty");
                if (unique && list.Select(item => item?.ToJsonString()).GroupBy(item => item).FirstOrDefault(group => group.Key is not null && group.Count() > 1) is { } twice) Problem(node, path, $"names {twice.Key} twice");
                return list;
            case "object" or "array":
                Problem(node, path, type == "object" ? "must hold names and values" : "must be a list");
                return null;
        }

        if (node is not YamlScalarNode { Value: { } text } scalar || (scalar.Style == ScalarStyle.Plain && text is "" or "~" or "null"))
        {
            Problem(node, path, node is YamlScalarNode ? "has no value" : "must be one value");
            return null;
        }

        if (choices?.Contains(text) == false) return Refused($"is '{text}'. Allowed: {string.Join(", ", choices)}");
        if (type == "boolean") return text is "true" or "false" ? text == "true" : Refused("must be true or false");
        if (type == "integer") return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && !(number < minimum || number > maximum) ? number : Refused("must be a whole number, " + (maximum is null ? $"{minimum} or more" : $"{minimum} to {maximum}"));
        if (type != "string") throw new NotSupportedException($"The profile schema uses the type '{type}', which this reader does not know.");
        if (!IsText(text) || (pattern is not null && !Regex.IsMatch(text, pattern))) return Refused($"does not have the right form: '{text}'");
        return text;

        JsonNode? Refused(string why)
        {
            Problem(node, path, why);
            return null;
        }
    }

    // A line break at the end would pass "$" in a pattern.
    private static bool IsText(string value) => !value.Any(char.IsControl);

    private static string[] Strings(JsonElement list) => [.. list.EnumerateArray().Select(item => item.GetString()!)];

    private void Problem(YamlNode node, string path, string why) => _problems.Add((node.Start.Line, $"line {node.Start.Line}: {(path.Length == 0 ? "the file" : path)} {why}."));
}
