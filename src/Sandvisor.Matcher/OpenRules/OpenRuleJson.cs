using System.Buffers;
using System.Globalization;
using System.Text.Json;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>Versioned, closed grammar. Both import and export use explicit JSON operations for Native AOT.</summary>
public static partial class OpenRuleJson
{
    private const int MaxConditions = 16;
    private const int MaxChoices = 16;
    private const int MaxLiteralChars = 1_024;
    private const int MaxLiterals = 4_096;

    internal sealed record Document(int Version, Dictionary<string, string[]> Lists, Rule[] Rules);

    /// <summary>
    /// Returns the deterministic canonical UTF-8 JSON encoding of a compiled <see cref="OpenRuleSet"/>.
    /// Safe for TOCTOU-hardened storage after parsing untrusted administrator JSON packs.
    /// </summary>
    public static byte[] Encode(OpenRuleSet ruleSet)
    {
        ArgumentNullException.ThrowIfNull(ruleSet);
        return ruleSet.Export();
    }

    /// <summary>
    /// Parses, validates, and canonically re-encodes an OpenRules JSON document without retaining raw input bytes.
    /// </summary>
    public static byte[] Canonicalize(ReadOnlyMemory<byte> input, bool enableAll = false)
    {
        Document document = Decode(input, enableAll);
        return Encode(document);
    }

    internal static Document Decode(ReadOnlyMemory<byte> input, bool enableAll = false)
    {
        Require(input.Length is > 0 and <= MaxBytes, "Rule file size is invalid.");
        if (input.Span.StartsWith("\uFEFF"u8))
        {
            input = input[3..];
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                input,
                new JsonDocumentOptions { MaxDepth = 32, AllowDuplicateProperties = false });
            JsonElement root = document.RootElement;
            int version = Integer(root, "version");
            Require(version is 1 or 2, "Unsupported rule version.");
            if (version == 1)
            {
                ObjectFields(root, "version", "rules");
            }
            else
            {
                ObjectFields(root, "version", "lists", "rules");
            }

            int budget = MaxLiterals;
            Dictionary<string, string[]> lists = ReadLists(root, ref budget);
            JsonElement items = Required(root, "rules");
            Require(
                items.ValueKind == JsonValueKind.Array && items.GetArrayLength() is > 0 and <= MaxRules,
                "Invalid rule array size.");
            var rules = new Rule[items.GetArrayLength()];
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var groups = new Dictionary<string, (string Id, string Title)>(StringComparer.OrdinalIgnoreCase);
            int graphs = 0;
            int index = 0;
            foreach (JsonElement item in items.EnumerateArray())
            {
                Rule rule = ReadRule(item, index, version, lists, ref budget);
                if (enableAll)
                {
                    rule = rule with { Enabled = true };
                }

                Require(
                    !rule.Enabled || (rule.Graph is null && rule.ActivityGraph is null) || ++graphs <= MaxBuiltInGraphs,
                    "Too many enabled graphs.");
                Require(ids.Add(rule.Id), "Duplicate rule id.");
                if (rule.Group is { } group && rule.GroupTitle is { } title)
                {
                    Require(
                        groups.TryAdd(group, (group, title)) || groups[group] == (group, title),
                        "Group spelling and title must agree across members.");
                }

                rules[index++] = rule;
            }

            return new Document(version, lists, rules);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException or FormatException)
        {
            // Parser diagnostics can quote untrusted rule text.
            throw new InvalidDataException("Invalid rule JSON or text encoding.");
        }
    }

    internal static void ObjectFields(JsonElement item, params ReadOnlySpan<string> allowed)
    {
        Require(item.ValueKind == JsonValueKind.Object, "Expected an object.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty property in item.EnumerateObject())
        {
            string name = property.Name;
            Require(seen.Add(name), "Duplicate property.");
            Require(allowed.Contains(name), "Unexpected property.");
        }
    }

    internal static JsonElement Required(JsonElement item, string name) =>
        item.TryGetProperty(name, out JsonElement value) ? value : throw new InvalidDataException($"Missing {name}.");

    internal static int Integer(JsonElement item, string name)
    {
        JsonElement value = Required(item, name);
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number)
            ? number
            : throw new InvalidDataException($"Expected an integer for {name}.");
    }

    internal static string Text(JsonElement item, int limit)
    {
        if (item.ValueKind != JsonValueKind.String || item.GetString() is not { Length: > 0 } value
            || value.Length > limit || value.Contains('\0'))
        {
            throw new InvalidDataException("Expected nonempty bounded text.");
        }

        return value;
    }

    internal static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidDataException(message);
        }
    }

    internal static byte[] Encode(Document document)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        writer.WriteNumber("version", document.Version);
        if (document.Lists.Count != 0)
        {
            writer.WriteStartObject("lists");
            foreach ((string key, string[] values) in document.Lists.OrderBy(static entry => entry.Key, StringComparer.Ordinal))
            {
                writer.WriteStartArray(key);
                foreach (string value in values)
                {
                    writer.WriteStringValue(value);
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
        }

        writer.WriteStartArray("rules");
        // Rule order is also the order in which a single event reports hits.
        foreach (Rule rule in document.Rules)
        {
            writer.WriteStartObject();
            writer.WriteString("id", rule.Id);
            writer.WriteString("title", rule.Title);
            if (rule.Description is { } description)
            {
                writer.WriteString("description", description);
            }

            if (rule.Group is { } group)
            {
                writer.WriteString("group", group);
                writer.WriteString("groupTitle", rule.GroupTitle);
            }

            writer.WriteString("severity", rule.Severity);
            writer.WriteBoolean("enabled", rule.Enabled);
            if (rule.ActivityGraph is { } activity)
            {
                activity.Write(writer);
            }
            else if (rule.FileRate is { } rate)
            {
                rate.Write(writer);
            }
            else if (rule.Sequence is { } steps)
            {
                WriteSequence(writer, steps);
            }
            else if (rule.Graph is { } graph)
            {
                writer.WritePropertyName("graph");
                graph.Write(writer);
            }
            else
            {
                writer.WriteString("event", rule.Event);
                WriteExpression(writer, "where", rule.Where!, document.Version);
                if (rule.Except is { } except)
                {
                    WriteExpression(writer, "except", except, document.Version);
                }

                if (rule.After is { } lead)
                {
                    writer.WriteStartObject("after");
                    writer.WriteString("event", lead.Event);
                    WriteExpression(writer, "where", lead.Where, document.Version);
                    writer.WriteEndObject();
                }
            }

            if (rule.DistinctBy is { } field)
            {
                writer.WriteString("distinctBy", field);
            }

            if (rule.PathEvidence is { } pathEvidence)
            {
                writer.WriteString("pathEvidence", pathEvidence);
            }

            if (rule.Count > 0)
            {
                writer.WriteNumber("count", rule.Count);
            }

            if (rule.WithinSeconds > 0)
            {
                writer.WriteNumber("withinSeconds", rule.WithinSeconds);
            }

            writer.WriteEndObject();
        }

        writer.WriteEndArray();
        writer.WriteEndObject();
        writer.Flush();
        Require(buffer.WrittenCount <= MaxBytes, "Canonical rule file exceeds the size limit.");
        return buffer.WrittenSpan.ToArray();
    }

    private static bool ValidIdentifier(string id) =>
        char.IsAsciiLetterOrDigit(id[0]) && id.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    private static string Identifier(JsonElement value)
    {
        string id = Text(value, 64);
        Require(ValidIdentifier(id), "Invalid rule id.");
        return id;
    }

    private static string DisplayText(JsonElement value, int limit)
    {
        string title = Text(value, limit);
        Require(
            !string.IsNullOrWhiteSpace(title) && !title.Any(static c => char.GetUnicodeCategory(c) is
                UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator),
            "Invalid rule title or description.");
        return title;
    }

    private static Rule ReadRule(
        JsonElement item,
        int index,
        int version,
        Dictionary<string, string[]> lists,
        ref int budget)
    {
        if (version == 1)
        {
            ObjectFields(
                item,
                "id",
                "title",
                "description",
                "group",
                "groupTitle",
                "severity",
                "enabled",
                "event",
                "where",
                "except",
                "after",
                "count",
                "withinSeconds");
        }
        else
        {
            ObjectFields(
                item,
                "id",
                "title",
                "description",
                "group",
                "groupTitle",
                "severity",
                "enabled",
                "event",
                "where",
                "except",
                "after",
                "count",
                "withinSeconds",
                "sequence",
                "graph",
                "distinctBy",
                "pathEvidence",
                "fileRate",
                "activityGraph");
        }

        string id = Identifier(Required(item, "id"));
        string title = DisplayText(Required(item, "title"), 160);
        string? description = item.TryGetProperty("description", out JsonElement detail) ? DisplayText(detail, 240) : null;
        string? group = item.TryGetProperty("group", out JsonElement groupId) ? Identifier(groupId) : null;
        string? groupTitle = item.TryGetProperty("groupTitle", out JsonElement heading) ? DisplayText(heading, 160) : null;
        Require((group is null) == (groupTitle is null), "Group needs both group and groupTitle.");
        string severity = item.TryGetProperty("severity", out JsonElement label) ? Text(label, 16) : "info";
        Require(severity is "info" or "suspicious" or "malicious", "Invalid rule severity.");
        bool enabled = !item.TryGetProperty("enabled", out JsonElement flag) || flag.GetBoolean();
        if (item.TryGetProperty("fileRate", out JsonElement band))
        {
            ObjectFields(item, "id", "title", "description", "group", "groupTitle", "severity", "enabled", "fileRate");
            OpenFileRate rate = OpenFileRate.Parse(band);
            return new Rule(
                index,
                id,
                title,
                description,
                group,
                groupTitle,
                severity,
                enabled,
                rate.Event,
                null,
                null,
                null,
                0,
                0,
                FileRate: rate);
        }

        int window = item.TryGetProperty("withinSeconds", out _) ? Integer(item, "withinSeconds") : 0;
        if (item.TryGetProperty("activityGraph", out JsonElement activity))
        {
            ObjectFields(
                item,
                "id",
                "title",
                "description",
                "group",
                "groupTitle",
                "severity",
                "enabled",
                "activityGraph",
                "withinSeconds");
            Require(window is >= 1 and <= 86_400, "An activity graph needs a time window.");
            OpenActivityGraph plan = OpenActivityGraph.Parse(activity, lists, ref budget);
            Require(
                plan.Identity != "path" || severity != "malicious",
                "Path-only evidence cannot establish a malicious verdict.");
            return new Rule(
                index,
                id,
                title,
                description,
                group,
                groupTitle,
                severity,
                enabled,
                plan.Actions[^1].Event,
                null,
                null,
                null,
                0,
                window,
                ActivityGraph: plan);
        }

        if (item.TryGetProperty("sequence", out JsonElement steps) || item.TryGetProperty("graph", out _))
        {
            bool sequence = steps.ValueKind != JsonValueKind.Undefined;
            ObjectFields(
                item,
                "id",
                "title",
                "description",
                "group",
                "groupTitle",
                "severity",
                "enabled",
                sequence ? "sequence" : "graph",
                "withinSeconds");
            Require(window is >= 1 and <= 86_400, "Sequences and graphs need a time window.");
            OpenStep[]? path = sequence ? ReadSequence(steps, lists, ref budget) : null;
            OpenGraph? graph = sequence ? null : OpenGraph.Parse(Required(item, "graph"), lists, ref budget);
            return new Rule(
                index,
                id,
                title,
                description,
                group,
                groupTitle,
                severity,
                enabled,
                path?[^1].Event ?? "process.start",
                null,
                null,
                null,
                0,
                window,
                path,
                graph);
        }

        string name = EventName(item, version);
        OpenExpression where = Expression(Required(item, "where"), name, version, lists, ref budget);
        OpenExpression? except = item.TryGetProperty("except", out JsonElement exclusion)
            ? Expression(exclusion, name, version, lists, ref budget)
            : null;
        CheckExclusion(except);
        bool hasCount = item.TryGetProperty("count", out _);
        bool hasAfter = item.TryGetProperty("after", out JsonElement previous);
        bool hasWindow = item.TryGetProperty("withinSeconds", out _);
        Require(name != ApiSignal || !hasWindow, "API signals support only single-event rules.");
        Require(hasWindow == (hasCount || hasAfter), "A time window needs count or after.");
        int count = hasCount ? Integer(item, "count") : 0;
        string? distinct = item.TryGetProperty("distinctBy", out JsonElement field) ? Text(field, 32) : null;
        Require(distinct is null || (hasCount && AllowsV2(name, distinct)), "A distinct field needs a count and a valid field.");
        Require(!hasCount || count is >= 2 and <= 256, "Invalid count threshold.");
        Require(!hasWindow || window is >= 1 and <= 86_400, "Invalid time window.");
        Lead? after = null;
        if (hasAfter)
        {
            ObjectFields(previous, "event", "where");
            string lead = EventName(previous, version);
            Require(lead != ApiSignal, "API signals cannot be prerequisites.");
            after = new Lead(lead, Expression(Required(previous, "where"), lead, version, lists, ref budget));
        }

        string? pathEvidence = item.TryGetProperty("pathEvidence", out JsonElement evidence) ? Text(evidence, 32) : null;
        Require(
            (hasCount && hasAfter) == (pathEvidence is not null),
            "Counted prerequisites require explicit path evidence.");
        if (pathEvidence is not null)
        {
            Require(
                version == 2 && after?.Event == ApiCall && severity != "info"
                    && (name, distinct, pathEvidence) is ("file.write", "path", "readBeforeWrite")
                        or ("file.rename", "oldPath", "extensionChange"),
                "Expected distinct document writes or extension changes after an API call.");
        }

        return new Rule(
            index,
            id,
            title,
            description,
            group,
            groupTitle,
            severity,
            enabled,
            name,
            where,
            except,
            after,
            count,
            window,
            DistinctBy: distinct,
            PathEvidence: pathEvidence);
    }

    private static OpenExpression Expression(
        JsonElement value,
        string name,
        int version,
        Dictionary<string, string[]> lists,
        ref int budget) =>
        version == 1
            ? OpenExpression.FromLegacy(Conditions(value, name, ref budget), name)
            : OpenExpression.Parse(value, name, lists, ref budget);

    private static bool IsEvent(string name, int version) =>
        version == 1 ? KnownEvent(name) : KnownEventV2(name);

    private static Condition[] Conditions(JsonElement group, string name, ref int budget)
    {
        Require(group.ValueKind == JsonValueKind.Object, "Expected a condition object.");
        var conditions = new List<Condition>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty property in group.EnumerateObject())
        {
            Require(conditions.Count < MaxConditions, "Too many conditions.");
            string key = property.Name;
            int split = key.IndexOf('|', StringComparison.Ordinal);
            string field = split < 0 ? key : key[..split];
            string op = split < 0 ? "equals" : key[(split + 1)..];
            Require(Allows(name, field), "Field is not defined for this event.");
            Require(op is "equals" or "startsWith" or "endsWith" or "contains", "Invalid field operator.");
            JsonElement value = property.Value;
            int length = value.ValueKind == JsonValueKind.Array ? value.GetArrayLength() : 1;
            Require(length is > 0 and <= MaxChoices && length <= budget, "Invalid number of alternatives.");
            budget -= length;
            var choices = new string[length];
            if (value.ValueKind == JsonValueKind.Array)
            {
                int i = 0;
                foreach (JsonElement entry in value.EnumerateArray())
                {
                    choices[i++] = Text(entry, MaxLiteralChars);
                }

                Array.Sort(choices, StringComparer.Ordinal);
            }
            else
            {
                choices[0] = Text(value, MaxLiteralChars);
            }

            // Exact names of observed objects retain their case in a replay.
            var condition = new Condition(field, op, choices, ExactCase: name == ObservedObject && field == "name");
            Require(names.Add(condition.Name), "Duplicate field condition.");
            conditions.Add(condition);
        }

        Require(conditions.Count > 0, "Conditions cannot be empty.");
        conditions.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
        return [.. conditions];
    }

    private static string EventName(JsonElement item, int version)
    {
        string name = Text(Required(item, "event"), 32);
        Require(IsEvent(name, version), "Unsupported event.");
        return name;
    }

    private static void WriteExpression(Utf8JsonWriter writer, string name, OpenExpression expression, int version)
    {
        if (version == 2)
        {
            writer.WritePropertyName(name);
            expression.Write(writer);
            return;
        }

        Condition[] conditions = expression.LegacyTerms!;
        writer.WriteStartObject(name);
        foreach (Condition condition in conditions)
        {
            if (condition.Choices.Length == 1)
            {
                writer.WriteString(condition.Name, condition.Choices[0]);
                continue;
            }

            writer.WriteStartArray(condition.Name);
            foreach (string text in condition.Choices)
            {
                writer.WriteStringValue(text);
            }

            writer.WriteEndArray();
        }

        writer.WriteEndObject();
    }
}
