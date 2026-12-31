using System.Buffers;
using System.Globalization;
using System.Text.Json;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>Versioned, closed grammar. Both import and export use explicit JSON operations for Native AOT.</summary>
public static partial class OpenRuleJson
{
    public const int MaxCustomLiterals = 4_096;
    public const int MaxBuiltInLiteralBudget = 32_768;
    public const int MaxCustomLocales = 4;

    private const int MaxConditions = 16;
    private const int MaxChoices = 16;
    private const int MaxLiteralChars = 1_024;
    private const int MaxDescriptionChars = 400;
    private const int MaxContextChars = 400;
    private const int MaxAttackIdsPerRule = 8;
    private const int MaxRadarAxesPerRule = 4;
    private const int MaxCoversHostSignalsPerRule = 16;

    private static readonly HashSet<string> s_builtInOnlyRuleFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "trust",
        "role",
        "baseWeight",
        "hardCeiling",
        "primaryTactic",
        "radarAxes",
        "coversHostSignal",
        "isRedline",
        "isLowConfidenceNoise",
    };

    private static readonly HashSet<string> s_validPrimaryTactics = new(StringComparer.Ordinal)
    {
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Command and Control",
        "Exfiltration",
        "Impact",
        "Benign Profile",
        "Telemetry Observation",
    };

    internal sealed record Document(
        int Version,
        Dictionary<string, string[]> Lists,
        Rule[] Rules,
        string? PackId = null,
        string? Name = null,
        string? Description = null);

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
    public static byte[] Canonicalize(ReadOnlyMemory<byte> input, bool enableAll = false, bool isBuiltIn = false)
    {
        Document document = Decode(input, enableAll, isBuiltIn);
        return Encode(document);
    }

    internal static Document Decode(ReadOnlyMemory<byte> input, bool enableAll = false, bool isBuiltIn = false)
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
            Require(version is 1 or 2 or 3, "Unsupported rule version.");
            if (version == 1)
            {
                ObjectFields(root, "version", "rules");
            }
            else if (version == 2)
            {
                ObjectFields(root, "version", "lists", "rules");
            }
            else if (isBuiltIn)
            {
                ObjectFields(root, "version", "packId", "name", "description", "lists", "rules");
            }
            else
            {
                ObjectFields(root, "version", "name", "description", "lists", "rules");
            }

            string? packId = version >= 3 && isBuiltIn && root.TryGetProperty("packId", out JsonElement packIdEl)
                ? Identifier(packIdEl)
                : null;
            string? packName = version >= 3 && root.TryGetProperty("name", out JsonElement nameEl)
                ? DisplayText(nameEl, 160)
                : null;
            string? packDescription = version >= 3 && root.TryGetProperty("description", out JsonElement descEl)
                ? DisplayText(descEl, MaxDescriptionChars)
                : null;

            int budget = isBuiltIn ? MaxBuiltInLiteralBudget : MaxCustomLiterals;
            Dictionary<string, string[]> lists = ReadLists(root, ref budget, isBuiltIn);
            JsonElement items = Required(root, "rules");
            Require(
                items.ValueKind == JsonValueKind.Array && items.GetArrayLength() is > 0 and <= MaxRules,
                "Invalid rule array size.");
            var rules = new Rule[items.GetArrayLength()];
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var groups = new Dictionary<string, (string Id, string Title, string Severity, int HardCeiling)>(StringComparer.OrdinalIgnoreCase);
            int graphs = 0;
            int index = 0;
            foreach (JsonElement item in items.EnumerateArray())
            {
                Rule rule = ReadRule(item, index, version, isBuiltIn, lists, ref budget);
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
                    if (groups.TryGetValue(group, out (string Id, string Title, string Severity, int HardCeiling) existing))
                    {
                        Require(
                            existing.Id == group && existing.Title == title,
                            "Group spelling and title must agree across members.");
                        if (isBuiltIn && version >= 3)
                        {
                            Require(
                                existing.Severity == rule.Severity && existing.HardCeiling == rule.HardCeiling,
                                "Group severity and hardCeiling must agree across built-in members.");
                        }
                    }
                    else
                    {
                        groups.Add(group, (group, title, rule.Severity, rule.HardCeiling));
                    }
                }

                rules[index++] = rule;
            }

            return new Document(version, lists, rules, packId, packName, packDescription);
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
        if (document.Version >= 3)
        {
            if (document.PackId is { } packId)
            {
                writer.WriteString("packId", packId);
            }

            if (document.Name is { } packName)
            {
                writer.WriteString("name", packName);
            }

            if (document.Description is { } packDescription)
            {
                writer.WriteString("description", packDescription);
            }
        }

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

            if (document.Version >= 3)
            {
                if (rule.Role != RuleRole.Observation)
                {
                    writer.WriteString("role", rule.Role == RuleRole.Profile ? "profile" : "descriptor");
                }

                if (rule.RequiredTrust == EventTrustLevel.HostVerified)
                {
                    writer.WriteString("trust", "host_verified");
                }

                if (rule.PrimaryTactic is { } primaryTactic)
                {
                    writer.WriteString("primaryTactic", primaryTactic);
                }

                if (rule.AttackIds is { Length: > 0 } attackIds)
                {
                    writer.WriteStartArray("attackIds");
                    for (int i = 0; i < attackIds.Length; i++)
                    {
                        writer.WriteStringValue(attackIds[i]);
                    }

                    writer.WriteEndArray();
                }

                if (rule.RadarAxes is { Length: > 0 } radarAxes)
                {
                    writer.WriteStartArray("radarAxes");
                    for (int i = 0; i < radarAxes.Length; i++)
                    {
                        RuleAxisContribution axis = radarAxes[i];
                        writer.WriteStartObject();
                        writer.WriteString("axis", FormatAxisName(axis.Axis));
                        writer.WriteNumber("points", axis.Points);
                        if (axis.IsStrong)
                        {
                            writer.WriteBoolean("isStrong", true);
                        }

                        if (!axis.IsPrimary)
                        {
                            writer.WriteBoolean("isPrimary", false);
                        }

                        if (RuleCatalogMetadata.IsBenignAxis(axis.Axis))
                        {
                            writer.WriteBoolean("isBenign", true);
                        }

                        if (!string.IsNullOrWhiteSpace(axis.FeatureId))
                        {
                            writer.WriteString("featureId", axis.FeatureId);
                        }

                        if (!string.IsNullOrWhiteSpace(axis.Rationale)
                            && !string.Equals(axis.Rationale, rule.Title, StringComparison.Ordinal))
                        {
                            writer.WriteString("rationale", axis.Rationale);
                        }

                        writer.WriteEndObject();
                    }

                    writer.WriteEndArray();
                }

                if (rule.BaseWeight.HasValue)
                {
                    writer.WriteNumber("baseWeight", rule.BaseWeight.Value);
                }

                if (rule.HardCeiling != RuleCatalogMetadata.NoHardCeiling)
                {
                    writer.WriteNumber("hardCeiling", rule.HardCeiling);
                }

                if (rule.CoversHostSignals is { Length: > 0 } signals)
                {
                    if (signals.Length == 1)
                    {
                        writer.WriteString("coversHostSignal", signals[0]);
                    }
                    else
                    {
                        writer.WriteStartArray("coversHostSignal");
                        for (int i = 0; i < signals.Length; i++)
                        {
                            writer.WriteStringValue(signals[i]);
                        }

                        writer.WriteEndArray();
                    }
                }

                if (rule.IsRedline)
                {
                    writer.WriteBoolean("isRedline", true);
                }

                if (rule.IsLowConfidenceNoise)
                {
                    writer.WriteBoolean("isLowConfidenceNoise", true);
                }
            }

            if (document.Version >= 2)
            {
                if (rule.BenignContext is { } benignContext)
                {
                    writer.WriteString("benignContext", benignContext);
                }

                if (rule.MaliciousContext is { } maliciousContext)
                {
                    writer.WriteString("maliciousContext", maliciousContext);
                }

                if (rule.I18n is { Count: > 0 } i18n)
                {
                    writer.WriteStartObject("i18n");
                    foreach ((string locale, OpenRuleLocalizedText loc) in i18n.OrderBy(static entry => entry.Key, StringComparer.Ordinal))
                    {
                        writer.WriteStartObject(locale);
                        if (loc.Title is { } locTitle)
                        {
                            writer.WriteString("title", locTitle);
                        }

                        if (loc.GroupTitle is { } locGroupTitle)
                        {
                            writer.WriteString("groupTitle", locGroupTitle);
                        }

                        if (loc.Description is { } locDescription)
                        {
                            writer.WriteString("description", locDescription);
                        }

                        if (loc.BenignContext is { } locBenign)
                        {
                            writer.WriteString("benignContext", locBenign);
                        }

                        if (loc.MaliciousContext is { } locMalicious)
                        {
                            writer.WriteString("maliciousContext", locMalicious);
                        }

                        writer.WriteEndObject();
                    }

                    writer.WriteEndObject();
                }
            }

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

    private static void ValidateRuleShapeFields(
        JsonElement item,
        int version,
        bool isBuiltIn,
        params ReadOnlySpan<string> shapeFields)
    {
        Require(item.ValueKind == JsonValueKind.Object, "Expected a rule object.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty property in item.EnumerateObject())
        {
            string name = property.Name;
            Require(seen.Add(name), "Duplicate property.");
            if (s_builtInOnlyRuleFields.Contains(name))
            {
                Require(isBuiltIn && version >= 3, "Built-in-only rule field is not allowed in custom packs.");
                continue;
            }

            if (name is "id" or "title" or "description" or "group" or "groupTitle" or "severity" or "enabled")
            {
                continue;
            }

            if (version >= 2 && name is "benignContext" or "maliciousContext" or "i18n")
            {
                continue;
            }

            if (version >= 3 && name == "attackIds")
            {
                continue;
            }

            Require(shapeFields.Contains(name), "Unexpected property.");
        }
    }

    private static Rule ReadRule(
        JsonElement item,
        int index,
        int version,
        bool isBuiltIn,
        Dictionary<string, string[]> lists,
        ref int budget)
    {
        Require(item.ValueKind == JsonValueKind.Object, "Expected a rule object.");

        // Reject any built-in-only fields up front for custom packs before reading core properties.
        if (!isBuiltIn)
        {
            foreach (JsonProperty property in item.EnumerateObject())
            {
                Require(!s_builtInOnlyRuleFields.Contains(property.Name), "Built-in-only rule field is not allowed in custom packs.");
            }
        }

        string id = Identifier(Required(item, "id"));
        string title = DisplayText(Required(item, "title"), 160);
        int descLimit = version >= 3 ? MaxDescriptionChars : 240;
        string? description = item.TryGetProperty("description", out JsonElement detail) ? DisplayText(detail, descLimit) : null;
        string? group = item.TryGetProperty("group", out JsonElement groupId) ? Identifier(groupId) : null;
        string? groupTitle = item.TryGetProperty("groupTitle", out JsonElement heading) ? DisplayText(heading, 160) : null;
        Require((group is null) == (groupTitle is null), "Group needs both group and groupTitle.");
        string severity = item.TryGetProperty("severity", out JsonElement label) ? Text(label, 16) : "info";
        Require(severity is "info" or "suspicious" or "malicious", "Invalid rule severity.");
        bool enabled = !item.TryGetProperty("enabled", out JsonElement flag) || flag.GetBoolean();

        string? benignContext = version >= 2 && item.TryGetProperty("benignContext", out JsonElement benignEl)
            ? DisplayText(benignEl, MaxContextChars)
            : null;
        string? maliciousContext = version >= 2 && item.TryGetProperty("maliciousContext", out JsonElement maliciousEl)
            ? DisplayText(maliciousEl, MaxContextChars)
            : null;
        Dictionary<string, OpenRuleLocalizedText>? i18n = version >= 2 && item.TryGetProperty("i18n", out JsonElement i18nEl)
            ? ReadI18n(i18nEl)
            : null;
        string[]? attackIds = version >= 3 && item.TryGetProperty("attackIds", out JsonElement attackEl)
            ? ReadAttackIds(attackEl)
            : null;

        RuleRole role = RuleRole.Observation;
        EventTrustLevel requiredTrust = EventTrustLevel.GuestReported;
        string? primaryTactic = null;
        RuleAxisContribution[]? radarAxes = null;
        double? baseWeight = null;
        int hardCeiling = RuleCatalogMetadata.NoHardCeiling;
        string[]? coversHostSignals = null;
        bool isRedline = false;
        bool isLowConfidenceNoise = false;

        if (version >= 3 && isBuiltIn)
        {
            if (item.TryGetProperty("role", out JsonElement roleEl))
            {
                string roleText = Text(roleEl, 16);
                role = roleText switch
                {
                    "observation" => RuleRole.Observation,
                    "profile" => RuleRole.Profile,
                    "descriptor" => RuleRole.Descriptor,
                    _ => throw new InvalidDataException("Invalid rule role."),
                };
            }

            if (item.TryGetProperty("trust", out JsonElement trustEl))
            {
                string trustText = Text(trustEl, 32);
                requiredTrust = trustText switch
                {
                    "guest_reported" => EventTrustLevel.GuestReported,
                    "host_verified" => EventTrustLevel.HostVerified,
                    _ => throw new InvalidDataException("Invalid rule trust level."),
                };
            }

            if (item.TryGetProperty("primaryTactic", out JsonElement tacticEl))
            {
                primaryTactic = Text(tacticEl, 64);
                Require(s_validPrimaryTactics.Contains(primaryTactic), "Invalid primaryTactic value.");
            }

            if (item.TryGetProperty("radarAxes", out JsonElement axesEl))
            {
                radarAxes = ReadRadarAxes(axesEl, id, title);
            }

            if (item.TryGetProperty("baseWeight", out JsonElement weightEl))
            {
                double w = 0;
                Require(weightEl.ValueKind == JsonValueKind.Number && weightEl.TryGetDouble(out w)
                    && double.IsFinite(w) && w is >= 0.0 and <= 100.0, "Invalid baseWeight.");
                baseWeight = w;
            }

            if (item.TryGetProperty("hardCeiling", out JsonElement ceilingEl))
            {
                int cap = 0;
                Require(ceilingEl.ValueKind == JsonValueKind.Number && ceilingEl.TryGetInt32(out cap)
                    && cap is >= 0 and <= RuleCatalogMetadata.NoHardCeiling, "Invalid hardCeiling.");
                hardCeiling = cap;
            }

            if (item.TryGetProperty("coversHostSignal", out JsonElement signalsEl))
            {
                coversHostSignals = ReadCoversHostSignals(signalsEl);
            }

            if (item.TryGetProperty("isRedline", out JsonElement redlineEl))
            {
                Require(redlineEl.ValueKind is JsonValueKind.True or JsonValueKind.False, "Expected boolean for isRedline.");
                isRedline = redlineEl.GetBoolean();
            }

            if (item.TryGetProperty("isLowConfidenceNoise", out JsonElement noiseEl))
            {
                Require(noiseEl.ValueKind is JsonValueKind.True or JsonValueKind.False, "Expected boolean for isLowConfidenceNoise.");
                isLowConfidenceNoise = noiseEl.GetBoolean();
            }

            ValidateBuiltInMetadataInvariants(
                severity,
                role,
                baseWeight,
                hardCeiling,
                isRedline,
                attackIds,
                radarAxes);
        }

        if (version >= 2 && item.TryGetProperty("fileRate", out JsonElement band))
        {
            ValidateRuleShapeFields(item, version, isBuiltIn, "fileRate");
            OpenFileRate rate = OpenFileRate.Parse(band, isBuiltIn, ref budget);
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
                FileRate: rate,
                Role: role,
                RequiredTrust: requiredTrust,
                PrimaryTactic: primaryTactic,
                AttackIds: attackIds,
                RadarAxes: radarAxes,
                BaseWeight: baseWeight,
                HardCeiling: hardCeiling,
                CoversHostSignals: coversHostSignals,
                IsRedline: isRedline,
                IsLowConfidenceNoise: isLowConfidenceNoise,
                BenignContext: benignContext,
                MaliciousContext: maliciousContext,
                I18n: i18n);
        }

        int window = item.TryGetProperty("withinSeconds", out _) ? Integer(item, "withinSeconds") : 0;
        if (version >= 2 && item.TryGetProperty("activityGraph", out JsonElement activity))
        {
            ValidateRuleShapeFields(item, version, isBuiltIn, "activityGraph", "withinSeconds");
            Require(window is >= 1 and <= 86_400, "An activity graph needs a time window.");
            OpenActivityGraph plan = OpenActivityGraph.Parse(activity, lists, ref budget, isBuiltIn);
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
                ActivityGraph: plan,
                Role: role,
                RequiredTrust: requiredTrust,
                PrimaryTactic: primaryTactic,
                AttackIds: attackIds,
                RadarAxes: radarAxes,
                BaseWeight: baseWeight,
                HardCeiling: hardCeiling,
                CoversHostSignals: coversHostSignals,
                IsRedline: isRedline,
                IsLowConfidenceNoise: isLowConfidenceNoise,
                BenignContext: benignContext,
                MaliciousContext: maliciousContext,
                I18n: i18n);
        }

        if (version >= 2 && (item.TryGetProperty("sequence", out JsonElement steps) || item.TryGetProperty("graph", out _)))
        {
            bool sequence = steps.ValueKind != JsonValueKind.Undefined;
            ValidateRuleShapeFields(item, version, isBuiltIn, sequence ? "sequence" : "graph", "withinSeconds");
            Require(window is >= 1 and <= 86_400, "Sequences and graphs need a time window.");
            OpenStep[]? path = sequence ? ReadSequence(steps, version, isBuiltIn, lists, ref budget) : null;
            OpenGraph? graph = sequence ? null : OpenGraph.Parse(Required(item, "graph"), lists, ref budget, isBuiltIn);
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
                graph,
                Role: role,
                RequiredTrust: requiredTrust,
                PrimaryTactic: primaryTactic,
                AttackIds: attackIds,
                RadarAxes: radarAxes,
                BaseWeight: baseWeight,
                HardCeiling: hardCeiling,
                CoversHostSignals: coversHostSignals,
                IsRedline: isRedline,
                IsLowConfidenceNoise: isLowConfidenceNoise,
                BenignContext: benignContext,
                MaliciousContext: maliciousContext,
                I18n: i18n);
        }

        if (version == 1)
        {
            ValidateRuleShapeFields(item, version, isBuiltIn, "event", "where", "except", "after", "count", "withinSeconds");
        }
        else
        {
            ValidateRuleShapeFields(item, version, isBuiltIn, "event", "where", "except", "after", "count", "withinSeconds", "distinctBy");
        }

        string name = EventName(item, version);
        OpenExpression where = Expression(Required(item, "where"), name, version, isBuiltIn, lists, ref budget);
        OpenExpression? except = item.TryGetProperty("except", out JsonElement exclusion)
            ? Expression(exclusion, name, version, isBuiltIn, lists, ref budget)
            : null;
        CheckExclusion(except);
        bool hasCount = item.TryGetProperty("count", out _);
        bool hasAfter = item.TryGetProperty("after", out JsonElement previous);
        bool hasWindow = item.TryGetProperty("withinSeconds", out _);
        Require(name != ApiSignal || !hasWindow, "API signals support only single-event rules.");
        Require(
            (version >= 2 || !(hasCount && hasAfter)) && hasWindow == (hasCount || hasAfter),
            "A time window requires count or after.");
        int count = hasCount ? Integer(item, "count") : 0;
        string? distinct = version >= 2 && item.TryGetProperty("distinctBy", out JsonElement field) ? Text(field, 32) : null;
        Require(distinct is null || (hasCount && AllowsV2(name, distinct)), "A distinct field needs a count and a valid field.");
        Require(!hasCount || count is >= 2 and <= 256, "Invalid count threshold.");
        Require(!hasWindow || window is >= 1 and <= 86_400, "Invalid time window.");
        Lead? after = null;
        if (hasAfter)
        {
            ObjectFields(previous, "event", "where");
            string lead = EventName(previous, version);
            Require(lead != ApiSignal, "API signals cannot be prerequisites.");
            after = new Lead(lead, Expression(Required(previous, "where"), lead, version, isBuiltIn, lists, ref budget));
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
            Role: role,
            RequiredTrust: requiredTrust,
            PrimaryTactic: primaryTactic,
            AttackIds: attackIds,
            RadarAxes: radarAxes,
            BaseWeight: baseWeight,
            HardCeiling: hardCeiling,
            CoversHostSignals: coversHostSignals,
            IsRedline: isRedline,
            IsLowConfidenceNoise: isLowConfidenceNoise,
            BenignContext: benignContext,
            MaliciousContext: maliciousContext,
            I18n: i18n);
    }

    private static void ValidateBuiltInMetadataInvariants(
        string severity,
        RuleRole role,
        double? baseWeight,
        int hardCeiling,
        bool isRedline,
        string[]? attackIds,
        RuleAxisContribution[]? radarAxes)
    {
        bool isSuspicious = severity is "suspicious" or "malicious";
        if (role is RuleRole.Profile or RuleRole.Descriptor)
        {
            Require(!isSuspicious, "Profile rules must use info severity.");
            Require((baseWeight ?? 0.0) == 0.0, "Profile rules must have zero baseWeight.");
            Require(hardCeiling == RuleCatalogMetadata.NoHardCeiling, "Profile rules cannot set a hardCeiling.");
            Require(!isRedline, "Profile rules cannot be marked as redline.");
            Require(attackIds is null or { Length: 0 }, "Profile rules cannot carry ATT&CK IDs.");
            Require(radarAxes is { Length: 1 } && RuleCatalogMetadata.IsBenignAxis(radarAxes[0].Axis),
                "Profile rules must contribute to exactly one benign radar axis.");
            return;
        }

        if (!isSuspicious)
        {
            Require((baseWeight ?? 0.0) == 0.0, "Info rules must have zero baseWeight.");
            Require(hardCeiling == RuleCatalogMetadata.NoHardCeiling, "Info rules cannot set a hardCeiling.");
            Require(!isRedline, "Info rules cannot be marked as redline.");
            Require(attackIds is null or { Length: 0 }, "Info rules cannot carry ATT&CK IDs.");
            if (radarAxes is { Length: > 0 })
            {
                for (int i = 0; i < radarAxes.Length; i++)
                {
                    Require(RuleCatalogMetadata.IsBenignAxis(radarAxes[i].Axis), "Info rules cannot carry malicious radar axes.");
                }
            }
        }
        else if (radarAxes is { Length: > 0 })
        {
            for (int i = 0; i < radarAxes.Length; i++)
            {
                Require(RuleCatalogMetadata.IsMaliciousAxis(radarAxes[i].Axis), "Suspicious or malicious rules cannot carry benign radar axes.");
            }
        }
    }

    private static string[] ReadAttackIds(JsonElement element)
    {
        Require(element.ValueKind == JsonValueKind.Array && element.GetArrayLength() <= MaxAttackIdsPerRule,
            "Invalid attackIds array.");
        int len = element.GetArrayLength();
        if (len == 0)
        {
            return [];
        }

        var result = new string[len];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int i = 0;
        foreach (JsonElement item in element.EnumerateArray())
        {
            string value = Text(item, 16);
            Require(IsValidAttackId(value) && seen.Add(value), "Invalid or duplicate ATT&CK technique ID.");
            result[i++] = value.ToUpperInvariant();
        }

        return result;
    }

    private static bool IsValidAttackId(string value)
    {
        if (value.Length is not (5 or 9) || value[0] is not ('T' or 't'))
        {
            return false;
        }

        for (int i = 1; i <= 4; i++)
        {
            if (!char.IsAsciiDigit(value[i]))
            {
                return false;
            }
        }

        if (value.Length == 5)
        {
            return true;
        }

        return value[5] == '.'
            && char.IsAsciiDigit(value[6])
            && char.IsAsciiDigit(value[7])
            && char.IsAsciiDigit(value[8]);
    }

    private static RuleAxisContribution[] ReadRadarAxes(JsonElement element, string ruleId, string ruleTitle)
    {
        Require(element.ValueKind == JsonValueKind.Array && element.GetArrayLength() <= MaxRadarAxesPerRule,
            "Invalid radarAxes array.");
        int len = element.GetArrayLength();
        if (len == 0)
        {
            return [];
        }

        var result = new RuleAxisContribution[len];
        int i = 0;
        foreach (JsonElement item in element.EnumerateArray())
        {
            ObjectFields(item, "axis", "points", "isStrong", "isPrimary", "isBenign", "featureId", "rationale");
            string axisName = Text(Required(item, "axis"), 32);
            BehaviorAxis axis = ParseBehaviorAxis(axisName);
            int points = Integer(item, "points");
            Require(points is >= 1 and <= 100, "Radar axis points must be between 1 and 100.");
            bool isStrong = item.TryGetProperty("isStrong", out JsonElement strongEl) && strongEl.GetBoolean();
            bool isPrimary = !item.TryGetProperty("isPrimary", out JsonElement primaryEl) || primaryEl.GetBoolean();
            if (item.TryGetProperty("isBenign", out JsonElement benignEl))
            {
                Require(benignEl.ValueKind is JsonValueKind.True or JsonValueKind.False, "Expected boolean for isBenign.");
                Require(benignEl.GetBoolean() == RuleCatalogMetadata.IsBenignAxis(axis),
                    "radarAxes isBenign must agree with the declared axis.");
            }

            string featureId = item.TryGetProperty("featureId", out JsonElement featEl)
                ? Text(featEl, 96)
                : FormattableString.Invariant($"{FormatAxisName(axis)}.{ruleId.ToLowerInvariant()}");
            Require(ValidIdentifier(featureId), "Invalid radar axis featureId.");

            string rationale = item.TryGetProperty("rationale", out JsonElement ratEl)
                ? DisplayText(ratEl, 240)
                : ruleTitle;

            result[i++] = new RuleAxisContribution(axis, featureId, points, isPrimary, isStrong, rationale);
        }

        return result;
    }

    private static string[] ReadCoversHostSignals(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.String)
        {
            string single = Text(element, 96);
            Require(ValidIdentifier(single), "Invalid coversHostSignal identifier.");
            return [single];
        }

        Require(element.ValueKind == JsonValueKind.Array && element.GetArrayLength() is > 0 and <= MaxCoversHostSignalsPerRule,
            "Invalid coversHostSignal array.");
        var result = new string[element.GetArrayLength()];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int i = 0;
        foreach (JsonElement item in element.EnumerateArray())
        {
            string value = Text(item, 96);
            Require(ValidIdentifier(value) && seen.Add(value), "Invalid or duplicate coversHostSignal identifier.");
            result[i++] = value;
        }

        return result;
    }

    private static Dictionary<string, OpenRuleLocalizedText> ReadI18n(JsonElement element)
    {
        Require(element.ValueKind == JsonValueKind.Object && element.GetPropertyCount() is > 0 and <= MaxCustomLocales,
            "i18n must specify between one and four locales.");
        var result = new Dictionary<string, OpenRuleLocalizedText>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty entry in element.EnumerateObject())
        {
            string locale = entry.Name;
            Require(IsValidLocaleTag(locale) && !result.ContainsKey(locale), "Invalid or duplicate i18n locale tag.");
            JsonElement obj = entry.Value;
            ObjectFields(obj, "title", "groupTitle", "description", "benignContext", "maliciousContext");
            Require(obj.GetPropertyCount() > 0, "i18n locale block cannot be empty.");

            string? locTitle = obj.TryGetProperty("title", out JsonElement t) ? DisplayText(t, 160) : null;
            string? locGroupTitle = obj.TryGetProperty("groupTitle", out JsonElement g) ? DisplayText(g, 160) : null;
            string? locDescription = obj.TryGetProperty("description", out JsonElement d) ? DisplayText(d, MaxDescriptionChars) : null;
            string? locBenign = obj.TryGetProperty("benignContext", out JsonElement b) ? DisplayText(b, MaxContextChars) : null;
            string? locMalicious = obj.TryGetProperty("maliciousContext", out JsonElement m) ? DisplayText(m, MaxContextChars) : null;
            result.Add(locale, new OpenRuleLocalizedText(locTitle, locGroupTitle, locDescription, locBenign, locMalicious));
        }

        return result;
    }

    private static bool IsValidLocaleTag(string locale)
    {
        if (locale.Length is < 2 or > 16 || !char.IsAsciiLetter(locale[0]) || locale[^1] == '-')
        {
            return false;
        }

        int dashes = 0;
        for (int i = 0; i < locale.Length; i++)
        {
            char c = locale[i];
            if (c == '-')
            {
                if (++dashes > 2 || (i > 0 && locale[i - 1] == '-'))
                {
                    return false;
                }
            }
            else if (!char.IsAsciiLetterOrDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    private static BehaviorAxis ParseBehaviorAxis(string name) => name.ToLowerInvariant() switch
    {
        "installer" => BehaviorAxis.Installer,
        "updater" => BehaviorAxis.Updater,
        "browser" => BehaviorAxis.Browser,
        "developer" => BehaviorAxis.Developer,
        "utility" => BehaviorAxis.Utility,
        "office" => BehaviorAxis.Office,
        "stealer" => BehaviorAxis.Stealer,
        "ransomware" => BehaviorAxis.Ransomware,
        "backdoor" => BehaviorAxis.Backdoor,
        "miner" => BehaviorAxis.Miner,
        "worm" => BehaviorAxis.Worm,
        "loader" => BehaviorAxis.Loader,
        _ => throw new InvalidDataException("Unknown radar axis."),
    };

    private static string FormatAxisName(BehaviorAxis axis) => axis switch
    {
        BehaviorAxis.Installer => "installer",
        BehaviorAxis.Updater => "updater",
        BehaviorAxis.Browser => "browser",
        BehaviorAxis.Developer => "developer",
        BehaviorAxis.Utility => "utility",
        BehaviorAxis.Office => "office",
        BehaviorAxis.Stealer => "stealer",
        BehaviorAxis.Ransomware => "ransomware",
        BehaviorAxis.Backdoor => "backdoor",
        BehaviorAxis.Miner => "miner",
        BehaviorAxis.Worm => "worm",
        BehaviorAxis.Loader => "loader",
        _ => "utility",
    };

    private static OpenExpression Expression(
        JsonElement value,
        string name,
        int version,
        bool isBuiltIn,
        Dictionary<string, string[]> lists,
        ref int budget) =>
        version == 1
            ? OpenExpression.FromLegacy(Conditions(value, name, ref budget), name)
            : OpenExpression.Parse(value, name, lists, ref budget, isBuiltIn);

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
        if (version >= 2)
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
