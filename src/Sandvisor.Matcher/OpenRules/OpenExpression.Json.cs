using System.Text.Json;
using static Sandvisor.Matcher.OpenRules.OpenRuleJson;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

internal sealed partial class OpenExpression
{
    private const int MaxDepth = 8;
    private const int MaxWidth = 16;
    private const int MaxLeaves = 64;
    private const int MaxChoices = 16;
    private const int MaxLiteralChars = 1_024;
    private const int MaxPatternChars = 256;
    private const int MaxTermChars = 64;

    internal static OpenExpression Parse(
        JsonElement element,
        string eventName,
        IReadOnlyDictionary<string, string[]> lists,
        ref int budget,
        bool isBuiltIn = false)
    {
        int leaves = MaxLeaves;
        return Read(element, eventName, lists, 1, ref leaves, ref budget, isBuiltIn);
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        switch (_form)
        {
            case Form.Map:
                foreach (OpenExpression entry in _children)
                {
                    writer.WritePropertyName(entry._term!.Name);
                    WriteChoices(writer, entry._term.Choices);
                }

                break;
            case Form.All:
            case Form.Any:
                writer.WriteStartArray(_form == Form.Any ? "any" : "all");
                foreach (OpenExpression child in _children)
                {
                    child.Write(writer);
                }

                writer.WriteEndArray();
                break;
            case Form.Not:
                writer.WritePropertyName("not");
                _children[0].Write(writer);
                break;
            case Form.Leaf:
                writer.WriteString("field", _term!.Field);
                writer.WriteString("op", _term.Operator);
                if (_caseSensitive is { } sensitive)
                {
                    writer.WriteBoolean("caseSensitive", sensitive);
                }

                if (_term.Operator != "notEmpty")
                {
                    if (_list is not null)
                    {
                        writer.WriteString("list", _list);
                    }
                    else
                    {
                        writer.WritePropertyName("value");
                        WriteChoices(writer, _term.Choices);
                    }
                }

                break;
        }

        writer.WriteEndObject();
    }

    private static void WriteChoices(Utf8JsonWriter writer, string[] choices)
    {
        if (choices.Length == 1)
        {
            writer.WriteStringValue(choices[0]);
            return;
        }

        writer.WriteStartArray();
        foreach (string value in choices)
        {
            writer.WriteStringValue(value);
        }

        writer.WriteEndArray();
    }

    private static OpenExpression Read(
        JsonElement obj,
        string name,
        IReadOnlyDictionary<string, string[]> lists,
        int depth,
        ref int leaves,
        ref int budget,
        bool isBuiltIn)
    {
        Require(depth <= MaxDepth && obj.ValueKind == JsonValueKind.Object, "Invalid condition or nesting depth.");
        if (obj.TryGetProperty("not", out JsonElement inner))
        {
            ObjectFields(obj, "not");
            OpenExpression child = Read(inner, name, lists, depth + 1, ref leaves, ref budget, isBuiltIn);
            Require(!child.HasCommandTerm, "Command terms require a positive condition.");
            return new OpenExpression(Form.Not, [child]);
        }

        bool any = obj.TryGetProperty("any", out JsonElement array);
        if (any || obj.TryGetProperty("all", out array))
        {
            ObjectFields(obj, any ? "any" : "all");
            Require(
                array.ValueKind == JsonValueKind.Array && array.GetArrayLength() is > 0 and <= MaxWidth,
                "Invalid condition group size.");
            var children = new OpenExpression[array.GetArrayLength()];
            int index = 0;
            foreach (JsonElement node in array.EnumerateArray())
            {
                children[index++] = Read(node, name, lists, depth + 1, ref leaves, ref budget, isBuiltIn);
            }

            return new OpenExpression(any ? Form.Any : Form.All, children);
        }

        if (obj.TryGetProperty("field", out JsonElement key))
        {
            ObjectFields(obj, "field", "op", "value", "list", "caseSensitive");
            string field = Text(key, 64);
            string op = Text(Required(obj, "op"), 32);
            bool hasValue = obj.TryGetProperty("value", out JsonElement value);
            bool hasList = obj.TryGetProperty("list", out JsonElement list);
            bool? sensitive = obj.TryGetProperty("caseSensitive", out JsonElement flag) ? flag.GetBoolean() : null;
            if (op == "notEmpty")
            {
                Require(!hasValue && !hasList && !sensitive.HasValue, "notEmpty does not take a value, list, or caseSensitive option.");
                return Leaf(name, field, op, [], null, null, ref leaves, ref budget, isBuiltIn);
            }

            Require(hasValue != hasList, "A condition needs exactly one literal or named list.");
            string? listName = hasList ? Text(list, 64) : null;
            string[] choices = listName is null
                ? ReadChoices(value, isBuiltIn)
                : lists.TryGetValue(listName, out string[]? values)
                    ? values
                    : throw new InvalidDataException("Unknown named list.");
            return Leaf(name, field, op, choices, listName, sensitive, ref leaves, ref budget, isBuiltIn);
        }

        // Legacy field maps remain a concise conjunction. Resolve aliases before
        // checking duplicates so "path" and "path|equals" cannot both appear.
        var entries = new List<OpenExpression>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty entry in obj.EnumerateObject())
        {
            Require(entries.Count < MaxWidth, "Too many conditions.");
            string property = entry.Name;
            int split = property.IndexOf('|', StringComparison.Ordinal);
            string field = split < 0 ? property : property[..split];
            string op = split < 0 ? "equals" : property[(split + 1)..];
            Require(op != "notEmpty", "notEmpty requires structured condition syntax.");
            OpenExpression leaf = Leaf(name, field, op, ReadChoices(entry.Value, isBuiltIn), null, null, ref leaves, ref budget, isBuiltIn);
            Require(names.Add(leaf._term!.Name), "Duplicate field condition.");
            entries.Add(leaf);
        }

        Require(entries.Count > 0, "Conditions cannot be empty.");
        entries.Sort(static (a, b) => string.CompareOrdinal(a._term!.Name, b._term!.Name));
        return new OpenExpression(Form.Map, [.. entries]);
    }

    private static OpenExpression Leaf(
        string name,
        string field,
        string op,
        string[] choices,
        string? list,
        bool? sensitive,
        ref int leaves,
        ref int budget,
        bool isBuiltIn)
    {
        Require(AllowsV2(name, field), "Field is not defined for this event.");
        Require(--leaves >= 0 && (op == "notEmpty" ? choices.Length == 0 : choices.Length > 0), "Invalid condition size.");
        // Built-in named lists are charged once on declaration; custom packs charge every reference.
        if (!(isBuiltIn && list is not null))
        {
            budget -= Charge(op, choices.Length);
            Require(budget >= 0, "Condition budget exceeded.");
        }

        switch (op)
        {
            case "notEmpty":
                Require(list is null && !sensitive.HasValue, "notEmpty does not take a list or caseSensitive option.");
                break;
            case "equals" or "startsWith" or "endsWith" or "contains":
                break;
            case "windowsPath":
                Require(field is "path" or "imagePath" or "oldPath" or "localPath", "Expected a file or image path.");
                Require(choices.All(static text => text.Length <= MaxPatternChars), "Pattern too long.");
                break;
            case "regex" or "glob":
                Require(choices.All(static text => text.Length <= MaxPatternChars), "Pattern too long.");
                break;
            case "lt" or "lte" or "gt" or "gte":
                Require(!sensitive.HasValue, "Numeric comparisons do not take a case option.");
                Require(
                    choices.Length == 1 && field is "port" or "sourcePort" or "bytesSent" or "sizeBytes"
                        or "dataSizeBytes" or "nameLength" or "oldNameLength" or "commandLength"
                        or "integrityLevel" or "imageFolder" or "registryNumber" or "registryType"
                        or "dataBytes" or "entropy" or "cpuPercent" or "sustainedSeconds"
                        or "userMs" or "kernelMs" or "sampleMs" or "coreCount" or "workingSetBytes"
                        or "dnsQueryType" or "dnsStatus" or "signatureLevel" or "signatureType" or "flags",
                    "Expected one threshold for a numeric field.");
                break;
            case "commandTerm" or "commandSwitch":
                Require(
                    field is "commandLine" or "content" or "wmiQuery" && choices.All(static text =>
                        text.Length is > 0 and <= MaxTermChars
                        && char.IsAsciiLetter(text[0])
                        && char.IsAsciiLetterOrDigit(text[^1])
                        && text.All(static c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-')),
                    "Invalid command term.");
                break;
            default:
                throw new InvalidDataException("Invalid field operator.");
        }

        bool exact = name == ObservedObject && field == "name";
        return new OpenExpression(name, new Condition(field, op, choices, exact), list, sensitive);
    }

    private static string[] ReadChoices(JsonElement value, bool isBuiltIn)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            return [Text(value, MaxLiteralChars)];
        }

        int maxInlineChoices = isBuiltIn ? 64 : MaxChoices;
        Require(value.GetArrayLength() is > 0 and <= 64 && value.GetArrayLength() <= maxInlineChoices, "Invalid number of alternatives.");
        var choices = new string[value.GetArrayLength()];
        int index = 0;
        foreach (JsonElement choice in value.EnumerateArray())
        {
            choices[index++] = Text(choice, MaxLiteralChars);
        }

        Array.Sort(choices, StringComparer.Ordinal);
        return choices;
    }
}
