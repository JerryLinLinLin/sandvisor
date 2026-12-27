using System.Text.Json;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

internal static partial class OpenRuleJson
{
    private static Dictionary<string, string[]> ReadLists(JsonElement root, ref int budget)
    {
        var result = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (!root.TryGetProperty("lists", out var lists))
        {
            return result;
        }
        Require(lists.ValueKind == JsonValueKind.Object && lists.GetPropertyCount() is > 0 and <= 64,
            "Expected between one and 64 named lists.");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in lists.EnumerateObject())
        {
            var name = property.Name;
            Require(name.Length is > 0 and <= 64 && ValidIdentifier(name) && names.Add(name), "Invalid or duplicate list name.");
            var array = property.Value;
            Require(array.ValueKind == JsonValueKind.Array && array.GetArrayLength() is > 0 and <= 256,
                "Invalid named list size.");
            budget -= array.GetArrayLength();
            Require(budget >= 0, "Rule file exceeds the expression budget.");
            var values = new string[array.GetArrayLength()];
            int index = 0;
            foreach (var value in array.EnumerateArray())
            {
                values[index++] = Text(value, MaxLiteralChars);
            }
            Array.Sort(values, StringComparer.Ordinal);
            result.Add(name, values);
        }
        return result;
    }

    internal static void CheckExclusion(OpenExpression? except) =>
        Require(except?.HasCommandTerm != true, "Command tokens require positive evidence.");

    private static OpenStep[] ReadSequence(JsonElement steps, Dictionary<string, string[]> lists, ref int budget)
    {
        Require(steps.ValueKind == JsonValueKind.Array && steps.GetArrayLength() is >= 2 and <= 8,
            "Sequences need between two and eight steps.");
        var result = new OpenStep[steps.GetArrayLength()];
        int index = 0;
        foreach (var item in steps.EnumerateArray())
        {
            if (index == 0)
            {
                ObjectFields(item, "event", "where", "except");
            }
            else
            {
                ObjectFields(item, "event", "where", "except", "relation", "sameArtifact");
            }
            string name = EventName(item, 2);
            Require(name != ApiSignal, "API signals have an independent sequence.");
            string relation = item.TryGetProperty("relation", out var edge) ? Text(edge, 16) : "sameProcess";
            bool artifact = item.TryGetProperty("sameArtifact", out var bind) && bind.GetBoolean();
            Require(relation is "sameProcess" or "child" or "descendant" or "parent" or "ancestor" ||
                (relation == "anyProcess" && artifact), "Invalid sequence relation.");
            Require(!artifact || (SupportsArtifact(name) && SupportsArtifact(result[index - 1].Event)),
                "Both steps must support artifact identity.");
            var where = OpenExpression.Parse(Required(item, "where"), name, lists, ref budget);
            var except = item.TryGetProperty("except", out var skip) ? OpenExpression.Parse(skip, name, lists, ref budget) : null;
            CheckExclusion(except);
            result[index++] = new(name, where, except, relation, artifact);
        }
        return result;
    }

    private static void WriteSequence(Utf8JsonWriter writer, OpenStep[] steps)
    {
        writer.WriteStartArray("sequence");
        foreach (var step in steps)
        {
            writer.WriteStartObject();
            writer.WriteString("event", step.Event);
            writer.WritePropertyName("where");
            step.Where.Write(writer);
            if (step.Except is { } except)
            {
                writer.WritePropertyName("except");
                except.Write(writer);
            }
            if (step.Relation != "sameProcess")
            {
                writer.WriteString("relation", step.Relation);
            }
            if (step.SameArtifact)
            {
                writer.WriteBoolean("sameArtifact", true);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }
}
