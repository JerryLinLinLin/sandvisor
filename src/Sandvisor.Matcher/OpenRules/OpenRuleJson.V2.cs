using System.Text.Json;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

public static partial class OpenRuleJson
{
    internal static void CheckExclusion(OpenExpression? except) =>
        Require(except?.HasCommandTerm != true, "Command tokens require positive evidence.");

    private static Dictionary<string, string[]> ReadLists(JsonElement root, ref int budget, bool isBuiltIn)
    {
        var result = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (!root.TryGetProperty("lists", out JsonElement lists))
        {
            return result;
        }

        int maxLists = isBuiltIn ? 128 : 64;
        Require(
            lists.ValueKind == JsonValueKind.Object && lists.GetPropertyCount() is > 0 && lists.GetPropertyCount() <= maxLists,
            "Invalid named list count.");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty property in lists.EnumerateObject())
        {
            string name = property.Name;
            Require(name.Length is > 0 and <= 64 && ValidIdentifier(name) && names.Add(name), "Invalid or duplicate list name.");
            JsonElement array = property.Value;
            Require(
                array.ValueKind == JsonValueKind.Array && array.GetArrayLength() is > 0 and <= 256,
                "Invalid named list size.");
            budget -= array.GetArrayLength();
            Require(budget >= 0, "Rule file exceeds the expression budget.");
            var values = new string[array.GetArrayLength()];
            int index = 0;
            foreach (JsonElement value in array.EnumerateArray())
            {
                values[index++] = Text(value, MaxLiteralChars);
            }

            Array.Sort(values, StringComparer.Ordinal);
            result.Add(name, values);
        }

        return result;
    }

    private static OpenStep[] ReadSequence(
        JsonElement steps,
        int version,
        bool isBuiltIn,
        Dictionary<string, string[]> lists,
        ref int budget)
    {
        Require(
            steps.ValueKind == JsonValueKind.Array && steps.GetArrayLength() is >= 2 and <= 8,
            "Sequences need between two and eight steps.");
        var result = new OpenStep[steps.GetArrayLength()];
        int index = 0;
        foreach (JsonElement item in steps.EnumerateArray())
        {
            bool hasAnyOf = item.TryGetProperty("anyOf", out JsonElement alternatives);
            if (hasAnyOf)
            {
                if (index == 0)
                {
                    ObjectFields(item, "anyOf");
                }
                else
                {
                    ObjectFields(item, "anyOf", "relation", "sameArtifact");
                }
            }
            else if (index == 0)
            {
                ObjectFields(item, "event", "where", "except");
            }
            else
            {
                ObjectFields(item, "event", "where", "except", "relation", "sameArtifact");
            }

            string relation = item.TryGetProperty("relation", out JsonElement edge) ? Text(edge, 16) : "sameProcess";
            bool artifact = item.TryGetProperty("sameArtifact", out JsonElement bind) && bind.GetBoolean();
            Require(
                relation is "sameProcess" or "child" or "descendant" or "parent" or "ancestor"
                    || (relation == "anyProcess" && artifact),
                "Invalid sequence relation.");

            if (hasAnyOf)
            {
                Require(
                    alternatives.ValueKind == JsonValueKind.Array && alternatives.GetArrayLength() is >= 2 and <= 8,
                    "Sequence step alternatives need between two and eight branches.");
                var branches = new OpenStepBranch[alternatives.GetArrayLength()];
                int branchIndex = 0;
                foreach (JsonElement branchItem in alternatives.EnumerateArray())
                {
                    ObjectFields(branchItem, "event", "where", "except");
                    string branchEvent = EventName(branchItem, version);
                    Require(!artifact || SupportsArtifact(branchEvent), "Both steps must support artifact identity.");
                    OpenExpression branchWhere = OpenExpression.Parse(Required(branchItem, "where"), branchEvent, lists, ref budget, isBuiltIn);
                    OpenExpression? branchExcept = branchItem.TryGetProperty("except", out JsonElement branchSkip)
                        ? OpenExpression.Parse(branchSkip, branchEvent, lists, ref budget, isBuiltIn)
                        : null;
                    CheckExclusion(branchExcept);
                    branches[branchIndex++] = new OpenStepBranch(branchEvent, branchWhere, branchExcept);
                }

                Require(
                    !artifact || result[index - 1].EnumerateBranches().All(static b => SupportsArtifact(b.Event)),
                    "Both steps must support artifact identity.");
                result[index++] = new OpenStep(
                    branches[0].Event,
                    branches[0].Where,
                    branches[0].Except,
                    relation,
                    artifact,
                    Alternatives: branches);
            }
            else
            {
                string name = EventName(item, version);
                Require(
                    !artifact || (SupportsArtifact(name)
                        && result[index - 1].EnumerateBranches().All(static b => SupportsArtifact(b.Event))),
                    "Both steps must support artifact identity.");
                OpenExpression where = OpenExpression.Parse(Required(item, "where"), name, lists, ref budget, isBuiltIn);
                OpenExpression? except = item.TryGetProperty("except", out JsonElement skip)
                    ? OpenExpression.Parse(skip, name, lists, ref budget, isBuiltIn)
                    : null;
                CheckExclusion(except);
                result[index++] = new OpenStep(name, where, except, relation, artifact);
            }

            if (index > 1)
            {
                result[index - 1] = result[index - 1].After(result[index - 2]);
            }
        }

        return result;
    }

    private static void WriteSequence(Utf8JsonWriter writer, OpenStep[] steps)
    {
        writer.WriteStartArray("sequence");
        foreach (OpenStep step in steps)
        {
            writer.WriteStartObject();
            if (step.Alternatives is { Length: > 0 } branches)
            {
                writer.WriteStartArray("anyOf");
                foreach (OpenStepBranch branch in branches)
                {
                    writer.WriteStartObject();
                    writer.WriteString("event", branch.Event);
                    writer.WritePropertyName("where");
                    branch.Where.Write(writer);
                    if (branch.Except is { } branchExcept)
                    {
                        writer.WritePropertyName("except");
                        branchExcept.Write(writer);
                    }

                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
            }
            else
            {
                writer.WriteString("event", step.Event);
                writer.WritePropertyName("where");
                step.Where.Write(writer);
                if (step.Except is { } except)
                {
                    writer.WritePropertyName("except");
                    except.Write(writer);
                }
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
