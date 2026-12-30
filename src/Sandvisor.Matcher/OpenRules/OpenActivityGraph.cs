using System.Numerics;
using System.Text.Json;
using Sandvisor.Matcher.Matching;
using static Sandvisor.Matcher.OpenRules.OpenRuleJson;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>Positive observations in one epoch, linked by process and artifact slots.</summary>
internal sealed record OpenActivityGraph(string Identity, OpenActivityGraph.Action[] Actions, GraphEdge[] Edges)
{
    internal sealed record Action(
        string Event,
        int Actor,
        int Artifact,
        int[] After,
        OpenExpression Where,
        OpenExpression? Except)
    {
        internal int Cost => 2 + Where.Cost + (Except?.Cost ?? 0);
    }

    internal static OpenActivityGraph Parse(
        JsonElement value,
        IReadOnlyDictionary<string, string[]> lists,
        ref int budget,
        bool isBuiltIn = false)
    {
        ObjectFields(value, "identity", "actions", "edges");
        string identity = Text(Required(value, "identity"), 16);
        Require(identity is "path" or "version", "An activity graph needs an explicit identity policy.");
        JsonElement items = Required(value, "actions");
        Require(
            items.ValueKind == JsonValueKind.Array && items.GetArrayLength() is >= 2 and <= 16,
            "Expected two to sixteen graph actions.");
        var actions = new Action[items.GetArrayLength()];
        int actorMask = 0;
        int fileMask = 0;
        int starts = 0;
        int referenced = 0;
        int index = 0;
        foreach (JsonElement item in items.EnumerateArray())
        {
            ObjectFields(item, "event", "actor", "artifact", "after", "where", "except");
            string name = Text(Required(item, "event"), 32);
            Require(
                OpenRuleSet.SupportsArtifact(name) && OpenRuleSet.KnownEventV2(name),
                "Activity graphs require file, process, script or module evidence.");
            int actor = Integer(item, "actor");
            int file = Integer(item, "artifact");
            Require(actor is >= 0 and < 8 && file is >= 0 and < 8, "Invalid actor or artifact index.");
            actorMask |= 1 << actor;
            fileMask |= 1 << file;
            if (name == "process.start")
            {
                Require((starts & (1 << actor)) == 0, "One actor cannot start twice.");
                starts |= 1 << actor;
            }

            var after = new List<int>();
            if (item.TryGetProperty("after", out JsonElement links))
            {
                Require(
                    links.ValueKind == JsonValueKind.Array && links.GetArrayLength() is > 0 and <= 15,
                    "Expected one or more earlier action indexes.");
                foreach (JsonElement link in links.EnumerateArray())
                {
                    int prior = link.GetInt32();
                    Require(prior >= 0 && prior < index && !after.Contains(prior), "Invalid graph prerequisite.");
                    referenced |= 1 << prior;
                    after.Add(prior);
                }
            }

            OpenExpression where = OpenExpression.Parse(Required(item, "where"), name, lists, ref budget, isBuiltIn);
            OpenExpression? except = item.TryGetProperty("except", out JsonElement skip)
                ? OpenExpression.Parse(skip, name, lists, ref budget, isBuiltIn)
                : null;
            CheckExclusion(except);
            actions[index++] = new Action(name, actor, file, [.. after], where, except);
        }

        // Backward references give a topological order without ordering siblings.
        Require(referenced == (1 << (index - 1)) - 1, "Every branch must feed the final observation.");
        Require(
            (actorMask & (actorMask + 1)) == 0 && (fileMask & (fileMask + 1)) == 0,
            "Number actors and artifacts consecutively from zero.");
        GraphEdge[] edges = value.TryGetProperty("edges", out JsonElement relations) ? OpenGraph.ParseEdges(relations) : [];
        ProcessAssignment.Validate(BitOperations.PopCount((uint)actorMask), edges, requireConnected: false);
        // Order alone cannot connect unrelated programs.
        int connectedActors = 1;
        int connectedFiles = 0;
        for (int i = 0; i < 16; i++)
        {
            foreach (Action action in actions)
            {
                if ((connectedActors & (1 << action.Actor)) != 0 || (connectedFiles & (1 << action.Artifact)) != 0)
                {
                    connectedActors |= 1 << action.Actor;
                    connectedFiles |= 1 << action.Artifact;
                }
            }

            foreach (GraphEdge edge in edges)
            {
                int pair = (1 << edge.Parent) | (1 << edge.Child);
                if ((connectedActors & pair) != 0)
                {
                    connectedActors |= pair;
                }
            }
        }

        Require(connectedActors == actorMask && connectedFiles == fileMask, "Disconnected artifact graph.");
        return new OpenActivityGraph(identity, actions, edges);
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("activityGraph");
        writer.WriteString("identity", Identity);
        writer.WriteStartArray("actions");
        foreach (Action action in Actions)
        {
            writer.WriteStartObject();
            writer.WriteString("event", action.Event);
            writer.WriteNumber("actor", action.Actor);
            writer.WriteNumber("artifact", action.Artifact);
            if (action.After.Length > 0)
            {
                writer.WriteStartArray("after");
                foreach (int prior in action.After)
                {
                    writer.WriteNumberValue(prior);
                }

                writer.WriteEndArray();
            }

            writer.WritePropertyName("where");
            action.Where.Write(writer);
            if (action.Except is { } except)
            {
                writer.WritePropertyName("except");
                except.Write(writer);
            }

            writer.WriteEndObject();
        }

        writer.WriteEndArray();
        OpenGraph.WriteEdges(writer, Edges);
        writer.WriteEndObject();
    }
}
