using System.Text.Json;
using Sandvisor.Matcher.Matching;
using static Sandvisor.Matcher.OpenRules.OpenRuleJson;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>Each node is a predicate over a different process generation.</summary>
internal sealed class OpenGraph
{
    internal sealed record Node(OpenExpression Where, OpenExpression? Except)
    {
        internal bool? Match(OpenEvent item)
        {
            bool? selected = Where.Match(item);
            return selected == false || Except is null ? selected : selected & !Except.Match(item);
        }
    }

    private readonly bool _distinctOnly;

    private OpenGraph(Node[] nodes, GraphEdge[] edges, bool distinctOnly)
    {
        Nodes = nodes;
        Edges = edges;
        _distinctOnly = distinctOnly;
        UsesOptionalInput = edges.Length != 0
            || nodes.Any(static node => node.Where.UsesOptionalInput || node.Except?.UsesOptionalInput == true);
        Cost = edges.Length + nodes.Sum(static node => node.Where.Cost + (node.Except?.Cost ?? 0));
    }

    internal Node[] Nodes { get; }

    internal GraphEdge[] Edges { get; }

    internal bool UsesOptionalInput { get; }

    internal int Cost { get; }

    internal static OpenGraph Parse(
        JsonElement element,
        IReadOnlyDictionary<string, string[]> lists,
        ref int budget,
        bool isBuiltIn = false)
    {
        ObjectFields(element, "nodes", "edges", "distinctOnly");
        JsonElement predicates = Required(element, "nodes");
        JsonElement links = Required(element, "edges");
        bool distinctOnly = element.TryGetProperty("distinctOnly", out JsonElement flag) && flag.GetBoolean();
        Require(
            predicates.ValueKind == JsonValueKind.Array
            && predicates.GetArrayLength() is >= 2 and <= ProcessAssignment.MaxNodes,
            "Invalid graph node count.");
        GraphEdge[] edges = ParseEdges(links);
        ProcessAssignment.Validate(predicates.GetArrayLength(), edges, requireConnected: !distinctOnly);

        var nodes = new Node[predicates.GetArrayLength()];
        int index = 0;
        foreach (JsonElement node in predicates.EnumerateArray())
        {
            ObjectFields(node, "where", "except");
            OpenExpression where = OpenExpression.Parse(Required(node, "where"), "process.start", lists, ref budget, isBuiltIn);
            OpenExpression? except = node.TryGetProperty("except", out JsonElement exclusion)
                ? OpenExpression.Parse(exclusion, "process.start", lists, ref budget, isBuiltIn)
                : null;
            CheckExclusion(except);
            nodes[index++] = new Node(where, except);
        }

        return new OpenGraph(nodes, edges, distinctOnly);
    }

    internal static GraphEdge[] ParseEdges(JsonElement links)
    {
        Require(
            links.ValueKind == JsonValueKind.Array && links.GetArrayLength() <= ProcessAssignment.MaxEdges,
            "Invalid graph edge count.");

        var edges = new GraphEdge[links.GetArrayLength()];
        int index = 0;
        foreach (JsonElement edge in links.EnumerateArray())
        {
            ObjectFields(edge, "parent", "child", "relation", "distance");
            string relation = Text(Required(edge, "relation"), 16);
            Require(relation is "child" or "descendant", "Invalid graph relation.");
            int? distance = edge.TryGetProperty("distance", out _) ? Integer(edge, "distance") : null;
            edges[index++] = new GraphEdge(Integer(edge, "parent"), Integer(edge, "child"), relation == "descendant", distance);
        }

        return edges;
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        if (_distinctOnly)
        {
            writer.WriteBoolean("distinctOnly", true);
        }

        writer.WriteStartArray("nodes");
        foreach (Node node in Nodes)
        {
            writer.WriteStartObject();
            writer.WritePropertyName("where");
            node.Where.Write(writer);
            if (node.Except is { } except)
            {
                writer.WritePropertyName("except");
                except.Write(writer);
            }

            writer.WriteEndObject();
        }

        writer.WriteEndArray();
        WriteEdges(writer, Edges);
        writer.WriteEndObject();
    }

    internal static void WriteEdges(Utf8JsonWriter writer, GraphEdge[] edges)
    {
        writer.WriteStartArray("edges");
        foreach (GraphEdge edge in edges)
        {
            writer.WriteStartObject();
            writer.WriteNumber("parent", edge.Parent);
            writer.WriteNumber("child", edge.Child);
            writer.WriteString("relation", edge.Transitive ? "descendant" : "child");
            if (edge.Distance is int distance)
            {
                writer.WriteNumber("distance", distance);
            }

            writer.WriteEndObject();
        }

        writer.WriteEndArray();
    }
}
