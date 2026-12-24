using System.Text;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenGraphTests
{
    private static OpenRuleSet Rule(string edges, bool distinctOnly = false)
    {
        string option = distinctOnly ? "\"distinctOnly\":true," : "";
        string json = $$$"""
            {"version":2,"rules":[{"id":"graph","title":"Two processes","withinSeconds":15,
             "graph":{ {{{option}}} "nodes":[
                {"where":{"process":"writer.exe"}},
                {"where":{"process":"reader.exe"},"except":{"commandLine|contains":"preview"}}],
                "edges":[{{{edges}}}]
            }}]}
            """;
        return OpenRuleSet.Parse(Encoding.UTF8.GetBytes(json));
    }

    private static OpenEvent Start(int pid, string name, int second, int parent = 0, string? command = null)
    {
        var fields = new Dictionary<string, string> { ["process"] = name };
        if (command != null)
        {
            fields["commandLine"] = command;
        }
        return new("process.start", 0, DateTimeOffset.UnixEpoch.AddSeconds(second), pid, (ulong)pid, fields)
        {
            ParentProcessId = parent,
            ParentProcessStartKey = (ulong)parent,
        };
    }

    [Theory]
    [InlineData("")]
    [InlineData("""{"parent":0,"child":2,"relation":"child"}""")]
    [InlineData("""{"parent":0,"child":1,"relation":"creator"}""")]
    [InlineData("""{"parent":0,"child":1,"relation":"child","distance":1}""")]
    [InlineData("""{"parent":0,"child":1,"relation":"descendant","distance":0}""")]
    [InlineData("""{"parent":0,"child":1,"relation":"descendant","distance":9}""")]
    [InlineData("""{"parent":0,"child":1,"relation":"descendant","distance":"2"}""")]
    [InlineData("""{"parent":0,"child":1,"relation":"child"},{"parent":1,"child":0,"relation":"descendant"}""")]
    [InlineData("""{"parent":0,"child":1,"relation":"child"},{"parent":0,"child":1,"relation":"descendant"}""")]
    public void RejectsUnverifiableOrAmbiguousEdges(string edges)
    {
        Assert.Throws<InvalidDataException>(() => Rule(edges));
    }

    [Fact]
    public void IndependentNodesRequireAnExplicitOptInAndCannotCrossLoss()
    {
        OpenRuleSet rules = Rule("", distinctOnly: true);
        OpenRuleSession session = OpenRuleSet.Parse(rules.Export()).CreateSession();
        Assert.Empty(session.Observe(Start(1, "writer.exe", 0)));
        session.Gap();
        Assert.Empty(session.Observe(Start(2, "reader.exe", 1, command: "open")));
        Assert.Single(session.Observe(Start(3, "writer.exe", 2)));
        Assert.True(session.HasGap);
        Assert.Empty(session.Observe(Start(4, "reader.exe", 3, command: "open")));
    }

    [Fact]
    public void ExactGenerationDistanceSurvivesExportAndReportsNodesInDeclarationOrder()
    {
        OpenRuleSet rules = Rule("""{"parent":0,"child":1,"relation":"descendant","distance":3}""");
        OpenRuleSession session = OpenRuleSet.Parse(rules.Export()).CreateSession();
        Assert.Empty(session.Observe(Start(10, "writer.exe", 0)));
        Assert.Empty(session.Observe(Start(11, "reader.exe", 1, 10, "open")));
        Assert.Empty(session.Observe(Start(12, "reader.exe", 2, 11, "open")));
        Assert.Empty(session.Observe(Start(13, "middle.exe", 3, 12)));
        Assert.Empty(session.Observe(Start(14, "reader.exe", 4, 13, "open")));
        Assert.False(session.HasGap);
        Assert.Empty(session.Observe(Start(15, "reader.exe", 5, 16, "open")));
        Assert.True(session.Partial);
        OpenHit hit = Assert.Single(session.Observe(Start(16, "middle.exe", 3, 11)));
        Assert.Equal(new ulong[] { 10, 15 }, hit.GraphProcessStartKeys);
        Assert.Equal(15, hit.ProcessId);
        Assert.Equal(DateTimeOffset.UnixEpoch.AddSeconds(5), hit.TimestampUtc);
        Assert.InRange(session.LastSearchSteps, 1, 100_000);
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Start(16, "middle.exe", 3, 11)));
        Assert.Equal(0, session.LastSearchSteps);
    }

    [Fact]
    public void UnrelatedRootIsDefinitiveWhileMissingParentGenerationIsUnknown()
    {
        OpenRuleSession session = Rule("""{"parent":0,"child":1,"relation":"descendant"}""").CreateSession();
        Assert.Empty(session.Observe(Start(10, "writer.exe", 0)));
        Assert.Empty(session.Observe(Start(11, "reader.exe", 1, command: "open")));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Start(12, "reader.exe", 2, 10, "open") with { ParentProcessStartKey = 0 }));
        Assert.True(session.Partial);
    }

    [Fact]
    public void RestoredIntermediateSnapshotCanCompleteNewNodesImmediately()
    {
        OpenRuleSet rules = Rule("""{"parent":0,"child":1,"relation":"descendant"}""");
        var first = rules.CreateSession();
        OpenEvent middle = Start(11, "middle.exe", 1, 10);
        Assert.Empty(first.Observe(middle));
        var resumed = rules.CreateSession();
        resumed.RestoreStarts(first.CaptureStarts());
        Assert.Empty(resumed.Observe(Start(10, "writer.exe", 0)));
        Assert.Empty(resumed.Observe(Start(12, "reader.exe", 3, 11, "open")));
        var hit = Assert.Single(resumed.Observe(middle));
        Assert.Equal(12, hit.ProcessId);
        Assert.Equal(new ulong[] { 10, 12 }, hit.GraphProcessStartKeys);
        Assert.Empty(resumed.Observe(middle));
    }

    [Fact]
    public void PreGapGenerationCanVerifyLineageWithoutBecomingANewNode()
    {
        OpenRuleSession session = Rule("""{"parent":0,"child":1,"relation":"descendant"}""").CreateSession();
        OpenEvent middle = Start(11, "writer.exe", 1, 10);
        Assert.Empty(session.Observe(middle));
        session.Gap();
        Assert.Empty(session.Observe(middle));
        Assert.Empty(session.Observe(Start(12, "reader.exe", 3, 11, "open")));
        OpenHit hit = Assert.Single(session.Observe(Start(10, "writer.exe", 0)));
        Assert.Equal(new ulong[] { 10, 12 }, hit.GraphProcessStartKeys);
    }

    [Fact]
    public void RepeatedSnapshotCannotReopenClosedGenerationAfterLoss()
    {
        OpenRuleSession session = Rule("""{"parent":0,"child":1,"relation":"descendant"}""").CreateSession();
        OpenEvent middle = Start(11, "middle.exe", 1, 10);
        Assert.Empty(session.Observe(middle with { ProcessExitTicks = DateTimeOffset.UnixEpoch.AddSeconds(2).UtcTicks }));
        session.Gap();
        Assert.Empty(session.Observe(middle));
        Assert.Empty(session.Observe(Start(10, "writer.exe", 0)));
        Assert.Empty(session.Observe(Start(12, "reader.exe", 3, 11, "open")));
        Assert.Single(session.Observe(Start(13, "reader.exe", 4, 10, "open")));
    }

    [Fact]
    public void CorrectedParentEvidenceReplacesEarlierEligibility()
    {
        OpenRuleSession session = Rule("""{"parent":0,"child":1,"relation":"child"}""").CreateSession();
        Assert.Empty(session.Observe(Start(10, "writer.exe", 0)));
        Assert.Empty(session.Observe(Start(10, "other.exe", 0)));
        Assert.Empty(session.Observe(Start(11, "reader.exe", 4, 10, "open")));
    }

    [Fact]
    public void StopAndLateParentKeyRefreshTheGraphWithoutAddingPredicateFields()
    {
        OpenRuleSet rules = Rule("""{"parent":0,"child":1,"relation":"child"}""");
        OpenRuleSession session = rules.CreateSession();
        OpenEvent parent = Start(10, "writer.exe", 0);
        Assert.Empty(session.Observe(parent));
        Assert.Empty(session.Observe(parent with { ProcessExitTicks = DateTimeOffset.UnixEpoch.AddSeconds(3).UtcTicks }));
        Assert.Empty(session.Observe(Start(11, "reader.exe", 4, 10, "open")));

        OpenEvent child = Start(12, "reader.exe", 2, 10, "open");
        Assert.Empty(session.Observe(child with { ParentProcessStartKey = 0 }));
        Assert.Single(session.Observe(child));
    }

    [Fact]
    public void AGenerationCannotJoinAfterItsExitOrWhenAnExclusionIsUnknown()
    {
        OpenRuleSession session = Rule("""{"parent":0,"child":1,"relation":"child"}""").CreateSession();
        Assert.Empty(session.Observe(Start(10, "writer.exe", 0) with
        {
            ProcessExitTicks = DateTimeOffset.UnixEpoch.AddSeconds(5).UtcTicks,
        }));
        Assert.Empty(session.Observe(Start(11, "reader.exe", 5, 10, "open")));
        Assert.Empty(session.Observe(Start(12, "reader.exe", 2, 10, "preview")));
        Assert.Empty(session.Observe(Start(13, "reader.exe", 3, 10)));
        Assert.True(session.Partial);
        Assert.Single(session.Observe(Start(14, "reader.exe", 4, 10, "open")));
    }
}
