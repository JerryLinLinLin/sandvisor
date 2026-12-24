using System.Text;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenRuleVersionTests
{
    private static OpenRuleSet Parse(string json) => OpenRuleSet.Parse(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void OldAndNewPacksKeepIndependentIdentityAndMeaningAcrossExport()
    {
        const string Original = """
            {"version":1,"rules":[{"id":"old","title":"Marker","event":"file.write",
              "where":{"path|endsWith":[".md",".log"]},"except":{"process":"viewer.exe"},
              "after":{"event":"process.start","where":{"process":"editor.exe"}},"withinSeconds":15}]}
            """;
        const string New = """
            {"version":2,"lists":{"formats":[".log",".md"]},"rules":[
              {"id":"new","title":"Marker","event":"file.write",
               "where":{"field":"path","op":"endsWith","list":"formats"},"except":{"process":"viewer.exe"},
               "after":{"event":"process.start","where":{"process":"editor.exe"}},"withinSeconds":15}]}
            """;
        var first = Parse(Original);
        var second = Parse(New);
        OpenRuleSet.ValidateSelection([first, second]);
        Assert.Equal(1, first.Version);
        Assert.Equal(2, second.Version);
        Assert.Throws<InvalidDataException>(() => OpenRuleSet.ValidateSelection([first,
            Parse(New.Replace("\"new\"", "\"OLD\"", StringComparison.Ordinal))]));
        foreach (var pack in new[] { first, second })
        {
            var copy = OpenRuleSet.Parse(pack.Export());
            Assert.Equal(pack.Version, copy.Version);
            Assert.Equal(pack.Export(), copy.Export());
            var session = copy.CreateSession();
            Assert.Empty(session.Observe(new("process.start", 0, DateTimeOffset.UnixEpoch, 7, 42,
                new Dictionary<string, string> { ["process"] = "editor.exe" })));
            Assert.Single(session.Observe(Write(1, 1, "demo.MD")));
            Assert.Empty(session.Observe(Write(2, 16, "demo.log")));
            Assert.False(session.Partial);
        }
    }

    [Theory]
    [InlineData(0, "")]
    [InlineData(3, "")]
    [InlineData(1, ",\"distinctBy\":\"path\"")]
    [InlineData(1, ",\"graph\":{}")]
    [InlineData(2, ",\"heuristic\":true")]
    [InlineData(2, ",\"Sequence\":[]")]
    [InlineData(2, ",\"distinctBy\":\"endpoint\"")]
    [InlineData(2, ",\"count\":3")]
    public void UnsupportedSemanticsNeverBecomeAWiderRule(int version, string extra)
    {
        string input = $$"""
            {"version":{{version}},"rules":[{"id":"id","title":"marker","event":"file.write",
              "where":{"path":"marker"},"count":2,"withinSeconds":5{{extra}}}]}
            """;
        Assert.Throws<InvalidDataException>(() => Parse(input));
    }

    [Fact]
    public void DuplicateCheckpointFailsAtomicallyAndCannotConsumeASubsequentStart()
    {
        var rules = Parse("""
            {"version":1,"rules":[{"id":"start","title":"Start","event":"process.start","where":{"process":"demo.exe"}}]}
            """);
        var session = rules.CreateSession();
        OpenRuleSession.StartMarker entry = new(12, 45, DateTimeOffset.UnixEpoch.UtcTicks, 1, null);
        Assert.Throws<InvalidDataException>(() => session.RestoreStarts([entry, entry]));
        Assert.False(session.HasGap);
        Assert.Single(session.Observe(new("process.start", 0, DateTimeOffset.UnixEpoch, 12, 45,
            new Dictionary<string, string> { ["process"] = "demo.exe" })));
    }

    [Fact]
    public void ProcessAndGraphExceptionsCannotUsePositiveOnlyCommandTerms()
    {
        Assert.Throws<InvalidDataException>(() => Parse("""
            {"version":2,"rules":[{"id":"x","title":"Demo","event":"process.start",
            "where":{"process":"demo.exe"},"except":{"commandLine|commandSwitch":"preview"}}]}
            """));
        Assert.Throws<InvalidDataException>(() => Parse("""
            {"version":2,"rules":[{"id":"x","title":"Demo","withinSeconds":60,
            "graph":{"nodes":[{"where":{"process":"demo.exe"},"except":{"commandLine|commandTerm":"preview"}},
            {"where":{"process":"app.exe"}}],"edges":[{"parent":0,"child":1,"relation":"child"}]}}]}
            """));
    }

    [Fact]
    public void MissingPathAndKnownEmptyPathPartHaveDifferentMeanings()
    {
        var session = Parse("""
            {"version":2,"rules":[{"id":"x","title":"Demo","event":"file.write",
            "where":{"process":"editor.exe"},"except":{"any":[{"extension":"tmp"},{"stream":"metadata"}]}}]}
            """).CreateSession();
        Assert.Single(session.Observe(Write(1, 1, @"C:\Demo\README")));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Write(2, 2, "unknown")));
        Assert.True(session.Partial);
    }

    private static OpenEvent Write(int sequence, int second, string path) =>
        new("file.write", sequence, DateTimeOffset.UnixEpoch.AddSeconds(second), 7, 42,
            new Dictionary<string, string> { ["path"] = path, ["process"] = "editor.exe" });

    [Fact]
    public void DistinctThresholdRefreshesRepeatedValuesAndRearmsAfterExpiry()
    {
        var rules = Parse("""
            {"version":2,"rules":[{"id":"burst","title":"Distinct writes","event":"file.write",
             "where":{"process":"editor.exe"},"count":2,"distinctBy":"path","withinSeconds":5}]}
            """);
        var session = OpenRuleSet.Parse(rules.Export()).CreateSession();
        Assert.Empty(session.Observe(Write(1, 1, "one")));
        Assert.Empty(session.Observe(Write(2, 5, "ONE")));
        Assert.Empty(session.Observe(Write(3, 6, "two") with { ProcessStartKey = 123 }));
        Assert.Single(session.Observe(Write(4, 7, "two")));
        Assert.Empty(session.Observe(Write(5, 8, "three")));
        Assert.Empty(session.Observe(Write(6, 13, "three")));
        Assert.Single(session.Observe(Write(7, 14, "four")));
        Assert.False(session.Partial);
        session.Gap();
        Assert.Empty(session.Observe(Write(8, 15, "five")));
    }
}
