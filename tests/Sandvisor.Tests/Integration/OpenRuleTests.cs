using System.Text;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenRuleTests
{
    private const string Simple = """
        {"id":"a","title":"Demo","event":"file.write","where":{"path|endsWith":".txt"}}
        """;
    private const string Pair = """
        {"id":"a","title":"Demo","event":"file.write","where":{"path|endsWith":".txt"},
         "after":{"event":"process.start","where":{"process":"demo.exe"}},"withinSeconds":5}
        """;
    private const string Burst = """
        {"id":"b","title":"Burst","event":"file.write","where":{"path|endsWith":".txt"},
         "count":2,"withinSeconds":5}
        """;
    private static OpenRuleSet Parse(string text) => OpenRuleSet.Parse(Encoding.UTF8.GetBytes(text));
    private static OpenRuleSet Rules(string rules) => Parse("{\"version\":1,\"rules\":[" + rules + "]}");
    private static OpenEvent Write(long sequence, int seconds = 0, int pid = 11, ulong key = 23) =>
        new("file.write", sequence, DateTimeOffset.UnixEpoch.AddSeconds(seconds), pid, key,
            new Dictionary<string, string> { ["path"] = @"C:\test.txt" });
    private static OpenEvent Start(int seconds = 0) =>
        new("process.start", 0, DateTimeOffset.UnixEpoch.AddSeconds(seconds), 11, 23,
            new Dictionary<string, string> { ["process"] = "DEMO.EXE" });

    [Fact]
    public void DescriptionsSurviveReplayAndCanonicalExportWithTheSameDisplaySafeguardsAsTitles()
    {
        const string Explanation = "Reports a write request to a text file.";
        var described = Rules(Simple.Replace("\"title\"", "\"description\":\"" + Explanation + "\",\"title\"", StringComparison.Ordinal));
        var restored = OpenRuleSet.Parse(described.Export());
        Assert.Equal(described.Sha256, restored.Sha256);
        Assert.Equal(Explanation, Assert.Single(restored.CreateSession().Observe(Write(1))).Description);
        var original = Rules(Simple);
        Assert.DoesNotContain("description", Encoding.UTF8.GetString(original.Export()), StringComparison.Ordinal);
        Assert.Null(Assert.Single(original.CreateSession().Observe(Write(1))).Description);
        foreach (string bad in new[] { "", "  ", "line\\nbreak", "a\\u202Eb", new string('x', 241) })
        {
            Assert.Throws<InvalidDataException>(() =>
                Rules(Simple.Replace("\"title\"", "\"description\":\"" + bad + "\",\"title\"", StringComparison.Ordinal)));
        }
    }

    [Fact]
    public void CanonicalExportRoundTripsDisabledMembersAndDoesNotExposeStorage()
    {
        var set = Parse("""
            {"rules":[{"enabled":false,"where":{"path|equals":["b","a"],"process":["demo.exe"]},
             "event":"file.read","id":"read","title":"Read"}],"version":1}
            """);
        var other = Rules("""
            {"id":"read","title":"Read","enabled":false,"event":"file.read","severity":"info",
             "where":{"process":"demo.exe","path":["a","b"]}}
            """);
        Assert.Equal(1, set.TotalCount);
        Assert.Equal(0, set.Count);
        Assert.Equal(other.Export(), set.Export());
        byte[] copy = set.Export();
        Assert.Equal(set.Sha256, OpenRuleSet.Parse(copy).Sha256);
        Assert.Equal(set.Sha256, Parse("\uFEFF" + Encoding.UTF8.GetString(copy)).Sha256);
        copy[0] = 0;
        Assert.Equal(other.Export(), set.Export());
        var fields = new Dictionary<string, string> { ["process"] = "demo.exe", ["path"] = "b" };
        Assert.Empty(set.CreateSession().Observe(Write(1) with { Event = "file.read", Fields = fields }));
    }

    [Fact]
    public void ValidateSelectionReservesCaseInsensitiveIdsAcrossDisabledAndEnabledMembers()
    {
        var first = Rules(Simple);
        var second = Rules(Burst);
        var disabled = Rules(Simple.Replace("\"a\"", "\"A\",\"enabled\":false", StringComparison.Ordinal));
        OpenRuleSet.ValidateSelection([first, second]);
        var error = Assert.Throws<InvalidDataException>(() =>
            OpenRuleSet.ValidateSelection([first, second, disabled]));
        Assert.Contains("Duplicate rule ID", error.Message, StringComparison.Ordinal);
        Assert.Contains("1 and 3", error.Message, StringComparison.Ordinal);

        var tooMany = Enumerable.Range(0, OpenRuleSet.MaxSources + 1)
            .Select(index => Rules(Simple.Replace("\"a\"", $"\"a{index}\"", StringComparison.Ordinal)));
        Assert.Throws<InvalidDataException>(() => OpenRuleSet.ValidateSelection(tooMany));
    }

    [Fact]
    public void GroupPreservesMemberIdentityAndReturnsNoGuestValues()
    {
        const string member = """
            {"id":"one","title":"First","group":"demo.objects","groupTitle":"Objects","severity":"suspicious",
             "event":"object.create","where":{"kind":["mutex","event"],"name|contains":"marker"}}
            """;
        string second = member.Replace("one", "two").Replace("First", "Second");
        var set = Rules(member + "," + second);
        var session = OpenRuleSet.Parse(set.Export()).CreateSession();
        var fields = new Dictionary<string, string> { ["name"] = "private-Marker", ["kind"] = "Mutex" };
        var item = Write(1) with { Event = "object.create", Fields = fields };
        var hits = session.Observe(item);
        Assert.Equal(["one", "two"], hits.Select(h => h.Id));
        Assert.All(hits, hit =>
        {
            Assert.Equal("demo.objects", hit.Group);
            Assert.Equal("Objects", hit.GroupTitle);
            Assert.Equal("suspicious", hit.Severity);
            Assert.DoesNotContain("private", hit.ToString());
        });
        Assert.DoesNotContain("private", item.ToString());
        Assert.Throws<InvalidDataException>(() => Rules(member + "," + second.Replace("Objects", "Other")));
        Assert.Throws<InvalidDataException>(() => Rules(member + "," + second.Replace("demo.objects", "demo.OBJECTS")));
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("{\"version\":1,\"rules\":[]}")]
    [InlineData("{\"version\":1,\"Version\":1,\"rules\":[{}]}")]
    [InlineData("{\"version\":1,\"version\":1,\"rules\":[{}]}")]
    [InlineData("{\"version\":2,\"rules\":[{}]}")]
    public void RejectsMalformedRoot(string json) =>
        Assert.Throws<InvalidDataException>(() => Parse(json));

    [Theory]
    [InlineData("\"enabled\":null")]
    [InlineData("\"enabled\":\"false\"")]
    [InlineData("\"severity\":\"critical\"")]
    [InlineData("\"id\":\"new\"")]
    [InlineData("\"ID\":\"new\"")]
    [InlineData("\"title\":\"other\"")]
    [InlineData("\"group\":\"g\"")]
    [InlineData("\"groupTitle\":\"G\"")]
    [InlineData("\"group\":\"-bad\",\"groupTitle\":\"G\"")]
    [InlineData("\"group\":\"g\",\"groupTitle\":\"a\\u202eb\"")]
    [InlineData("\"except\":{}")]
    [InlineData("\"except\":{\"path\":\"a\",\"path|equals\":\"b\"}")]
    [InlineData("\"except\":{\"path\":\"a\",\"path\":\"b\"}")]
    [InlineData("\"except\":{\"path|regex\":\".*\"}")]
    [InlineData("\"except\":{\"path|contains|equals\":\"x\"}")]
    [InlineData("\"except\":{\"path\":[\"a\",42]}")]
    [InlineData("\"except\":{\"path\":[]}")]
    [InlineData("\"except\":{\"path\":\"\"}")]
    [InlineData("\"except\":{\"path\":\"\\ud800\"}")]
    [InlineData("\"except\":{\"key\":\"x\"}")]
    [InlineData("\"except\":{\"name\":\"x\"}")]
    [InlineData("\"except\":{\"oldPath\":\"x\"}")]
    [InlineData("\"count\":2")]
    [InlineData("\"withinSeconds\":30")]
    [InlineData("\"count\":1,\"withinSeconds\":1")]
    [InlineData("\"count\":257,\"withinSeconds\":1")]
    [InlineData("\"count\":2,\"withinSeconds\":86401")]
    [InlineData("\"count\":2,\"withinSeconds\":0")]
    [InlineData("\"after\":{\"event\":\"file.write\"},\"withinSeconds\":1")]
    [InlineData("\"after\":{\"event\":\"file.write\",\"where\":{\"path\":\"x\"}},\"count\":2,\"withinSeconds\":1")]
    public void RejectsMalformedRule(string extra) =>
        Assert.Throws<InvalidDataException>(() => Rules(Simple[..^1] + "," + extra + "}"));

    [Fact]
    public void RejectsBadBoundsUnknownNamesAndDuplicateIds()
    {
        Assert.Throws<InvalidDataException>(() => OpenRuleSet.Parse(new byte[OpenRuleSet.MaxBytes + 1]));
        Assert.Throws<InvalidDataException>(() => Rules(Simple + "," + Simple.Replace("\"a\"", "\"A\"")));
        Assert.Throws<InvalidDataException>(() => Rules(Simple.Replace("file.write", "file.execute")));
        Assert.Throws<InvalidDataException>(() => Rules(Simple.Replace(".txt", new string('x', 1025))));
        Assert.Throws<InvalidDataException>(() => Rules(Simple.Replace("Demo", new string('x', 161))));
        Assert.Throws<InvalidDataException>(() => Rules(Simple.Replace("\".txt\"", "[" +
            string.Join(",", Enumerable.Repeat("\"x\"", 17)) + "]")));
    }

    [Fact]
    public void AllConditionsRequireEvidenceAndUnknownExclusionSuppressesHit()
    {
        var session = Rules("""
            {"id":"r","title":"Edit","event":"registry.set",
             "where":{"process":["first.exe","second.exe"],"key|startsWith":"demo","key|endsWith":"test"},
             "except":{"value":"ignored"}}
            """).CreateSession();
        var fields = new Dictionary<string, string> { ["key"] = @"Demo\Test" };
        var item = Write(1) with { Event = "registry.set", Fields = fields };
        Assert.Empty(session.Observe(item));
        fields["process"] = "SECOND.EXE";
        Assert.Empty(session.Observe(item with { Sequence = 2 }));
        Assert.True(session.Partial);
        Assert.False(session.HasGap);
        fields["value"] = "ignored";
        Assert.Empty(session.Observe(item with { Sequence = 3 }));
        fields["value"] = "other";
        Assert.Equal("info", Assert.Single(session.Observe(item with { Sequence = 4 })).Severity);
        fields.Remove("process");
        Assert.Empty(session.Observe(item with { Sequence = 5 }));
    }

    [Fact]
    public void ProcessSnapshotsOnlyResolveUndecidedRulesOnceAsFieldsArrive()
    {
        var session = Rules("""
            {"id":"name","title":"Name","event":"process.start","where":{"process":"demo.exe"}},
            {"id":"other","title":"Other","event":"process.start","where":{"process":"other.exe"}},
            {"id":"image","title":"Image","event":"process.start","where":{"imagePath|endsWith":"demo.exe"}},
            {"id":"args","title":"Args","event":"process.start","where":{"commandLine|contains":"test"}},
            {"id":"except","title":"Exception","event":"process.start","where":{"process":"demo.exe"},
             "except":{"commandLine|contains":"skip"}}
            """).CreateSession();
        var fields = new Dictionary<string, string> { ["process"] = "demo.exe", ["commandLine"] = "" };
        var item = Start() with { Fields = fields };
        Assert.Equal("name", Assert.Single(session.Observe(item)).Id);
        fields["imagePath"] = @"C:\demo.exe";
        Assert.Equal("image", Assert.Single(session.Observe(item)).Id);
        Assert.Empty(session.Observe(item));
        fields["commandLine"] = "demo.exe test";
        Assert.Equal(["args", "except"], session.Observe(item).Select(hit => hit.Id));
        Assert.Empty(session.Observe(item));
        Assert.False(session.Partial);

        var next = item with { ProcessStartKey = 24 };
        fields.Remove("imagePath");
        fields["commandLine"] = "skip";
        Assert.Equal("name", Assert.Single(session.Observe(next)).Id);
        fields["process"] = "other.exe";
        fields["commandLine"] = "test";
        fields["imagePath"] = @"C:\demo.exe";
        Assert.Equal("image", Assert.Single(session.Observe(next)).Id);
    }

    [Fact]
    public void EnrichmentCannotCrossLossOrStartTimeMismatch()
    {
        var rules = Rules("""
            {"id":"args","title":"Args","event":"process.start","where":{"commandLine":"test"}}
            """);
        var session = rules.CreateSession();
        Assert.Empty(session.Observe(Start()));
        var late = Start() with { Fields = new Dictionary<string, string>
            { ["process"] = "demo.exe", ["commandLine"] = "test" } };
        Assert.Empty(session.Observe(late with { TimestampUtc = Start(1).TimestampUtc }));
        Assert.True(session.Partial);
        session.Gap();
        Assert.Empty(session.Observe(late));
        Assert.Single(session.Observe(late with { ProcessStartKey = 24 }));
    }

    [Fact]
    public void LateStartFieldsCannotSeedLeadsOrCountAsAnotherStart()
    {
        var session = Rules(Pair.Replace("\"process\":", "\"commandLine\":") + "," + """
            {"id":"count","title":"Count","event":"process.start","where":{"process":"demo.exe"},
             "count":2,"withinSeconds":5}
            """).CreateSession();
        Assert.Empty(session.Observe(Start()));
        Assert.False(session.Partial);
        var late = Start() with { Fields = new Dictionary<string, string>
            { ["process"] = "demo.exe", ["commandLine"] = "demo.exe" } };
        Assert.Empty(session.Observe(late));
        Assert.True(session.Partial);
        Assert.Empty(session.Observe(Write(1, 1)));
        Assert.Empty(session.Observe(late));
    }

    [Fact]
    public void AfterRequiresSameProcessGenerationAndDoesNotRefreshOnRepeatedProcessSnapshots()
    {
        var set = Rules(Pair);
        var session = set.CreateSession();
        Assert.Empty(session.Observe(Start()));
        Assert.Empty(session.Observe(Write(1, pid: 12)));
        Assert.Empty(session.Observe(Write(2, key: 24)));
        Assert.Empty(session.Observe(Start(3)));
        Assert.Single(session.Observe(Write(3, 5)));
        Assert.Empty(session.Observe(Write(4, 6)));
        Assert.False(session.Partial);
        Assert.Empty(set.CreateSession().Observe(Write(1)));
    }

    [Fact]
    public void AfterCannotUseSameObservationOrAFuturePrerequisite()
    {
        var session = Rules(Pair.Replace("process.start", "file.write").Replace("process", "path|endsWith")
            .Replace("demo.exe", ".txt")).CreateSession();
        Assert.Empty(session.Observe(Write(1, 2)));
        Assert.Empty(session.Observe(Write(2, 1)));
        Assert.True(session.Partial);
        Assert.Single(session.Observe(Write(3, 1)));
    }

    [Fact]
    public void RollingCountFiresOnlyAtThresholdCrossing()
    {
        var session = Rules(Burst).CreateSession();
        Assert.Empty(session.Observe(Write(1)));
        Assert.Empty(session.Observe(Write(2, key: 42)));
        Assert.Single(session.Observe(Write(3, 5)));
        Assert.Empty(session.Observe(Write(4, 5)));
        Assert.Empty(session.Observe(Write(5, 11)));
        Assert.Single(session.Observe(Write(6, 12)));
        Assert.False(session.Partial);
    }

    [Fact]
    public void GapClearsLeadsAndCountersButKeepsReplayProtection()
    {
        var session = Rules(Pair + "," + Burst).CreateSession();
        Assert.Empty(session.Observe(Start()));
        Assert.Single(session.Observe(Write(10)));
        session.Gap();
        Assert.Empty(session.Observe(Start()));
        Assert.Empty(session.Observe(Write(10)));
        Assert.Empty(session.Observe(Write(11)));
        Assert.Equal("b", Assert.Single(session.Observe(Write(12))).Id);
        Assert.True(session.Partial);
    }

    [Fact]
    public void UnattributedActivityCanOnlyMatchSimpleRules()
    {
        var session = Rules(Simple + "," + Burst).CreateSession();
        Assert.Single(session.Observe(Write(1, pid: 0, key: 0)));
        Assert.Single(session.Observe(Write(2, pid: 0, key: 0)));
        Assert.True(session.Partial);
    }

    [Fact]
    public void InvalidObservationsMarkLossAndCannotBridgeCounts()
    {
        var session = Rules(Burst).CreateSession();
        Assert.Empty(session.Observe(Write(1)));
        Assert.Empty(session.Observe(Write(0)));
        Assert.Empty(session.Observe(Write(2)));
        Assert.Empty(session.Observe(Write(3) with { Fields = new Dictionary<string, string> { ["path"] = null! } }));
        Assert.Empty(session.Observe(Write(4)));
        Assert.Empty(session.Observe(Write(5) with { Event = "unknown" }));
        Assert.Empty(session.Observe(Write(6)));
        Assert.Empty(session.Observe(Write(7) with { Fields = new Dictionary<string, string> { ["processId"] = "11" } }));
        Assert.Empty(session.Observe(Write(8)));
        Assert.Single(session.Observe(Write(9)));
        Assert.True(session.Partial);
    }

    [Fact]
    public void TemporalStateEvictionIsVisibleAndDoesNotSpliceUnrelatedEvents()
    {
        var session = Rules(Burst).CreateSession();
        for (int i = 1; i <= 2049; i++)
        {
            Assert.Empty(session.Observe(Write(i, pid: i)));
        }
        Assert.True(session.Partial);
        Assert.Empty(session.Observe(Write(2050, pid: 1)));
        Assert.Single(session.Observe(Write(2051, pid: 1)));
    }
}
