using System.Text;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenSequenceTests
{
    private const string WriteStep = """
        {"event":"file.write","where":{"path|endsWith":".txt"}}
        """;

    private static OpenRuleSession Sequence(string steps)
    {
        string json = $$"""
            {"version":2,"rules":[{"id":"chain","title":"Observed chain","withinSeconds":10,
             "sequence":[{{steps}}]}]}
            """;
        OpenRuleSet rules = OpenRuleSet.Parse(Encoding.UTF8.GetBytes(json));
        return OpenRuleSet.Parse(rules.Export()).CreateSession();
    }

    private static OpenEvent Start(int seconds, int pid, ulong key, int parent = 0, ulong parentKey = 0) =>
        new("process.start", 0, DateTimeOffset.UnixEpoch.AddSeconds(seconds), pid, key,
            new Dictionary<string, string> { ["process"] = "demo.exe" })
        {
            ParentProcessId = parent,
            ParentProcessStartKey = parentKey,
        };

    private static OpenEvent File(long sequence, int seconds, int pid = 10, ulong key = 101) =>
        new("file.write", sequence, DateTimeOffset.UnixEpoch.AddSeconds(seconds), pid, key,
            new Dictionary<string, string> { ["path"] = @"C:\sample.txt" });

    [Fact]
    public void AmbiguousOrUnboundCrossProcessSequencesAreRejectedAtImport()
    {
        const string Unbound = """
            {"event":"file.read","where":{"path":"note.txt"},"relation":"anyProcess"}
            """;
        const string UnsupportedArtifact = """
            {"event":"registry.set","where":{"key":"Demo"},"sameArtifact":true}
            """;
        Assert.Throws<InvalidDataException>(() => Sequence(WriteStep));
        Assert.Throws<InvalidDataException>(() => Sequence(Unbound + "," + WriteStep));
        Assert.Throws<InvalidDataException>(() => Sequence(WriteStep + "," + Unbound));
        Assert.Throws<InvalidDataException>(() => Sequence(WriteStep + "," + UnsupportedArtifact));
        Assert.Throws<InvalidDataException>(() => Sequence(string.Join(",", Enumerable.Repeat(WriteStep, 9))));
    }

    [Theory]
    [InlineData("child", false, false)]
    [InlineData("parent", true, false)]
    [InlineData("descendant", false, true)]
    [InlineData("ancestor", true, true)]
    public void RelationsUseInterveningStartsEvenWhenTheRuleOnlyMentionsFileOperations(
        string relation, bool reverse, bool transitive)
    {
        OpenRuleSession session = Sequence(WriteStep + "," + $$"""
            {"event":"file.delete","where":{"path|endsWith":".txt"},"relation":"{{relation}}"}
            """);
        Assert.Empty(session.Observe(Start(0, 10, 101)));
        Assert.Empty(session.Observe(Start(1, 20, 102, 10, 101)));
        Assert.Empty(session.Observe(Start(2, 30, 103, 20, 102)));
        OpenEvent root = File(1, 3);
        OpenEvent leaf = transitive ? File(1, 3, 30, 103) : File(1, 3, 20, 102);
        Assert.Empty(session.Observe(reverse ? leaf : root));
        OpenEvent final = (reverse ? root : leaf) with { Sequence = 2, Event = "file.delete" };
        Assert.Single(session.Observe(final));
        Assert.False(session.Partial);
    }

    [Fact]
    public void ParentPidAloneOrReusedGenerationCannotAuthorizeAnEdge()
    {
        OpenRuleSession session = Sequence("""
            {"event":"process.start","where":{"process":"demo.exe"}},
            {"event":"file.write","where":{"path|endsWith":".txt"},"relation":"child"}
            """);
        Assert.Empty(session.Observe(Start(0, 10, 101) with
        {
            ProcessExitTicks = DateTimeOffset.UnixEpoch.AddSeconds(1).UtcTicks,
        }));
        Assert.Empty(session.Observe(Start(2, 10, 102)));
        Assert.Empty(session.Observe(Start(3, 20, 103, 10, 101)));
        Assert.Empty(session.Observe(File(1, 4, 20, 103)));
        Assert.Empty(session.Observe(Start(4, 30, 104, 10)));
        Assert.Empty(session.Observe(File(2, 5, 30, 104)));
        Assert.True(session.Partial);
        Assert.Empty(session.Observe(Start(5, 40, 105, 10, 102)));
        Assert.Single(session.Observe(File(3, 6, 40, 105)));
    }

    [Fact]
    public void AFileVersionCanCrossActorsButAPathOrReusedFileIdCannot()
    {
        OpenRuleSession session = Sequence(WriteStep + "," + """
            {"event":"file.read","where":{"path|endsWith":".txt"},"relation":"anyProcess","sameArtifact":true}
            """);
        Assert.Empty(session.Observe(File(1, 0) with { ArtifactId = 99, ArtifactVersion = 2 }));
        OpenEvent read = File(2, 1, 20, 102) with { Event = "file.read" };
        Assert.Empty(session.Observe(read));
        Assert.True(session.Partial);
        Assert.Empty(session.Observe(read with { Sequence = 3, ArtifactId = 98, ArtifactVersion = 2 }));
        Assert.Empty(session.Observe(read with { Sequence = 4, ArtifactId = 99, ArtifactVersion = 3 }));
        Assert.Empty(session.Observe(read with
        {
            Sequence = 5, ProcessStartKey = 101, ArtifactId = 99, ArtifactVersion = 2,
        }));
        Assert.True(session.HasGap);
        Assert.Single(session.Observe(read with { Sequence = 6, ArtifactId = 99, ArtifactVersion = 2 }));
    }

    [Fact]
    public void WholeWindowAndExclusionsApplyToEachDistinctRecordInAnOverlappingSequence()
    {
        OpenRuleSession session = Sequence(WriteStep + "," + """
            {"event":"file.write","where":{"path|endsWith":".txt"},"except":{"process":"ignored.exe"}},
            {"event":"file.delete","where":{"path|endsWith":".txt"}}
            """);
        Assert.Empty(session.Observe(File(1, 0)));
        Assert.Empty(session.Observe(File(2, 1) with { Event = "file.delete" }));
        Assert.Empty(session.Observe(File(3, 2)));
        Assert.True(session.Partial);
        Assert.Empty(session.Observe(File(4, 3) with { Event = "file.delete" }));
        OpenEvent second = File(5, 4) with
        {
            Fields = new Dictionary<string, string> { ["path"] = "safe.txt", ["process"] = "example.exe" },
        };
        Assert.Empty(session.Observe(second));
        Assert.Empty(session.Observe(File(6, 5, key: 202) with { Event = "file.delete" }));
        Assert.Single(session.Observe(File(7, 12) with { Event = "file.delete" }));
        Assert.Empty(session.Observe(File(8, 13) with { Event = "file.delete" }));
    }

    [Fact]
    public void LateRecordsAndLossCannotBridgeStepsOrReplayAPriorStart()
    {
        OpenRuleSession session = Sequence("""
            {"event":"process.start","where":{"process":"demo.exe"}},
            {"event":"file.write","where":{"path|endsWith":".txt"}},
            {"event":"file.delete","where":{"path|endsWith":".txt"}}
            """);
        Assert.Empty(session.Observe(Start(0, 10, 101)));
        Assert.Empty(session.Observe(File(1, 5)));
        Assert.Empty(session.Observe(File(2, 4) with { Event = "file.delete" }));
        Assert.True(session.HasGap);
        session.Gap();
        Assert.Empty(session.Observe(Start(0, 10, 101)));
        Assert.Empty(session.Observe(File(3, 6)));
        Assert.Empty(session.Observe(File(4, 7) with { Event = "file.delete" }));
    }

    [Fact]
    public void EvictedHistoryIsReportedAndDoesNotSpliceTwoActors()
    {
        OpenRuleSession session = Sequence(WriteStep + "," + WriteStep);
        for (int i = 1; i <= 65; i++)
        {
            Assert.Empty(session.Observe(File(i, i == 1 ? 0 : 1, i, (ulong)i)));
        }
        Assert.True(session.HasGap);
        Assert.Empty(session.Observe(File(66, 2, 1, 1)));
        Assert.Single(session.Observe(File(67, 3, 65, 65)));
    }
}
