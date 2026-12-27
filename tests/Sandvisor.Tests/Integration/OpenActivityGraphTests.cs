using System.Text;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenActivityGraphTests
{
    private const string Reports = """
        {"identity":"version","actions":[
          {"event":"file.write","actor":0,"artifact":0,"where":{"fileName":"one.txt"}},
          {"event":"file.write","actor":0,"artifact":1,"where":{"fileName":"two.txt"}},
          {"event":"file.read","actor":1,"artifact":0,"where":{"process":"Viewer.exe"},"after":[0]},
          {"event":"file.read","actor":1,"artifact":1,"where":{"process":"Viewer.exe"},"after":[1,2]}
        ],"edges":[{"parent":0,"child":1,"relation":"child"}]}
        """;

    private const string Launch = """
        {"identity":"path","actions":[
          {"event":"file.create","actor":0,"artifact":0,"where":{"extension":"exe"}},
          {"event":"process.start","actor":1,"artifact":0,"where":{"process":"Viewer.exe"},
           "except":{"commandLine|contains":"preview"},"after":[0]}
        ],"edges":[{"parent":0,"child":1,"relation":"child"}]}
        """;

    private const string Pair = """
        {"identity":"version","actions":[
          {"event":"file.write","actor":0,"artifact":0,"where":{"extension":"txt"}},
          {"event":"file.read","actor":0,"artifact":0,"where":{"extension":"txt"},"after":[0]}
        ]}
        """;

    private static OpenRuleSet Rule(string graph, string severity = "info", int seconds = 120) =>
        OpenRuleSet.Parse(Encoding.UTF8.GetBytes(FormattableString.Invariant($$$"""
            {"version":2,"rules":[{"id":"test","title":"Activity","withinSeconds":{{{seconds}}},
              "severity":"{{{severity}}}","activityGraph":{{{graph}}}}]}
            """)));

    private static OpenEvent Operation(string name, int sequence, ulong id, ulong version = 1,
        string leaf = "one.txt", int pid = 10, string? size = "24")
    {
        var fields = new Dictionary<string, string>
        {
            ["path"] = @"C:\Demo\" + leaf,
            ["process"] = pid == 10 ? "Writer.exe" : "Viewer.exe",
        };
        if (name == "file.rename")
        {
            fields["oldPath"] = @"C:\Demo\other.tmp";
        }
        if (size is not null)
        {
            fields["sizeBytes"] = size;
        }
        return new(name, sequence, DateTimeOffset.UnixEpoch.AddSeconds(sequence), pid, (ulong)pid + 100, fields)
        {
            ArtifactId = id,
            ArtifactVersion = version,
        };
    }

    private static OpenEvent Start(int pid, int second, string? command = "open")
    {
        var fields = new Dictionary<string, string>
        {
            ["process"] = pid == 10 ? "Writer.exe" : "Viewer.exe",
            ["imagePath"] = pid == 10 ? @"C:\Demo\Writer.exe" : @"C:\Demo\Viewer.exe",
        };
        if (command is not null)
        {
            fields["commandLine"] = command;
        }
        return new("process.start", 0, DateTimeOffset.UnixEpoch.AddSeconds(second), pid, (ulong)pid + 100, fields)
        {
            ParentProcessId = pid == 10 ? 0 : 10,
            ParentProcessStartKey = pid == 10 ? 0UL : 110UL,
        };
    }

    [Fact]
    public void IndependentWritesCanArriveInReverseOrderAndProofFollowsDeclarationOrder()
    {
        var session = OpenRuleSet.Parse(Rule(Reports).Export()).CreateSession();
        Assert.Empty(session.Observe(Start(10, 0)));
        Assert.Empty(session.Observe(Operation("file.write", 1, 12, leaf: "two.txt")));
        Assert.Empty(session.Observe(Operation("file.write", 2, 11)));
        Assert.Empty(session.Observe(Start(20, 3)));
        Assert.Empty(session.Observe(Operation("file.read", 3, 11, pid: 20)));
        OpenHit hit = Assert.Single(session.Observe(Operation("file.read", 4, 12, leaf: "two.txt", pid: 20)));
        Assert.Equal("version", hit.ArtifactBinding);
        Assert.Equal<ulong>([110, 110, 120, 120], hit.ActivityProcessStartKeys!);
        Assert.Equal<long>([2, 1, 3, 4], hit.ActivitySequences!);
        Assert.Equal(20, hit.ProcessId);
        Assert.False(session.Partial);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void TwoArtifactSlotsCannotUseOneFileEvenAtDifferentRevisions(int revision)
    {
        var session = Rule(Reports).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.write", 1, 11, (ulong)revision, "two.txt"));
        session.Observe(Operation("file.write", 2, 11));
        session.Observe(Start(20, 3));
        session.Observe(Operation("file.read", 3, 11, pid: 20));
        Assert.Empty(session.Observe(Operation("file.read", 4, 11, (ulong)revision, "two.txt", 20)));
    }

    [Fact]
    public void ExcludedAndUnknownLaunchesStayQuietAndRepeatedSnapshotsCannotRefire()
    {
        var session = OpenRuleSet.Parse(Rule(Launch).Export()).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 0, 0, "Viewer.exe", size: null));
        Assert.Empty(session.Observe(Start(20, 2, "preview")));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Start(21, 3, null)));
        Assert.True(session.Partial);
        OpenEvent start = Start(22, 4);
        var hit = Assert.Single(session.Observe(start));
        Assert.Equal("path", hit.ArtifactBinding);
        Assert.Equal<long>([1, 0], hit.ActivitySequences!);
        Assert.Empty(session.Observe(start));
    }

    [Theory]
    [InlineData("file.create")]
    [InlineData("file.write")]
    [InlineData("file.delete")]
    [InlineData("file.rename")]
    public void InterveningMutationWithdrawsOnlyTheAffectedWriter(string operation)
    {
        var session = Rule(Launch).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 0, 0, "Viewer.exe"));
        // This actor is not the parent of either child. Its operation still
        // changes which output might have supplied the next launch.
        session.Observe(Operation(operation, 2, 0, 0, "VIEWER.EXE", pid: 40));
        Assert.Empty(session.Observe(Start(20, 3)));
        Assert.True(session.Partial);

        session.Observe(Operation("file.create", 4, 0, 0, "Viewer.exe"));
        session.Observe(Operation("file.write", 5, 0, 0, "Viewer.exe"));
        session.Observe(Operation(operation, 6, 0, 0, "Other.exe", pid: 40));
        var hit = Assert.Single(session.Observe(Start(21, 7)));
        Assert.Equal<long>([4, 0], hit.ActivitySequences!);
        Assert.Equal("path", hit.ArtifactBinding);
    }

    [Theory]
    [InlineData(@"\\?\C:\Demo\Viewer.exe")]
    [InlineData(@"\??\C:\Demo\Viewer.exe")]
    [InlineData("C:\\Demo\\bad\tpath")]
    [InlineData(@"\Device\Unresolved\Viewer.exe")]
    public void AlternateOrUnresolvedMutationCannotLeaveAnEarlierWriterInControl(string path)
    {
        var session = Rule(Launch).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 0, 0, "Viewer.exe"));
        session.Observe(Operation("file.delete", 2, 0, 0, pid: 40) with
        {
            Fields = new Dictionary<string, string> { ["path"] = path },
        });
        Assert.Empty(session.Observe(Start(20, 3)));
        Assert.True(session.Partial);
    }

    [Fact]
    public void PrefixedWritesAndNormalLaunchesBindToTheSameGuestPath()
    {
        var session = Rule(Launch).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 0, 0) with
        {
            Fields = new Dictionary<string, string> { ["path"] = @"\\?\C:\Demo\Viewer.exe" },
        });
        Assert.Single(session.Observe(Start(20, 2)));
    }

    [Fact]
    public void RenameAwayInvalidatesAPathButDoesNotInvalidateVerifiedRevisionEvidence()
    {
        var session = Rule(Launch).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 0, 0, "Viewer.exe"));
        var move = Operation("file.rename", 2, 0, 0) with
        {
            Fields = new Dictionary<string, string>
            {
                ["oldPath"] = @"C:\Demo\Viewer.exe",
                ["path"] = @"C:\Demo\Viewer.old",
            },
        };
        session.Observe(move);
        Assert.Empty(session.Observe(Start(20, 3)));

        var version = Rule(Pair).CreateSession();
        version.Observe(Operation("file.write", 1, 9, leaf: "Viewer.txt"));
        version.Observe(move with
        {
            ArtifactId = 9,
            ArtifactVersion = 1,
            Fields = new Dictionary<string, string>
            {
                ["oldPath"] = @"C:\Demo\Viewer.txt",
                ["path"] = @"C:\Demo\renamed.txt",
            },
        });
        var hit = Assert.Single(version.Observe(Operation("file.read", 3, 9, leaf: "renamed.txt")));
        Assert.Equal("version", hit.ArtifactBinding);
    }

    [Fact]
    public void PathModeRejectsContradictoryVersionEvidence()
    {
        var session = Rule(Launch).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 9, 1, "Viewer.exe"));
        Assert.Empty(session.Observe(Start(20, 2) with { ArtifactId = 9, ArtifactVersion = 2 }));
        Assert.Empty(session.Observe(Start(21, 3) with { ArtifactId = 10, ArtifactVersion = 1 }));
    }

    [Fact]
    public void WrongRevisionDifferentIdentityAndMissingVersionDoNotFallBackToPath()
    {
        var session = Rule(Pair).CreateSession();
        session.Observe(Operation("file.write", 1, 11));
        Assert.Empty(session.Observe(Operation("file.read", 2, 11, 2)));
        Assert.Empty(session.Observe(Operation("file.read", 3, 12)));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Operation("file.read", 4, 0, 0)));
        Assert.True(session.Partial);
        Assert.Single(session.Observe(Operation("file.read", 5, 11, leaf: "renamed.txt")));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("0")]
    [InlineData("invalid")]
    public void MissingMeasuredBytesCannotServeAsAWrite(string? size)
    {
        var session = Rule(Pair).CreateSession();
        session.Observe(Operation("file.write", 1, 11, size: size));
        Assert.Empty(session.Observe(Operation("file.read", 2, 11)));
        Assert.True(session.Partial);
    }

    [Fact]
    public void StrictOrderingRejectsTiesAndIncludesTheWindowBoundary()
    {
        var session = Rule(Pair, seconds: 3).CreateSession();
        var write = Operation("file.write", 1, 11);
        session.Observe(write);
        Assert.Empty(session.Observe(Operation("file.read", 2, 11) with { TimestampUtc = write.TimestampUtc }));
        Assert.Single(session.Observe(Operation("file.read", 4, 11)));
        Assert.Empty(session.Observe(Operation("file.read", 5, 11)));
    }

    [Fact]
    public void ShortLivedChildCanStartAndExitInOneTick()
    {
        var session = Rule(Launch).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 0, 0, "Viewer.exe"));
        var child = Start(20, 2);
        Assert.Single(session.Observe(child with { ProcessExitTicks = child.TimestampUtc.UtcTicks }));
        Assert.False(session.Partial);
    }

    [Fact]
    public void LateParentDoesNotRetroactivelyRefireATerminalStart()
    {
        var session = Rule(Launch).CreateSession();
        session.Observe(Start(10, 0));
        session.Observe(Operation("file.create", 1, 0, 0, "Viewer.exe"));
        Assert.Empty(session.Observe(Start(20, 2) with { ParentProcessStartKey = 0 }));
        Assert.Empty(session.Observe(Start(20, 2)));
        Assert.True(session.HasGap);
    }

    [Fact]
    public void SearchPrefersTheLatestEligibleReportAndDiscardsExpiredRows()
    {
        var session = Rule(Pair, seconds: 2).CreateSession();
        for (int i = 1; i <= 120; i++)
        {
            session.Observe(Operation("file.write", i, 11));
        }
        var hit = Assert.Single(session.Observe(Operation("file.read", 121, 11)));
        Assert.Equal<long>([120, 121], hit.ActivitySequences!);
        Assert.Equal(1, session.LastSearchSteps);
        Assert.False(session.Partial);
    }

    [Fact]
    public void LateLifetimeEvidenceDisqualifiesACandidateAfterProcessExit()
    {
        var session = Rule(Reports).CreateSession();
        session.Observe(Operation("file.write", 1, 11));
        session.Observe(Operation("file.write", 2, 12, leaf: "two.txt"));
        session.Observe(Start(10, 0) with { ProcessExitTicks = DateTimeOffset.UnixEpoch.AddMilliseconds(1500).UtcTicks });
        session.Observe(Start(20, 1));
        session.Observe(Operation("file.read", 3, 11, pid: 20));
        Assert.Empty(session.Observe(Operation("file.read", 4, 12, leaf: "two.txt", pid: 20)));
        Assert.True(session.HasGap);
    }

    [Fact]
    public void ExplicitLossClearsPendingJoinsButSubsequentPairsStillMatch()
    {
        var session = Rule(Pair).CreateSession();
        session.Observe(Operation("file.write", 1, 11));
        session.Gap();
        Assert.Empty(session.Observe(Operation("file.read", 2, 11)));
        session.Observe(Operation("file.write", 3, 11));
        Assert.Single(session.Observe(Operation("file.read", 4, 11)));
        Assert.True(session.HasGap);
    }

    [Fact]
    public void EvictingALiveCandidateMarksLossAndRetainsTheMostRecentRows()
    {
        var session = Rule(Pair).CreateSession();
        for (int i = 1; i <= 64; i++)
        {
            session.Observe(Operation("file.write", i, (ulong)i));
        }
        Assert.False(session.Partial);
        session.Observe(Operation("file.write", 65, 65));
        Assert.True(session.HasGap);
        Assert.Empty(session.Observe(Operation("file.read", 66, 1)));
        Assert.Single(session.Observe(Operation("file.read", 67, 65)));
    }

    [Fact]
    public void AmbiguousBranchesStopAtTheSearchBudgetAndReportPartialCoverage()
    {
        const string many = """
            {"identity":"version","actions":[
              {"event":"file.write","actor":0,"artifact":0,"where":{"extension":"txt"}},
              {"event":"file.write","actor":0,"artifact":1,"where":{"extension":"txt"}},
              {"event":"file.write","actor":0,"artifact":2,"where":{"extension":"txt"}},
              {"event":"file.read","actor":0,"artifact":0,"where":{"extension":"txt"},"after":[0,1,2]}
            ]}
            """;
        var session = Rule(many).CreateSession();
        for (int i = 1; i <= 64; i++)
        {
            session.Observe(Operation("file.write", i, (ulong)i));
        }
        Assert.False(session.Partial);
        // Every sibling pair can fit, but none can supply the terminal file.
        Assert.Empty(session.Observe(Operation("file.read", 65, 100)));
        Assert.Equal(100_000, session.LastSearchSteps);
        Assert.True(session.HasGap);
    }

    [Theory]
    [InlineData("\"version\"", "\"name\"")]
    [InlineData("\"after\":[0]", "\"after\":[1]")]
    [InlineData("\"after\":[0]", "\"after\":[0,0]")]
    [InlineData(",\"after\":[0]", "")]
    [InlineData("\"actor\":0", "\"actor\":8")]
    [InlineData("\"artifact\":0", "\"artifact\":2")]
    [InlineData("\"file.read\",\"actor\":0,\"artifact\":0", "\"file.read\",\"actor\":1,\"artifact\":1")]
    [InlineData("\"file.read\"", "\"registry.set\"")]
    public void RejectsInvalidIdentityDependenciesSlotsAndDisconnectedActors(string oldText, string replacement)
    {
        string changed = Pair.Replace(oldText, replacement, StringComparison.Ordinal);
        Assert.NotEqual(Pair, changed);
        Assert.Throws<InvalidDataException>(() => Rule(changed));
    }

    [Fact]
    public void RejectsMaliciousPathOnlyClaimsAndUnboundedWindows()
    {
        Assert.Throws<InvalidDataException>(() => Rule(Launch, "malicious"));
        Assert.Throws<InvalidDataException>(() => Rule(Pair, seconds: 0));
    }
}
