using System.Text;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookMatcherTests
{
    private const string CallRule = """
        {"id":"call","title":"File open requested","event":"api.call","where":{"api":"NtOpenFile"}}
        """;

    private const string SignalRule = """
        {"id":"signal","title":"Hook signal","event":"api.signal","where":{"api":"ReviewedSignal"}}
        """;

    private const string Mixed = """
        {"id":"mixed","title":"Open followed by write","withinSeconds":5,"sequence":[
            {"event":"api.call","where":{"operation":"file.open"}},
            {"event":"file.write","where":{"extension":"txt"}}]}
        """;

    [Fact]
    public void CallsUseNormalizedFieldsAndUnknownResultsCannotProveEitherOutcome()
    {
        OpenRuleSet source = Parse(CallRule + "," + """
            {"id":"returned","title":"Successful return","event":"api.call","where":{
                "all":[{"field":"api","op":"equals","value":"NtOpenFile"},
                    {"category":"File","operation":"file.open","trust":"app","outcome":"success"}]}},
            {"id":"negative","title":"Failure excluded","event":"api.call","where":{"not":{"outcome":"failure"}}}
            """);
        OpenRuleSet pack = OpenRuleSet.Parse(source.Export());
        Assert.True(pack.UsesApiEvents);
        Assert.Equal(3, pack.ConditionalInputCount);
        Assert.Equal(3, pack.CandidateCount("api.call"));
        Assert.True(pack.EvaluationCost("api.call") >= 7);
        OpenRuleSession session = pack.CreateSession();
        Assert.Equal("call", Assert.Single(session.Observe(Call(1))).Id);
        Assert.Equal("call", Assert.Single(session.Observe(Call(2, "unknown"))).Id);
        Assert.True(session.Partial);
        Assert.False(session.HasGap);
        Assert.Equal("call", Assert.Single(session.Observe(Call(3, "failure"))).Id);
        Assert.Equal(["call", "returned", "negative"], session.Observe(Call(4, "success")).Select(hit => hit.Id));
        Assert.Empty(session.Observe(Call(4, "success")));
        Assert.True(session.HasGap);
    }

    [Fact]
    public void DisabledHooksAndLegacyPacksKeepTheirOriginalCollectionRequirements()
    {
        OpenRuleSet legacy = Parse("""
            {"id":"old","title":"Write","event":"file.write","where":{"path|endsWith":".txt"}}
            """, 1);
        OpenRuleSet disabled = Parse("""
            {"id":"optional","title":"Optional","enabled":false,"event":"api.call","where":{"api":"NtOpenFile"}}
            """);
        OpenRuleSet.ValidateSelection([legacy, disabled]);
        Assert.False(disabled.UsesApiEvents);
        Assert.True(OpenRuleSet.ParseWithAllRules(disabled.Export()).UsesApiEvents);
        OpenRuleSession session = legacy.CreateSession();
        session.GapApi();
        Assert.Empty(session.Observe(Call(1)));
        Assert.Single(session.Observe(Write(2)));
        Assert.False(session.Partial);
        Assert.Throws<InvalidDataException>(() => Parse(CallRule, 1));
        Assert.Throws<InvalidDataException>(() => Parse(SignalRule, 1));
    }

    [Theory]
    [InlineData("api.call", "arguments")]
    [InlineData("api.signal", "process")]
    [InlineData("api.call", "path")]
    [InlineData("api.call", "trust|gt")]
    [InlineData("file.write", "outcome")]
    [InlineData("process.start", "category")]
    public void ImportRejectsRawOrMisplacedHookPredicates(string name, string field)
    {
        string rule = $$$"""
            {"id":"bad","title":"Invalid","event":"{{{name}}}","where":{"{{{field}}}":"1"}}
            """;
        Assert.Throws<InvalidDataException>(() => Parse(rule));
    }

    [Fact]
    public void InvalidHookRowsCannotSatisfyEvenAnUnrelatedPredicate()
    {
        OpenRuleSet rules = Parse(CallRule);
        OpenEvent call = Call(1);
        foreach (OpenEvent invalid in new[]
        {
            call with { ProcessId = 0 },
            call with { ProcessStartKey = 0 },
            call with { Sequence = 0 },
            call with { ArtifactId = 1, ArtifactVersion = 2 },
            With("category", new string('A', 97)),
            With("operation", @"C:\data\private.txt"),
            With("arguments", "private"),
            With("trust", "trusted"),
            With("outcome", "0x00000000"),
        })
        {
            OpenRuleSession session = rules.CreateSession();
            Assert.Empty(session.Observe(invalid));
            Assert.True(session.HasGap);
        }

        OpenEvent With(string field, string value) =>
            call with { Fields = new Dictionary<string, string>(call.Fields) { [field] = value } };
    }

    [Fact]
    public void HookAndKernelEventsRequireOneGenerationAndAnOrderedTimeWindow()
    {
        OpenRuleSet rules = Parse(Mixed + "," + """
            {"id":"reverse","title":"Write then open","event":"api.call","where":{"operation":"file.open"},
             "after":{"event":"file.write","where":{"extension":"txt"}},"withinSeconds":5}
            """);
        OpenRuleSession session = OpenRuleSet.Parse(rules.Export()).CreateSession();
        Assert.Empty(session.Observe(Call(1)));
        Assert.Empty(session.Observe(Write(2) with { ProcessStartKey = 8 }));
        Assert.Empty(session.Observe(Write(3) with { ProcessId = 12 }));
        Assert.Equal("mixed", Assert.Single(session.Observe(Write(4))).Id);
        Assert.Equal("reverse", Assert.Single(session.Observe(Call(5))).Id);
        Assert.Empty(session.Observe(Write(6) with { TimestampUtc = DateTimeOffset.UnixEpoch.AddSeconds(11) }));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Call(7)));
        Assert.True(session.HasGap);
    }

    [Fact]
    public void HookLossClearsOnlyDependentWindowsAndSequencesInTheSamePack()
    {
        OpenRuleSession session = Parse(Mixed + "," + """
            {"id":"lead","title":"Open then write","event":"file.write","where":{"extension":"txt"},
             "after":{"event":"api.call","where":{"category":"File"}},"withinSeconds":5},
            {"id":"count","title":"Two opens","event":"api.call","where":{"category":"File"},
             "count":2,"withinSeconds":5},
            {"id":"kernel","title":"Two writes","event":"file.write","where":{"extension":"txt"},
             "count":2,"withinSeconds":5},
            {"id":"pair","title":"Write pair","sequence":[{"event":"file.write","where":{"extension":"txt"}},
             {"event":"file.write","where":{"extension":"txt"}}],"withinSeconds":5}
            """).CreateSession();
        Assert.Empty(session.Observe(Write(1)));
        Assert.Empty(session.Observe(Call(2)));
        session.GapApi();
        Assert.True(session.HasGap);
        Assert.Equal(["kernel", "pair"], session.Observe(Write(3)).Select(hit => hit.Id));
        Assert.Empty(session.Observe(Call(4)));
        Assert.Equal(["mixed", "lead", "pair"], session.Observe(Write(5)).Select(hit => hit.Id));
        Assert.Equal("count", Assert.Single(session.Observe(Call(6))).Id);
        session.Gap();
        Assert.Empty(session.Observe(Write(7)));
    }

    [Fact]
    public void SignalIdsCannotConsumeOperationNumbersOrReopenAfterLoss()
    {
        OpenRuleSession session = Parse(Mixed + "," + SignalRule).CreateSession();
        var signal = new OpenEvent("api.signal", 1, DateTimeOffset.UnixEpoch, 11, 7,
            new Dictionary<string, string> { ["api"] = "ReviewedSignal", ["category"] = "File" });
        Assert.Equal("signal", Assert.Single(session.ObserveSignal(signal)).Id);
        Assert.Empty(session.Observe(Call(1)));
        Assert.Single(session.Observe(signal with { Sequence = 75 }));
        Assert.False(session.Partial);
        Assert.Empty(session.ObserveSignal(signal with { Sequence = 75 }));
        Assert.True(session.HasGap);
        Assert.Equal("mixed", Assert.Single(session.Observe(Write(2))).Id);
        session.Gap();
        Assert.Empty(session.ObserveSignal(signal));
        Assert.Empty(session.ObserveSignal(signal with { Sequence = 76, ProcessStartKey = 0 }));
        Assert.Single(session.ObserveSignal(signal with { Sequence = 77 }));
    }

    [Theory]
    [InlineData("\"event\":\"api.signal\",\"where\":{\"category\":\"File\"},\"count\":2")]
    [InlineData("\"event\":\"api.call\",\"where\":{\"category\":\"File\"},\"after\":{\"event\":\"api.signal\",\"where\":{\"api\":\"X\"}}")]
    [InlineData("\"sequence\":[{\"event\":\"api.signal\",\"where\":{\"api\":\"X\"}},{\"event\":\"api.call\",\"where\":{\"api\":\"X\"}}]")]
    public void SignalsCannotParticipateInOperationCorrelations(string body)
    {
        string rule = $$"""
            {"id":"bad","title":"Invalid","withinSeconds":5,{{body}}}
            """;
        Assert.Throws<InvalidDataException>(() => Parse(rule));
    }

    private static OpenRuleSet Parse(string rules, int version = 2) =>
        OpenRuleSet.Parse(Encoding.UTF8.GetBytes($$"""{"version":{{version}},"rules":[{{rules}}]}"""));

    private static OpenEvent Call(int sequence, string? outcome = null)
    {
        var fields = new Dictionary<string, string>
        {
            ["api"] = "NtOpenFile", ["category"] = "File", ["operation"] = "file.open", ["trust"] = "app",
        };
        if (outcome is not null)
        {
            fields.Add("outcome", outcome);
        }
        return new("api.call", sequence, DateTimeOffset.UnixEpoch.AddSeconds(sequence), 11, 7, fields);
    }

    private static OpenEvent Write(int sequence) =>
        new("file.write", sequence, DateTimeOffset.UnixEpoch.AddSeconds(sequence), 11, 7,
            new Dictionary<string, string> { ["path"] = @"C:\example\report.txt" });
}
