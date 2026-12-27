using System.Text;
using System.Text.Json;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenExpressionTests
{
    [Fact]
    public void NestedExpressionsAndNamedExceptionsPreserveTheirMeaningAcrossExport()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"lists":{"trusted":["builder.exe","index.exe"],"suffixes":[".cfg",".dat"]},"rules":[
              {"id":"write","title":"Demo output","event":"file.write",
               "where":{"all":[{"field":"path","op":"endsWith","list":"suffixes"},
                               {"any":[{"path|glob":"C:\\Reports\\report-??.cfg"},
                                       {"path|regex":"\\\\Run-[0-9]{2}\\.dat$"}]},
                               {"not":{"path|contains":"sample"}}]},
               "except":{"field":"process","op":"equals","list":"trusted"}}]}
            """);
        byte[] encoded = pack.Export();
        using JsonDocument doc = JsonDocument.Parse(encoded);
        JsonElement rule = doc.RootElement.GetProperty("rules")[0];
        Assert.Equal("trusted", rule.GetProperty("except").GetProperty("list").GetString());
        OpenRuleSet imported = OpenRuleSet.Parse(encoded);
        Assert.Equal(encoded, imported.Export());
        foreach (OpenRuleSet set in new[] { pack, imported })
        {
            OpenRuleSession session = set.CreateSession();
            Assert.Single(session.Observe(Write(1, @"C:\reports\report-12.cfg")));
            Assert.Single(session.Observe(Write(2, @"D:\Run-23.DAT")));
            Assert.Empty(session.Observe(Write(3, @"C:\reports\report-12.cfg", "BUILDER.EXE")));
            Assert.Empty(session.Observe(Write(4, @"C:\sample\Run-23.dat")));
            Assert.Empty(session.Observe(Write(5, @"C:\reports\report-123.cfg")));
            Assert.Empty(session.Observe(Write(6, @"C:\reports\report-12Xcfg")));
            Assert.False(session.Partial);
            Assert.Empty(session.Observe(Write(7, @"D:\Run-23.dat", null)));
            Assert.True(session.Partial);
        }
    }

    [Fact]
    public void ADefinitiveAlternativeCanSucceedButNegatingMissingEvidenceCannot()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[
              {"id":"any","title":"Known alternative","event":"file.write",
               "where":{"any":[{"process":"editor.exe"},{"path|contains":"report"}]}},
              {"id":"not","title":"Unresolved exception","event":"file.write",
               "where":{"not":{"any":[{"process":"scanner.exe"},{"path|contains":"backup"}]}}}]}
            """);
        OpenRuleSession session = pack.CreateSession();
        Assert.Equal("any", Assert.Single(session.Observe(Write(1, @"C:\report.txt", null))).Id);
        Assert.True(session.Partial);
        session = pack.CreateSession();
        Assert.Equal(["any", "not"], session.Observe(Write(1, @"C:\report.txt")).Select(hit => hit.Id));
        Assert.False(session.Partial);
    }

    [Fact]
    public void ExplicitCaseOverridesRespectObservedObjectDefaults()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[
             {"id":"default","title":"Case by default","event":"object.observed","where":{"name":"Marker"}},
             {"id":"fold","title":"Ignore case","event":"object.observed",
              "where":{"field":"name","op":"equals","value":"Marker","caseSensitive":false}},
             {"id":"exact","title":"Exact case","event":"object.observed",
              "where":{"all":[{"field":"name","op":"glob","value":"Mark*","caseSensitive":true},
                              {"field":"name","op":"regex","value":"er$","caseSensitive":true},
                              {"field":"name","op":"startsWith","value":"Mar","caseSensitive":true}]}}]}
            """);
        OpenRuleSession session = OpenRuleSet.Parse(pack.Export()).CreateSession();
        Assert.Equal("fold", Assert.Single(session.Observe(Observed(1, "MARKER"))).Id);
        Assert.Equal("fold", Assert.Single(session.Observe(Observed(2, "MARKer"))).Id);
        Assert.Equal("fold", Assert.Single(session.Observe(Observed(3, "MarkER"))).Id);
        Assert.Equal(["default", "fold", "exact"], session.Observe(Observed(4, "Marker")).Select(hit => hit.Id));

        static OpenEvent Observed(long sequence, string name) =>
            Event("object.observed", sequence, new() { ["kind"] = "mutex", ["name"] = name });
    }

    [Fact]
    public void NumericComparisonsCannotTurnInvalidEvidenceIntoAnOutOfRangeValue()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[
              {"id":"port","title":"Local port range","event":"network.observe",
               "where":{"all":[{"port|gte":"900"},{"not":{"port|gt":"1100"}}]}}]}
            """);
        OpenRuleSession session = pack.CreateSession();
        Assert.Single(session.Observe(Port(1, "1000")));
        Assert.Single(session.Observe(Port(2, "1100")));
        Assert.Empty(session.Observe(Port(3, "80")));
        Assert.Empty(session.Observe(Port(4, "1101")));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Port(5, "unknown")));
        Assert.True(session.Partial);

        static OpenEvent Port(long sequence, string port) => Event("network.observe", sequence, new() { ["port"] = port });
    }

    [Fact]
    public void CommandOperatorsRequireCompleteTokenBoundaries()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[
              {"id":"flag","title":"Requested report","event":"process.start",
               "where":{"process":"report.exe","commandLine|commandSwitch":"export","commandLine|commandTerm":"plain-text"}}]}
            """);
        Assert.Single(pack.CreateSession().Observe(Start("report.exe /EXPORT:out plain-text")));
        Assert.Single(pack.CreateSession().Observe(Start("report.exe -export plain-text")));
        OpenRuleSession miss = pack.CreateSession();
        Assert.Empty(miss.Observe(Start("report.exe /exported plain-text")));
        Assert.False(miss.Partial);
        Assert.Empty(pack.CreateSession().Observe(Start("report.exe --export plain-text")));
        Assert.Empty(pack.CreateSession().Observe(Start("report.exe -export plain-text-v2")));
        OpenRuleSession missing = pack.CreateSession();
        Assert.Empty(missing.Observe(Event("process.start", 0, new() { ["process"] = "report.exe" })));
        Assert.True(missing.Partial);
        Assert.Throws<InvalidDataException>(() => Parse("""
            {"version":2,"rules":[{"id":"negated","title":"Unsupported","event":"process.start",
              "where":{"not":{"any":[{"commandLine|commandTerm":"demo"},{"process":"app.exe"}]}}}]}
            """));
        Assert.Throws<InvalidDataException>(() => Parse("""
            {"version":2,"rules":[{"id":"excluded","title":"Unsupported","event":"process.start",
              "where":{"process":"app.exe"},"except":{"all":[{"commandLine|commandSwitch":"demo"}]}}]}
            """));

        static OpenEvent Start(string command) =>
            Event("process.start", 0, new() { ["process"] = "report.exe", ["commandLine"] = command });
    }

    [Fact]
    public void OnlyCorroboratedExecutableTokensCanProvideArgumentsEvenUnderNegation()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[
             {"id":"report","title":"Report","event":"process.start",
              "where":{"arguments":"--report \"draft one\""}},
             {"id":"other","title":"Other arguments","event":"process.start",
              "where":{"not":{"arguments":"--report \"draft one\""}}}]}
            """);
        pack = OpenRuleSet.Parse(pack.Export());
        Assert.Equal("report", Match("\"C:\\Demo Apps\\editor.exe\"\t  --report \"draft one\""));
        Assert.Equal("report", Match("EDITOR.EXE --report \"draft one\""));
        Assert.Equal("report", Match("editor --report \"draft one\""));
        Assert.Equal("other", Match("editor.exe --preview"));
        Assert.Null(Match("unrelated.exe --preview"));
        Assert.Null(Match("\"editor.exe\"--preview"));
        Assert.Null(Match("\"editor.exe --preview"));
        Assert.Equal("other", Match("editor.exe"));
        Assert.Equal("other", Match("\"editor.exe\""));
        Assert.Equal("other", Match("editor.exe   "));
        Assert.Equal("report", Match("  C:\\Demo Apps\\editor.exe --report \"draft one\""));
        Assert.Null(Match(@"C:\Demo Apps\editor.exe.bak --report"));
        Assert.Null(Match("  "));
        Assert.Null(Match("editor.exe --preview", includeImage: false));

        string? Match(string command, bool includeImage = true)
        {
            var fields = new Dictionary<string, string> { ["commandLine"] = command };
            if (includeImage)
            {
                fields.Add("imagePath", @"C:\Demo Apps\editor.exe");
                fields.Add("process", "editor.exe");
            }
            OpenRuleSession session = pack.CreateSession();
            IReadOnlyList<OpenHit> hits = session.Observe(Event("process.start", 0, fields));
            if (session.Partial)
            {
                Assert.Empty(hits);
                return null;
            }
            return Assert.Single(hits).Id;
        }
    }

    [Theory]
    [InlineData(@"D:\note.txt:review")]
    [InlineData(@"D:/note.txt:review")]
    [InlineData(@"\\server\share\note.txt:review")]
    [InlineData(@"\\?\UNC\server\share\note.txt:review")]
    public void WindowsRootsAndStreamsAreIndependentOfTheReplayHost(string path)
    {
        var session = Parse("""
            {"version":2,"rules":[{"id":"file","title":"Note","event":"file.write",
             "where":{"directory":["D:\\","\\\\server\\share\\","\\\\?\\UNC\\server\\share\\"],
                      "fileName":"note.txt","stream":"review"}}]}
            """).CreateSession();
        Assert.Single(session.Observe(Write(1, path)));
        Assert.False(session.Partial);
    }

    [Theory]
    [InlineData(@"/reports/note.txt")]
    [InlineData(@"D:note.txt")]
    [InlineData(@"\\server\note.txt")]
    [InlineData(@"\\?\UNC\server\note.txt")]
    public void RelativePathsAndShareRootsDoNotSupplyFileNames(string path)
    {
        var session = Parse("""
            {"version":2,"rules":[{"id":"file","title":"Note","event":"file.write",
             "where":{"fileName":"note.txt"}}]}
            """).CreateSession();
        Assert.Empty(session.Observe(Write(1, path)));
        Assert.True(session.Partial);
    }

    [Fact]
    public void RenameUsesIndependentSourceAndDestinationNamesAndStreams()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[{"id":"rename","title":"Rename","event":"file.rename",
              "where":{"oldDirectory":"C:\\In\\","oldFileName":"a.b.txt","oldStem":"a.b",
                       "oldNameLength|lt":"4","oldExtension":"txt","oldStream":"before",
                       "directory":"C:\\Out\\","fileName":"output.dat","stem":"output",
                       "nameLength|gte":"6","extension":"dat","stream":"after"}}]}
            """);
        OpenRuleSession session = OpenRuleSet.Parse(pack.Export()).CreateSession();
        const string Old = @"C:\In\a.b.txt:before:$DATA";
        const string New = @"C:\Out\output.dat:after:$DATA";
        Assert.Single(session.Observe(Rename(1, Old, New)));
        Assert.Empty(session.Observe(Rename(2, New, Old)));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Rename(3, "a.b.txt:before", New)));
        Assert.True(session.Partial);

        static OpenEvent Rename(long number, string source, string target) =>
            Event("file.rename", number, new() { ["oldPath"] = source, ["path"] = target });
    }

    [Fact]
    public void ProcessAndScriptFieldsUseTheOriginalInputsAndRejectSuppliedDerivedValues()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[
             {"id":"image","title":"App","event":"process.start",
              "where":{"fileName":"editor.exe","stem":"editor","commandLength|gte":"10"}},
             {"id":"script","title":"Script","event":"script.observe",
              "where":{"extension":"txt","commandLength|lt":"5"}},
             {"id":"library","title":"Module","event":"module.load",
              "where":{"extension":"dll","directory":"C:\\demo\\"}}]}
            """);
        OpenRuleSession session = pack.CreateSession();
        Assert.Single(session.Observe(Event("process.start", 0, new()
        {
            ["process"] = "editor.exe", ["commandLine"] = "editor.exe",
        })));
        Assert.Single(session.Observe(Event("script.observe", 1, new()
        {
            ["path"] = @"C:\demo\input.txt", ["commandLine"] = "run",
        })));
        Assert.Single(session.Observe(Event("module.load", 2, new() { ["path"] = @"C:\demo\lib.dll" })));
        Assert.False(session.Partial);
        Assert.Empty(session.Observe(Event("module.load", 3, new()
        {
            ["path"] = @"C:\demo\lib.txt", ["extension"] = "dll",
        })));
        Assert.True(session.HasGap);
        Assert.Empty(pack.CreateSession().Observe(Event("process.start", 0, new()
        {
            ["process"] = "editor.exe", ["imagePath"] = @"C:\other.exe", ["commandLine"] = "editor.exe",
        })));
    }

    [Fact]
    public void DistinctCountsUseTheSameDerivedFieldsAsOrdinaryPredicates()
    {
        OpenRuleSession session = Parse("""
            {"version":2,"rules":[{"id":"kinds","title":"Two output types","event":"file.write",
              "where":{"stem|startsWith":"demo"},"count":2,"withinSeconds":10,"distinctBy":"extension"}]}
            """).CreateSession();
        Assert.Empty(session.Observe(Write(1, @"C:\demo.txt")));
        Assert.Empty(session.Observe(Write(2, @"C:\demo2.TXT")));
        Assert.Single(session.Observe(Write(3, @"C:\demo.csv")));
        Assert.False(session.Partial);
    }

    [Fact]
    public void OnlyEventLogHintsEnableAdditionalLogCapture()
    {
        Assert.False(ReadRule(2, """{"path|glob":"*.txt"}""").UsesDirectLogAccess);
        Assert.False(ReadRule(2, """{"path|regex":"report.*"}""").UsesDirectLogAccess);
        Assert.True(ReadRule(2, """{"path|regex":"\\.evtx$"}""").UsesDirectLogAccess);
        Assert.True(ReadRule(2, """{"path|glob":"*\\winevt\\Logs\\*"}""").UsesDirectLogAccess);
        Assert.True(ReadRule(2, """{"extension":"EVTX"}""").UsesDirectLogAccess);
        Assert.False(ReadRule(1, """{"path|contains":"\\winevt\\Logs\\"}""").UsesDirectLogAccess);
        Assert.True(ReadRule(1, """{"path|endsWith":".evtx"}""").UsesDirectLogAccess);

        static OpenRuleSet ReadRule(int version, string expression) =>
            Parse("{\"version\":" + version + ",\"rules\":[" +
                """{"id":"read","title":"Read","event":"file.read","where":""" + expression + "}]}");
    }

    [Fact]
    public void ParenthesesInsideCharacterClassesAreLiteralsAndOrdinaryCountsRemainSupported()
    {
        OpenRuleSet pack = Parse("""
            {"version":2,"rules":[{"id":"pattern","title":"Report","event":"file.write",
              "where":{"path|regex":"report[(?](?:ab){2}[0-9]{1,3}\\.txt$"}}]}
            """);
        Assert.Single(pack.CreateSession().Observe(Write(1, @"C:\report(abab42.txt")));
    }

    [Fact]
    public void InvalidOrUnsupportedSemanticsRejectTheEntirePackWithoutEchoingValues()
    {
        string nested = """{"path":"sensitive"}""";
        for (int i = 0; i < 8; i++)
        {
            nested = """{"not":""" + nested + "}";
        }
        foreach (string expression in new[]
        {
            nested,
            """{"not":{"path":"sensitive"},"path":"x"}""",
            """{"all":[],"any":[{"path":"sensitive"}]}""",
            """{"path":"sensitive","path|equals":"x"}""",
            """{"path|regex":"sensitive["}""",
            """{"path|regex":"(?i)sensitive"}""",
            """{"path|regex":"(sensitive)\\1"}""",
            """{"path|commandSwitch":"sensitive"}""",
            """{"path|regex":"x{0,257}"}""",
            """{"path|regex":"x{2147483647}"}""",
            """{"path|regex":"(?:x{2}){3}"}""",
            """{"path|regex":"((?:x{2})y){1,3}"}""",
            """{"path|lt":"10"}""",
            """{"sizeBytes|lt":"18446744073709551616"}""",
            """{"sizeBytes|lte":["1","2"]}""",
            """{"field":"path","op":"contains","list":"sensitive"}""",
            """{"field":"path","op":"equals","value":"sensitive","list":"a"}""",
            """{"field":"path","op":"equals","value":"sensitive","caseSensitive":"false"}""",
            """{"field":"path","op":"equals","value":"sensitive","future":true}""",
            """{"field":"sizeBytes","op":"gt","value":"1","caseSensitive":false}""",
        })
        {
            InvalidDataException error = Assert.Throws<InvalidDataException>(() => Parse("""
                {"version":2,"rules":[{"id":"bad","title":"Invalid","event":"file.write","where":
                """ + expression + "}]}"));
            Assert.DoesNotContain("sensitive", error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void RepeatedPatternListReferencesCannotExceedThePackBudget()
    {
        string members = string.Join(',', Enumerable.Range(1, 16).Select(i => $"\"file-{i}\""));
        string leaves = string.Join(',', Enumerable.Repeat("""{"field":"path","op":"glob","list":"patterns"}""", 5));
        string text = "{\"version\":2,\"lists\":{\"patterns\":[" + members + "]},\"rules\":[" +
            """{"id":"limit","title":"Patterns","event":"file.write","where":{"any":[""" + leaves + "]}}]}";
        Assert.Throws<InvalidDataException>(() => Parse(text));
    }

    [Theory]
    [InlineData(@"C:\Users\Casey\AppData\Local\Temp\demo.exe", true)]
    [InlineData(@"D:\Users\New User\AppData\Local\Temp\a\b\DEMO.ExE", true)]
    [InlineData(@"\\?\E:\Users\王\AppData\Local\Temp\one\launch.exe", true)]
    [InlineData(@"\??\C:\Users\Bob\AppData\Local\Temp\tool.exe", true)]
    [InlineData(@"C:\Users\Alice\Other\AppData\Local\Temp\demo.exe", false)]
    [InlineData(@"C:\Backup\Users\Alice\AppData\Local\Temp\demo.exe", false)]
    [InlineData(@"C:\Users\Alice\AppData\Local\Temp\demo.exe.bak", false)]
    public void GuestPathMatchesWin32ComponentsAcrossProfilesAndRoundTrips(string path, bool matches)
    {
        OpenRuleSet source = Parse("""
            {"version":2,"rules":[{"id":"temp","title":"Temporary executable","event":"file.write",
             "where":{"path|windowsPath":"?:\\Users\\*\\AppData\\Local\\Temp\\**\\*.exe"}}]}
            """);
        var pack = OpenRuleSet.Parse(source.Export());
        Assert.Equal(source.Export(), pack.Export());
        var session = pack.CreateSession();
        Assert.Equal(matches, session.Observe(Write(1, path)).Any());
        Assert.False(session.Partial);
    }

    [Fact]
    public void Win32AllFilesIncludesExtensionlessNamesAndRespectsExplicitCase()
    {
        var session = Parse("""
            {"version":2,"lists":{"docs":["C:\\Docs?\\*.*"]},"rules":[
             {"id":"file","title":"Document","event":"file.write",
              "where":{"field":"path","op":"windowsPath","list":"docs","caseSensitive":true}}]}
            """).CreateSession();
        Assert.Single(session.Observe(Write(1, @"C:\Docs1\LICENSE")));
        Assert.Empty(session.Observe(Write(2, @"C:\docs1\LICENSE")));
        Assert.Empty(session.Observe(Write(3, @"C:\Docs12\LICENSE")));
        Assert.Empty(session.Observe(Write(4, @"C:\Docs1\Child\LICENSE")));
        Assert.Single(session.Observe(Write(5, @"C:\Docs\LICENSE")));
    }

    [Theory]
    [InlineData(@"C:\Other\..\report.txt")]
    [InlineData(@"C:\Other\report.txt:stream")]
    [InlineData(@"\\server\share\report.txt")]
    [InlineData(@"%USERPROFILE%\report.txt")]
    [InlineData(@"C:relative.txt")]
    [InlineData(@"C:\Bad\part?.txt")]
    [InlineData("C:\\Bad\\part\t.txt")]
    public void NegationCannotTurnAnUnresolvedGuestPathIntoEvidence(string path)
    {
        var session = Parse("""
            {"version":2,"rules":[{"id":"other","title":"Outside reports","event":"file.write",
             "where":{"not":{"path|windowsPath":"C:\\Reports\\*"}}}]}
            """).CreateSession();
        Assert.Empty(session.Observe(Write(1, path)));
        Assert.True(session.Partial);
    }

    [Theory]
    [InlineData("fileName", @"C:\*")]
    [InlineData("path", @"*:\Users\*")]
    [InlineData("path", @"?:\Users\**")]
    [InlineData("path", @"C:\**\foo\**\*.txt")]
    [InlineData("path", @"C:\foo\\*.txt")]
    [InlineData("path", @"C:\..\*.txt")]
    public void RejectsUnsupportedWindowsPathPatterns(string field, string pattern)
    {
        var where = new Dictionary<string, string> { [field + "|windowsPath"] = pattern };
        string rule = """{"version":2,"rules":[{"id":"bad","title":"Bad","event":"file.write","where":"""
            + JsonSerializer.Serialize(where) + "}]}";
        Assert.Throws<InvalidDataException>(() => Parse(rule));
    }

    private static OpenRuleSet Parse(string text) => OpenRuleSet.Parse(Encoding.UTF8.GetBytes(text));

    private static OpenEvent Event(string name, long sequence, Dictionary<string, string> fields) =>
        new(name, sequence, DateTimeOffset.UnixEpoch.AddSeconds(sequence), 10, 22, fields);

    private static OpenEvent Write(long sequence, string path, string? actor = "editor.exe")
    {
        var fields = new Dictionary<string, string> { ["path"] = path };
        if (actor is not null)
        {
            fields.Add("process", actor);
        }
        return Event("file.write", sequence, fields);
    }
}
