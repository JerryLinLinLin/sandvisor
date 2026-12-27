using System.Text;
using Sandvisor.Matcher.OpenRules;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OpenFileRateTests
{
    private const string Marker = """
        {"id":"marker","title":"Independent marker","event":"file.create","where":{"path|endsWith":".txt"}}
        """;

    private static string Band(string id, string activity, int tier = 0, int count = 2, int limit = 5000,
        string list = "docs") => FormattableString.Invariant($$$"""
        {"id":"{{{id}}}","title":"File activity","fileRate":{"activity":"{{{activity}}}","extensions":"{{{list}}}",
         "tier":{{{tier}}},"count":{{{count}}},"withinMilliseconds":{{{limit}}} }}
        """);

    private static OpenRuleSet Parse(string text) => OpenRuleSet.Parse(Encoding.UTF8.GetBytes(text));

    private static OpenRuleSet Pack(params string[] rules) => Parse("""
        {"version":2,"lists":{"docs":["txt","md"],"alias":["md","txt"]},"rules":[
        """ + string.Join(",", rules) + "]}");

    private static OpenEvent File(long sequence, int milliseconds, string kind, string leaf, ulong key = 101,
        string? bytes = null, string? old = null)
    {
        const string Folder = @"C:\Samples\";
        var fields = new Dictionary<string, string> { ["path"] = Folder + leaf };
        if (bytes is not null)
        {
            fields["sizeBytes"] = bytes;
        }
        if (old is not null)
        {
            fields["oldPath"] = Folder + old;
        }
        return new(kind, sequence, DateTimeOffset.UnixEpoch.AddMilliseconds(milliseconds), 10, key, fields);
    }

    [Fact]
    public void RoundTripPreservesTierPriorityAndUsesOnlyTheFirstQualifyingEventOfEachGeneration()
    {
        var pack = Pack(Band("slow", "write", tier: 1, limit: 10_000), Band("fast", "write"),
            Band("upper", "create", tier: 255, count: 1_000_000, limit: 86_400_000));
        var copy = OpenRuleSet.Parse(pack.Export());
        Assert.Equal(pack.Export(), copy.Export());
        var session = copy.CreateSession();
        Assert.Empty(session.Observe(File(1, 0, "file.write", @"folder.txt\other.bin", bytes: "1")));
        Assert.Empty(session.Observe(File(2, 6000, "file.write", "one.TXT", bytes: "4")));
        Assert.Empty(session.Observe(File(3, 6500, "file.write", "two.md", key: 102, bytes: "4")));
        Assert.Equal("fast", Assert.Single(session.Observe(File(4, 10_999, "file.write", "three.md", bytes: "4"))).Id);
        Assert.Empty(session.Observe(File(5, 11_000, "file.write", "four.txt", bytes: "4")));
        var slower = File(6, 11_500, "file.write", "five.TXT", key: 102, bytes: "8");
        Assert.Equal("slow", Assert.Single(session.Observe(slower)).Id);
        Assert.False(session.Partial);
    }

    [Fact]
    public void ElapsedLimitIsStrictAndTheClockNeverSlidesOrRearms()
    {
        var session = Pack(Band("created", "create")).CreateSession();
        Assert.Empty(session.Observe(File(1, 0, "file.create", "one.txt")));
        Assert.Empty(session.Observe(File(2, 5000, "file.create", "two.txt")));
        Assert.Empty(session.Observe(File(3, 5001, "file.create", "three.txt")));
        Assert.Empty(session.Observe(File(4, 5002, "file.create", "four.txt", key: 102)));
        Assert.Single(session.Observe(File(5, 5003, "file.create", "five.txt", key: 102)));
        Assert.Empty(session.Observe(File(6, 5004, "file.create", "six.txt", key: 102)));
    }

    [Fact]
    public void ARecordCanAdvanceTwoIndependentActivitiesWithoutCountingAnyDirectoryExtension()
    {
        var session = Pack(Band("write", "write", count: 1), Band("inner", "innerExtension", count: 1),
            Band("rename", "rename", count: 1), Band("suffix", "suffixAppended", count: 1)).CreateSession();
        Assert.Empty(session.Observe(File(1, 0, "file.write", @"archive.md\report.bin", bytes: "2")));
        var write = File(2, 1, "file.write", "report.TXT.md", bytes: "8");
        Assert.Equal(["inner", "write"], session.Observe(write).Select(hit => hit.Id).Order(StringComparer.Ordinal));
        var rename = File(3, 2, "file.rename", "report.TXT.md.bak", old: "report.TXT.md");
        Assert.Equal(["rename", "suffix"], session.Observe(rename).Select(hit => hit.Id).Order(StringComparer.Ordinal));
        Assert.Empty(session.Observe(File(4, 3, "file.rename", "other.txt", key: 102, old: "OTHER.TXT")));
        Assert.Equal("rename", Assert.Single(session.Observe(
            File(5, 4, "file.rename", "new.txt", key: 102, old: "old.bin"))).Id);
        Assert.Empty(session.Observe(File(6, 5, "file.rename", "other.txt.tmp", key: 102, old: "new.txt")));
    }

    [Theory]
    [InlineData("missingSize")]
    [InlineData("missingSource")]
    [InlineData("gap")]
    public void IncompleteEvidenceDisablesRatesForTheEpochAndLeavesOrdinaryRulesActive(string cause)
    {
        var pack = Pack(Band("write", "write"), Band("rename", "rename"), Marker);
        var session = pack.CreateSession();
        Assert.Empty(session.Observe(File(1, 0, "file.write", "a.txt", bytes: "1")));
        if (cause == "gap")
        {
            session.Gap();
        }
        else
        {
            Assert.Empty(session.Observe(File(2, 1, cause == "missingSize" ? "file.write" : "file.rename", "b.txt")));
        }
        Assert.True(session.Partial);
        Assert.Empty(session.Observe(File(3, 2, "file.write", "c.txt", bytes: "1")));
        Assert.Empty(session.Observe(File(4, 3, "file.write", "d.md", bytes: "2")));
        Assert.Empty(session.Observe(File(5, 4, "file.rename", "e.txt", old: "c.txt")));
        Assert.Empty(session.Observe(File(6, 5, "file.rename", "f.txt", old: "e.txt")));
        Assert.Equal("marker", Assert.Single(session.Observe(File(7, 6, "file.create", "g.txt"))).Id);
        var next = pack.CreateSession();
        Assert.Empty(next.Observe(File(1, 0, "file.write", "a.txt", bytes: "1")));
        Assert.Equal("write", Assert.Single(next.Observe(File(2, 1, "file.write", "b.md", bytes: "1"))).Id);
    }

    [Fact]
    public void BackdatedOrEmptyWritesCannotProveARate()
    {
        var pack = Pack(Band("write", "write"), Band("inner", "innerExtension"));
        var empty = pack.CreateSession();
        Assert.Empty(empty.Observe(File(1, 0, "file.write", "a.txt.md", bytes: "1")));
        Assert.Empty(empty.Observe(File(2, 1, "file.write", "b.txt.md", bytes: "0")));
        Assert.Empty(empty.Observe(File(3, 2, "file.write", "a.txt:Zone.Identifier")));
        Assert.False(empty.Partial);
        Assert.Equal(2, empty.Observe(File(4, 3, "file.write", "b.txt.md", bytes: "1")).Count);
        var reversed = pack.CreateSession();
        Assert.Empty(reversed.Observe(File(1, 500, "file.write", "a.txt.md", bytes: "1")));
        Assert.Empty(reversed.Observe(File(2, 499, "file.write", "b.txt.md", bytes: "1")));
        Assert.Empty(reversed.Observe(File(3, 501, "file.write", "c.txt.md", bytes: "1")));
    }

    [Fact]
    public void RatesRequireV2AndCannotMixWithAnEventPredicateOrAmbiguousPackDefinitions()
    {
        string rate = Band("one", "write");
        string disabled = Band("two", "write")[..^1] + ",\"enabled\":false}";
        Assert.Throws<InvalidDataException>(() => Parse("{\"version\":1,\"rules\":[" + rate + "]}"));
        Assert.Throws<InvalidDataException>(() => Pack(rate[..^1] + ",\"event\":\"file.write\",\"where\":{\"path\":\"x\"}}"));
        Assert.Throws<InvalidDataException>(() => Pack(rate, disabled));
        Assert.Throws<InvalidDataException>(() => Pack(rate, Band("early", "write", 1, 1, 10_000)));
        Assert.Throws<InvalidDataException>(() => Pack(rate, Band("shadowed", "write", 1, 3, 5_000)));
        Assert.Throws<InvalidDataException>(() => Pack(rate, Band("two", "rename", list: "alias")));
        Assert.Throws<InvalidDataException>(() => Pack(Band("two", "rename", list: "unknown")));
        Assert.Throws<InvalidDataException>(() => Pack(Band("one", "edit")));
        Assert.Throws<InvalidDataException>(() => Parse(
            "{\"version\":2,\"lists\":{\"docs\":[\".txt\"]},\"rules\":[" + rate + "]}"));
    }

    [Theory]
    [InlineData(-1, 2, 5000)]
    [InlineData(256, 2, 5000)]
    [InlineData(0, 0, 5000)]
    [InlineData(0, 1_000_001, 5000)]
    [InlineData(0, 2, 0)]
    [InlineData(0, 2, 86_400_001)]
    public void RejectsInvalidTierCountOrTimeBounds(int tier, int count, int limit) =>
        Assert.Throws<InvalidDataException>(() => Pack(Band("invalid", "write", tier, count, limit)));
}
