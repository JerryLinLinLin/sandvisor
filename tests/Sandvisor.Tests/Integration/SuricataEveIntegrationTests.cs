using System.Text;
using Sandvisor.Core.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class SuricataEveIntegrationTests
{
    // The synthetic HTTP transaction completed on frame 7. Keep only metadata for the reported packet.
    private const string Alert = """
        {"timestamp":"2026-01-01T00:00:00.003000+0000","pcap_cnt":7,"event_type":"alert",
        "src_ip":"192.0.2.10","src_port":51000,"dest_ip":"198.51.100.20","dest_port":8080,"proto":"TCP",
        "alert":{"gid":1,"signature_id":9902601,"rev":1,"severity":3,"signature":"untrusted text"}}
        """;

    private static readonly string s_event = Alert.ReplaceLineEndings("");
    private static readonly CapturedPacket s_packet = new(
        new DateTimeOffset(2026, 1, 1, 0, 0, 0, 3, TimeSpan.Zero), "TCP",
        "192.0.2.10", 51000, "198.51.100.20", 8080, 0, false) { PacketNumber = 7 };

    [Fact]
    public void OptInRetainsOnlyNumericMetadataAndDeduplicatesEvenEditedAlerts()
    {
        var capture = new NetworkCaptureResult([s_packet], false);
        byte[] log = Encoding.UTF8.GetBytes(string.Join("\r\n", """{"event_type":"http"}""", s_event,
            s_event.Replace("severity\":3", "severity\":1", StringComparison.Ordinal)));
        Assert.Empty(SuricataEveImporter.Import(false, log, capture).Alerts);

        SuricataEveResult result = SuricataEveImporter.Import(true, log, capture);
        Assert.Equal(new SuricataAlert(0, 1, 9902601, 1, 3, s_packet.TimestampUtc), Assert.Single(result.Alerts));
        Assert.Equal(1, result.Duplicates);
        Assert.Equal(1, result.Ignored);
        Assert.False(result.Truncated);
    }

    [Fact]
    public void RefusesTupleReuseOrdinalMismatchAndIndistinguishablePackets()
    {
        byte[] log = Encoding.UTF8.GetBytes(s_event);
        CapturedPacket[] others =
        [
            s_packet with { SourcePort = 51001 },
            s_packet with { Protocol = "UDP" },
            s_packet with { TimestampUtc = s_packet.TimestampUtc.AddMicroseconds(1) },
            s_packet with { PacketNumber = 8 },
        ];
        SuricataEveResult missed = SuricataEveImporter.Import(true, log, new(others, false));
        Assert.Equal(1, missed.Unmatched);
        Assert.Empty(missed.Alerts);

        SuricataEveResult collision = SuricataEveImporter.Import(true, log, new([s_packet, others[3]], false));
        Assert.Equal(1, collision.Ambiguous);
        Assert.Empty(collision.Alerts);
    }

    [Fact]
    public void RejectsDuplicateKeysCorruptRecordsAndOversizedInputsWithoutLosingTheNextLine()
    {
        var capture = new NetworkCaptureResult([s_packet], false);
        string duplicate = s_event.Replace("\"gid\":1", "\"gid\":2,\"gid\":1", StringComparison.Ordinal);
        byte[] log = Encoding.UTF8.GetBytes(string.Join('\n', duplicate, "{", new string(' ', 65537), s_event));
        SuricataEveResult result = SuricataEveImporter.Import(true, log, capture);
        Assert.Single(result.Alerts);
        Assert.Equal(3, result.Invalid);
        Assert.True(result.Truncated);

        Array.Resize(ref log, SuricataEveImporter.MaxEveBytes + 1);
        SuricataEveResult oversized = SuricataEveImporter.Import(true, log, capture);
        Assert.Empty(oversized.Alerts);
        Assert.True(oversized.Truncated);
    }

    [Fact]
    public void PartialCaptureWithholdsEveryAlertEvenIfNoPacketNumberWasSupplied()
    {
        string noOrdinal = s_event.Replace("\"pcap_cnt\":7,", "", StringComparison.Ordinal);
        byte[] log = Encoding.UTF8.GetBytes(noOrdinal + "\n" + s_event);
        SuricataEveResult result = SuricataEveImporter.Import(true, log, new([s_packet], true));
        Assert.True(result.Truncated);
        Assert.Empty(result.Alerts);
    }

    [Fact]
    public void ExpandedIpv6AndNineDigitTimesRequireAnExactNanosecondMatch()
    {
        CapturedPacket packet = s_packet with
        {
            SourceIp = "2001:db8::a",
            DestinationIp = "2001:db8::b",
            NanosecondRemainder = 49,
        };
        string expanded = s_event.Replace("192.0.2.10", "2001:0DB8:0000:0000:0000:0000:0000:000A", StringComparison.Ordinal)
            .Replace("198.51.100.20", "2001:DB8::B", StringComparison.Ordinal);
        string exact = expanded.Replace(".003000+", ".003000049+", StringComparison.Ordinal);
        string adjacent = expanded.Replace(".003000+", ".003000048+", StringComparison.Ordinal);
        byte[] log = Encoding.UTF8.GetBytes(string.Join('\n', adjacent, expanded, exact));
        SuricataEveResult result = SuricataEveImporter.Import(true, log, new([packet], false));

        Assert.Equal(2, result.Unmatched);
        Assert.Equal(49, Assert.Single(result.Alerts).NanosecondRemainder);
        Assert.Empty(SuricataEveImporter.Import(true, Encoding.UTF8.GetBytes(exact),
            new([packet with { NanosecondRemainder = 0 }], false)).Alerts);
    }

    [Fact]
    public void WholeSecondTimestampsMatchOnlyExactPacketsAndAllowRulesWithoutRevision()
    {
        CapturedPacket whole = s_packet with { TimestampUtc = s_packet.TimestampUtc.AddMilliseconds(-3) };
        string offset = s_event.Replace(".003000+0000", "+0000", StringComparison.Ordinal)
            .Replace("\"rev\":1", "\"rev\":0", StringComparison.Ordinal);
        string utc = offset.Replace("+0000", "Z", StringComparison.Ordinal);
        string noSid = utc.Replace("\"signature_id\":9902601", "\"signature_id\":0", StringComparison.Ordinal);
        byte[] log = Encoding.UTF8.GetBytes(string.Join('\n', offset, utc, noSid));

        SuricataEveResult result = SuricataEveImporter.Import(true, log, new([whole], false));
        Assert.Equal(0u, Assert.Single(result.Alerts).Revision);
        Assert.Equal(1, result.Duplicates);
        Assert.Equal(1, result.Invalid);
        Assert.Empty(SuricataEveImporter.Import(true, log, new([whole with { NanosecondRemainder = 1 }], false)).Alerts);
    }
}
