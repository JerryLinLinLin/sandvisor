using System.Text;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorNetworkSuricataEveTests
{
    private const string Digest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private const string Actor = "actor-00000000000000aa";
    private static readonly Guid s_run = Guid.Parse("44444444-4444-4444-8444-444444444444");
    private static readonly Guid s_epoch = Guid.Parse("55555555-5555-4555-8555-555555555555");

    [Fact]
    public void ParsesValidEveAlertsCanonicalizesIpv6SanitizesTextAndStripsPayloads()
    {
        string longRawTitle = "ET INFO\u202E  Synthetic\tAlert\n" + new string('X', 200);
        string eve = "\uFEFF"
            + "{\"timestamp\":\"2026-12-26T16:00:00.123456+0000\",\"event_type\":\"flow\",\"proto\":\"TCP\"}\r\n"
            + "{\"timestamp\":\"2026-12-26T16:00:00.123456+0000\",\"event_type\":\"alert\",\"proto\":\"http\","
            + "\"src_ip\":\"2001:0db8::0002\",\"src_port\":49727,\"dest_ip\":\"2001:0db8::0001\",\"dest_port\":8080,"
            + "\"payload\":\"c2VjcmV0LXBheWxvYWQ=\",\"payload_printable\":\"secret-payload\","
            + "\"alert\":{\"gid\":1,\"signature_id\":2024897,\"rev\":3,\"severity\":2,"
            + "\"signature\":\"" + longRawTitle.Replace("\t", "\\t", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal) + "\","
            + "\"category\":\"Misc\u200B Activity\"}}\n"
            + "{\"timestamp\":\"2026-12-26T16:00:00.250000Z\",\"event_type\":\"alert\",\"proto\":\"UDP\","
            + "\"src_ip\":\"::ffff:192.0.2.2\",\"src_port\":53000,\"dest_ip\":\"::ffff:192.0.2.1\",\"dest_port\":53,"
            + "\"alert\":{\"gid\":1,\"signature_id\":2050001,\"rev\":1,\"severity\":3,\"signature\":\"Synthetic DNS Check\"}}\n";

        SuricataEveParseResult parsed = SuricataEveParser.Parse(
            Encoding.UTF8.GetBytes(eve),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(parsed.IsValid);
        Assert.False(parsed.Truncated);
        Assert.Equal(3, parsed.LinesRead);
        Assert.Equal(2, parsed.AlertLinesParsed);
        Assert.Equal(1, parsed.IgnoredEventLines);
        Assert.Equal(2, parsed.Alerts.Count);

        SuricataAlertRecord first = parsed.Alerts[0];
        Assert.Equal("suricata:1:2024897:3", first.AlertId);
        Assert.Equal("HTTP", first.Protocol);
        Assert.Equal("2001:db8::2", first.SourceAddress);
        Assert.Equal("2001:db8::1", first.DestinationAddress);
        Assert.Equal(160, first.Title.Length);
        Assert.DoesNotContain('\u202E', first.Title);
        Assert.DoesNotContain('\n', first.Title);
        Assert.Equal("Misc Activity", first.Category);
        Assert.NotNull(first.TimestampUs);

        SuricataAlertRecord second = parsed.Alerts[1];
        Assert.Equal("::ffff:192.0.2.2", second.SourceAddress);
        Assert.Equal("::ffff:192.0.2.1", second.DestinationAddress);

        // End-to-end bind of the parsed IPv6 alert to a correlated exact flow.
        long tsUs = first.TimestampUs.Value;
        NetworkCorrelationScope scope = new(s_run, s_epoch, Digest);
        CapturedFlowPacket packet = new(NetworkTransport.Tcp, "2001:db8::2", 49727, "2001:db8::1", 8080, "if0", tsUs);
        ProcessTupleEvidence ev = new(tsUs, 4200, tsUs - 1_000_000, Actor, NetworkTransport.Tcp, NetworkOperation.Connect,
            "2001:db8::2", 49727, "2001:db8::1", 8080, null, "probe.exe", 1, 1, true);
        SuricataScanBatch scan = new(s_run, s_epoch, Digest, SuricataScanStatus.Complete, 4642, 0, false, false, false, [first]);

        NetworkCorrelationResult result = NetworkFlowCorrelator.Correlate(
            scope,
            new NetworkCaptureBatch(s_run, s_epoch, Digest, true, 0, 0, 0, false, [packet]),
            new ProcessNetworkTelemetry(s_run, s_epoch, true, 0, false, [ev]),
            scan,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(result.AlertAttributionAllowed);
        AttributedFlowAlert bound = Assert.Single(result.AttributedAlerts);
        Assert.Equal(Actor, bound.ActorAlias);
        Assert.Equal("suricata:1:2024897:3", bound.AlertId);
        Assert.DoesNotContain("secret-payload", bound.Title, StringComparison.Ordinal);

        // Empty EVE stream is valid with zero alerts.
        SuricataEveParseResult empty = SuricataEveParser.Parse([], cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(empty.IsValid);
        Assert.False(empty.Truncated);
        Assert.Empty(empty.Alerts);
    }

    [Fact]
    public void MinimalSanitizedAlertWithoutSignatureTextOrCategoryParsesAndBindsCleanly()
    {
        // Matches the minimized JSON emitted by SuricataEve.Minimize (no signature text, no category, no payload).
        const string MinimalEve =
            "{\"timestamp\":\"2026-12-26T16:00:00.123456+0000\",\"flow_id\":42,\"pcap_cnt\":1,"
            + "\"event_type\":\"alert\",\"src_ip\":\"192.0.2.1\",\"src_port\":1024,"
            + "\"dest_ip\":\"198.51.100.1\",\"dest_port\":5555,\"proto\":\"UDP\",\"direction\":\"to_server\","
            + "\"alert\":{\"gid\":1,\"signature_id\":1000001,\"rev\":1,\"severity\":3}}\n"
            + "{\"event_type\":\"alert\",\"src_ip\":\"192.0.2.1\",\"src_port\":1024,"
            + "\"dest_ip\":\"198.51.100.1\",\"dest_port\":5555,\"proto\":\"UDP\","
            + "\"alert\":{\"gid\":1,\"signature_id\":1000002,\"rev\":0}}\n";

        CancellationToken token = TestContext.Current.CancellationToken;
        SuricataEveParseResult parsed = SuricataEveParser.Parse(Encoding.UTF8.GetBytes(MinimalEve), cancellationToken: token);

        Assert.True(parsed.IsValid, parsed.FailureReason);
        Assert.Equal(2, parsed.Alerts.Count);

        SuricataAlertRecord first = parsed.Alerts[0];
        Assert.Equal("suricata:1:1000001:1", first.AlertId);
        Assert.Equal("suricata:1:1000001:1", first.Title);
        Assert.Null(first.Category);
        Assert.Equal(3, first.Severity);
        Assert.NotNull(first.TimestampUs);

        SuricataAlertRecord second = parsed.Alerts[1];
        Assert.Equal("suricata:1:1000002:0", second.AlertId);
        Assert.Equal("suricata:1:1000002:0", second.Title);
        Assert.Null(second.Category);
        Assert.Equal(0, second.Severity);
        Assert.Null(second.TimestampUs);

        long tsUs = first.TimestampUs.Value;
        NetworkCorrelationScope scope = new(s_run, s_epoch, Digest);
        CapturedFlowPacket packet = new(NetworkTransport.Udp, "192.0.2.1", 1024, "198.51.100.1", 5555, "0", tsUs);
        ProcessTupleEvidence ev = new(tsUs, 4200, tsUs - 1_000_000, Actor, NetworkTransport.Udp, NetworkOperation.Send,
            "192.0.2.1", 1024, "198.51.100.1", 5555, SliceIndex: 1, SocketOrdinal: 1);
        SuricataScanBatch scan = new(s_run, s_epoch, Digest, SuricataScanStatus.Complete, 1, 0, false, false, false, parsed.Alerts);

        NetworkCorrelationResult linked = NetworkFlowCorrelator.Correlate(
            scope,
            new NetworkCaptureBatch(s_run, s_epoch, Digest, true, 0, 0, 0, false, [packet]),
            new ProcessNetworkTelemetry(s_run, s_epoch, true, 0, false, [ev]),
            scan,
            cancellationToken: token);

        Assert.True(linked.AlertAttributionAllowed);
        Assert.Equal(2, linked.AttributedAlerts.Count);
        Assert.All(linked.ToBehaviorSignals(), static sig =>
        {
            Assert.Equal("network.alert", sig.Kind);
            Assert.False(sig.Suspicious);
            Assert.Empty(sig.Techniques);
        });
    }

    [Fact]
    public void RejectsMalformedOversizedDuplicateKeyAndInvalidEndpointEveInputFailClosed()
    {
        string validAlert =
            "{\"timestamp\":\"2026-12-26T16:00:00.000000Z\",\"event_type\":\"alert\",\"proto\":\"TCP\","
            + "\"src_ip\":\"192.0.2.3\",\"src_port\":49727,\"dest_ip\":\"192.0.2.10\",\"dest_port\":8080,"
            + "\"alert\":{\"gid\":1,\"signature_id\":2024897,\"rev\":3,\"severity\":2,\"signature\":\"OK\"}}\n";

        (string Name, byte[] Input, SuricataEveParseOptions? Options, string ExpectedReason)[] badInputs =
        [
            ("nul-byte", [.. Encoding.UTF8.GetBytes("{\"event_type\":\"flow\"}"), 0, (byte)'\n'], null, "eve_nul_byte_rejected"),
            ("invalid-utf8", [0xFF, 0xFE, (byte)'\n'], null, "eve_invalid_utf8"),
            ("not-object", Encoding.UTF8.GetBytes("[1,2,3]\n"), null, "eve_line_not_object"),
            ("duplicate-key", Encoding.UTF8.GetBytes("{\"event_type\":\"flow\",\"event_type\":\"alert\"}\n"), null, "eve_malformed_json"),
            ("nested-duplicate-key", Encoding.UTF8.GetBytes(validAlert.Replace("\"gid\":1", "\"gid\":1,\"gid\":2", StringComparison.Ordinal)), null, "eve_malformed_json"),
            ("trailing-token", Encoding.UTF8.GetBytes("{\"event_type\":\"flow\"}{\"event_type\":\"flow\"}\n"), null, "eve_malformed_json"),
            ("missing-event-type", Encoding.UTF8.GetBytes("{\"proto\":\"TCP\"}\n"), null, "eve_missing_event_type"),
            ("bad-timestamp", Encoding.UTF8.GetBytes(validAlert.Replace("2026-12-26T16:00:00.000000Z", "not-a-date", StringComparison.Ordinal)), null, "eve_invalid_timestamp"),
            ("mixed-ip-family", Encoding.UTF8.GetBytes(validAlert.Replace("192.0.2.10", "2001:db8::1", StringComparison.Ordinal)), null, "eve_invalid_endpoints"),
            ("shorthand-ipv4", Encoding.UTF8.GetBytes(validAlert.Replace("192.0.2.10", "127.1", StringComparison.Ordinal)), null, "eve_invalid_endpoints"),
            ("zone-id", Encoding.UTF8.GetBytes(validAlert.Replace("192.0.2.10", "fe80::1%eth0", StringComparison.Ordinal)), null, "eve_invalid_endpoints"),
            ("zero-port", Encoding.UTF8.GetBytes(validAlert.Replace("8080", "0", StringComparison.Ordinal)), null, "eve_invalid_endpoints"),
            ("zero-sid", Encoding.UTF8.GetBytes(validAlert.Replace("2024897", "0", StringComparison.Ordinal)), null, "eve_invalid_alert_identity"),
            ("negative-gid", Encoding.UTF8.GetBytes(validAlert.Replace("\"gid\":1", "\"gid\":-1", StringComparison.Ordinal)), null, "eve_invalid_alert_identity"),
            ("bad-severity", Encoding.UTF8.GetBytes(validAlert.Replace("\"severity\":2", "\"severity\":99", StringComparison.Ordinal)), null, "eve_invalid_severity"),
            ("max-bytes", Encoding.UTF8.GetBytes(validAlert), new SuricataEveParseOptions(MaxBytes: 32), "eve_size_limit_exceeded"),
            ("max-line-bytes", Encoding.UTF8.GetBytes(validAlert), new SuricataEveParseOptions(MaxLineBytes: 32), "eve_line_limit_exceeded"),
            ("max-lines", Encoding.UTF8.GetBytes(validAlert + validAlert), new SuricataEveParseOptions(MaxLines: 1), "eve_line_count_exceeded"),
            ("max-alerts", Encoding.UTF8.GetBytes(validAlert + validAlert), new SuricataEveParseOptions(MaxAlerts: 1), "eve_alert_limit_exceeded"),
            ("max-depth", Encoding.UTF8.GetBytes("{\"event_type\":\"flow\",\"a\":{\"b\":{\"c\":1}}}\n"), new SuricataEveParseOptions(MaxJsonDepth: 2), "eve_malformed_json"),
        ];

        foreach ((string name, byte[] input, SuricataEveParseOptions? opts, string expectedReason) in badInputs)
        {
            SuricataEveParseResult res = SuricataEveParser.Parse(input, opts, TestContext.Current.CancellationToken);
            Assert.False(res.IsValid, name);
            Assert.Equal(expectedReason, res.FailureReason);
            Assert.Empty(res.Alerts);
        }

        using CancellationTokenSource cts = new();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            SuricataEveParser.Parse(Encoding.UTF8.GetBytes(validAlert), cancellationToken: cts.Token));
    }
}
