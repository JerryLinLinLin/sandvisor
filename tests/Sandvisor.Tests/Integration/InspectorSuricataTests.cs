using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorSuricataTests : IDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("Suricata tests-");

    public void Dispose() => _folder.Delete(recursive: true);

    [Fact]
    public async Task DisabledInvalidIdentityAndUnverifiedEngineProduceNoAlerts()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        SuricataInput file = Stage("example.rules", "not executable"u8.ToArray());
        SuricataRequest request = new(Guid.NewGuid(), Guid.NewGuid(), file,
            file with { Sha256 = new string('0', 64) }, file, file);
        Assert.Equal("disabled", (await SuricataRunner.ScanAsync(request, token)).Status);

        request = request with { Enabled = true };
        SuricataResult invalid = await SuricataRunner.ScanAsync(request with { Epoch = request.Run }, token);
        Assert.Equal("invalid-request", invalid.Reason);
        SuricataResult rejected = await SuricataRunner.ScanAsync(request, token);
        Assert.Equal("invalid-input", rejected.Reason);
        Assert.Empty(rejected.AlertLines);

        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SuricataRunner.ScanAsync(request, cancel.Token));
    }

    [Fact]
    public async Task LocalSuricataScansSingleUdpPacketWithOnlyTheSelectedRule()
    {
        string? path = Environment.GetEnvironmentVariable("SANDVISOR_TEST_SURICATA");
        string? digest = Environment.GetEnvironmentVariable("SANDVISOR_TEST_SURICATA_SHA256");
        Assert.SkipUnless(path != null && digest != null, "Requires a pinned local Suricata 8 executable.");

        // Classic PCAP, one UDP datagram from 192.0.2.1 to 198.51.100.1:5555, no payload.
        SuricataInput capture = Stage("sample.pcap", Convert.FromHexString(
            "d4c3b2a1020004000000000000000000ffff00000100000000f15365000000002a0000002a000000" +
            "02000000000102000000000208004500001c0001000040118e9ac0000201c6336401040015b300080000"));
        SuricataInput config = Stage("offline.yaml", Encoding.UTF8.GetBytes("""
            %YAML 1.1
            ---
            stats:
              enabled: yes
              interval: 600
            outputs:
              - eve-log:
                  enabled: yes
                  filetype: regular
                  filename: eve.json
                  types:
                    - alert:
                        metadata: no
                    - stats:
                        totals: yes
                        threads: no
                        deltas: no
            """));
        SuricataInput rule = Stage("UDP [test] 1.rules", "alert udp any any -> any 5555 (msg:\"Fixture\"; sid:1000001; rev:1;)\n"u8.ToArray());
        CancellationToken token = TestContext.Current.CancellationToken;
        SuricataRequest request = new(Guid.NewGuid(), Guid.NewGuid(), capture, new(path, digest), config, rule, Enabled: true);
        SuricataResult result = await SuricataRunner.ScanAsync(request, token);
        Assert.Equal("verified", result.Reason);
        Assert.Equal(request.Run, result.Run);
        Assert.Equal(request.Epoch, result.Epoch);
        Assert.Equal(capture.Sha256, result.CaptureSha256);
        Assert.Equal(1, result.Evaluated);
        Assert.Equal(1, result.Packets);
        using JsonDocument row = JsonDocument.Parse(Assert.Single(result.AlertLines));
        JsonElement alert = row.RootElement.GetProperty("alert");
        Assert.Equal(1000001, alert.GetProperty("signature_id").GetInt32());
        Assert.False(alert.TryGetProperty("signature", out _));
        SuricataEveParseResult parsed = SuricataEveParser.Parse(
            Encoding.UTF8.GetBytes(result.AlertLines[0]), cancellationToken: token);
        Assert.True(parsed.IsValid, parsed.FailureReason);
        Assert.Equal(1000001, Assert.Single(parsed.Alerts).SignatureId);

        await VerifyInspectionAsync(request, token);

        SuricataInput miss = Stage("miss.rules", "alert udp any any -> any 5556 (sid:1000002; rev:1;)\n"u8.ToArray());
        SuricataResult negative = await SuricataRunner.ScanAsync(request with { Rules = miss }, token);
        Assert.Equal("complete", negative.Status);
        Assert.Equal(miss.Sha256, negative.RulesSha256);
        Assert.Empty(negative.AlertLines);

        SuricataInput noStats = Stage("no-stats.yaml", Encoding.UTF8.GetBytes(
            File.ReadAllText(config.Path).Split("- stats:", StringSplitOptions.None)[0]));
        SuricataResult incomplete = await SuricataRunner.ScanAsync(request with { Configuration = noStats }, token);
        Assert.Equal("partial", incomplete.Status);
        Assert.Equal("missing-stats", incomplete.Reason);
        Assert.Empty(incomplete.AlertLines);

        File.AppendAllText(rule.Path, "# changed selection\n");
        Assert.Equal("invalid-input", (await SuricataRunner.ScanAsync(request, token)).Reason);
    }

    private static async Task VerifyInspectionAsync(SuricataRequest request, CancellationToken token)
    {
        using FileStream source = File.OpenRead(request.Capture.Path);
        PacketCapture capture = await PacketCaptureReader.ReadAsync(source, request.Run, request.Epoch, token);
        const long TimestampUs = 1_700_000_000_000_000;
        var observed = new ProcessTupleEvidence(TimestampUs, 42, TimestampUs - 500_000, "P2",
            NetworkTransport.Udp, NetworkOperation.Send, "192.0.2.1", 1024, "198.51.100.1", 5555,
            SliceIndex: 3, SocketOrdinal: 1);
        var telemetry = new ProcessNetworkTelemetry(request.Run, request.Epoch, true, 0, false, [observed], "boot1");

        NetworkInspectionResult result = await NetworkInspection.InspectAsync(
            request, capture, telemetry, true, "boot1", token);
        Assert.Equal("verified", result.Reason);
        Assert.Equal("boot1", result.Correlation?.Scope.BootId);
        NetworkSliceSignal signal = Assert.Single(result.Signals);
        Assert.Equal(3, signal.SliceIndex);
        Assert.Equal(1, signal.SocketOrdinal);
        Assert.Equal("P2", signal.Signal.Actor);
        Assert.Equal("network.alert", signal.Signal.Kind);
        Assert.Equal("suricata:1:1000001:1", signal.Signal.Code);

        var client = new InspectorSession();
        var page = new ObservationWindow(1, false, Enumerable.Range(1, 3).Select(i => new ObservationSlice(
            request.Run, request.Epoch, i, DateTimeOffset.UnixEpoch.AddSeconds(i), false,
            0, 0, 0, 0, 0, i == 3 ? 1 : 0, [])).ToArray());
        await client.UpdateAsync(page, token);
        InspectorSnapshot original = client.Snapshot();
        var enriched = original.WithNetworkEvidence(result);
        AdvisorReport report = await enriched.AnalyzePostmortemAsync(cancellationToken: token);
        Assert.Contains(report.EvidenceLinks, e => e.Kind == AdvisorEvidenceKind.NetworkAlert && e.SliceIndex == 3);
        Assert.DoesNotContain("ET network", report.Hypothesis.Text, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => original.WithNetworkEvidence(result with { Epoch = Guid.NewGuid() }));
        Assert.Throws<ArgumentException>(() => enriched.WithNetworkEvidence(result));
        Assert.Equal(original.PredictCategories(token).RunSummary.InvalidSignalsRejected,
            enriched.PredictCategories(token).RunSummary.InvalidSignalsRejected);
        var missing = new InspectorSession();
        await missing.UpdateAsync(page with
        {
            Slices = page.Slices.Select(s => s with { Connections = 0 }).ToArray(),
        }, token);
        Assert.Throws<ArgumentException>(() => missing.Snapshot().WithNetworkEvidence(result));

        NetworkInspectionResult lost = await NetworkInspection.InspectAsync(
            request, capture, telemetry with { EventsLost = 1 }, true, "boot1", token);
        Assert.Equal("partial", lost.Status);
        Assert.Empty(lost.Signals);
        NetworkInspectionResult missingSlice = await NetworkInspection.InspectAsync(
            request, capture, telemetry with { Events = [observed with { SliceIndex = null, SocketOrdinal = null }] },
            true, "boot1", token);
        Assert.Empty(missingSlice.Signals);
        Assert.Single(Assert.IsType<NetworkCorrelationResult>(missingSlice.Correlation).CaptureAlerts);

        NetworkInspectionResult wrongBoot = await NetworkInspection.InspectAsync(
            request, capture, telemetry, true, "boot2", token);
        Assert.Equal("scope-mismatch", wrongBoot.Reason);
        Assert.Empty(wrongBoot.Signals);
        SuricataRequest mismatch = request with { Capture = request.Capture with { Sha256 = new string('0', 64) } };
        NetworkInspectionResult wrongDigest = await NetworkInspection.InspectAsync(
            mismatch, capture, telemetry, true, "boot1", token);
        Assert.Equal("capture-mismatch", wrongDigest.Reason);
        Assert.Empty(wrongDigest.Signals);
    }

    private SuricataInput Stage(string name, byte[] bytes)
    {
        string path = Path.Combine(_folder.FullName, name);
        File.WriteAllBytes(path, bytes);
        return new SuricataInput(path, Convert.ToHexStringLower(SHA256.HashData(bytes)));
    }
}
