using System.Globalization;
using System.Text.Json;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class NetworkInspectionTests
{
    [Fact]
    public async Task OfflineCliRequiresAnExplicitLogAndNeverAttributesAnAlertToACandidate()
    {
        const string Row = """
            {"sequence":1,"timestampUtc":"2026-01-01T00:00:00Z","protocol":"TCP","remoteEndpoint":"198.51.100.20",
             "remotePort":8080,"processId":41,"processName":"sensitive","processStartKey":500,"isBlocked":false,"source":"LiveKernel"}
            """;
        const string Alert = """
            {"event_type":"alert","timestamp":"2026-01-01T00:00:00.000000+0000","pcap_cnt":1,
             "src_ip":"192.0.2.10","dest_ip":"198.51.100.20","src_port":51000,"dest_port":8080,"proto":"TCP",
             "alert":{"gid":1,"signature_id":9902601,"rev":1,"severity":3,"signature":"sensitive"}}
            """;
        string temp = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string capture = Path.Combine(temp, "data.pcap");
            string eve = Path.Combine(temp, "eve.json");
            string events = Path.Combine(temp, "events.json");
            System.IO.File.WriteAllBytes(capture, NetworkCaptureIntegrationTests.Pcap(
                (1767225600, NetworkCaptureIntegrationTests.Tcp(51000, "sensitive"u8))));
            System.IO.File.WriteAllText(eve, Alert.ReplaceLineEndings(string.Empty));
            const string Envelope = """
                {"ok":true,"data":{"agentHealth":"Healthy","isMonitoringEnabled":true,"networkScopeIncomplete":false,
                 "healthMetrics":[{"eventsLost":0,"realTimeBuffersLost":0,"ringDropped":0,"hookRingDropped":0,"bulkSheddingActive":false}],
                 "processes":[{"bootSeq":1},{"bootSeq":1}],"network":[
                """ + Row + "]}}";
            System.IO.File.WriteAllText(events, Envelope);
            string[] request = ["telemetry", "inspect-network", capture, "--guest-ip", "192.0.2.10", "--events", events];
            Assert.NotEqual(0, (await Run(request)).Exit);
            request = [.. request, "--same-boot"];
            using JsonDocument disabled = await Read(request);
            Assert.False(disabled.RootElement.GetProperty("data").GetProperty("eveEnabled").GetBoolean());
            Assert.Empty(disabled.RootElement.GetProperty("data").GetProperty("findings").EnumerateArray());

            request = [.. request, "--eve", eve];
            using JsonDocument result = await Read(request);
            JsonElement data = result.RootElement.GetProperty("data");
            Assert.False(data.GetProperty("partial").GetBoolean());
            Assert.Equal("Candidate", data.GetProperty("packets")[0].GetProperty("attribution").GetString());
            JsonElement finding = Assert.Single(data.GetProperty("findings").EnumerateArray());
            Assert.Equal("Suricata.1.9902601", finding.GetProperty("ruleId").GetString());
            Assert.Equal(0, finding.GetProperty("leadPid").GetInt32());
            Assert.False(finding.GetProperty("isStrong").GetBoolean());

            using JsonDocument loss = await Read([.. request, "--loss"]);
            Assert.True(loss.RootElement.GetProperty("data").GetProperty("partial").GetBoolean());
            Assert.Empty(loss.RootElement.GetProperty("data").GetProperty("findings").EnumerateArray());
            System.IO.File.WriteAllText(events, Envelope.Replace("\"sequence\":1",
                "\"sequence\":1,\"localAddress\":\"192.0.2.10\",\"localPort\":51000", StringComparison.Ordinal));
            using JsonDocument linked = await Read(request);
            JsonElement exact = linked.RootElement.GetProperty("data");
            Assert.Equal("Matched", exact.GetProperty("packets")[0].GetProperty("attribution").GetString());
            Assert.Equal(0, Assert.Single(exact.GetProperty("findings").EnumerateArray()).GetProperty("leadPid").GetInt32());

            foreach (string incomplete in new[]
            {
                Envelope.Replace("Healthy", "Unresponsive", StringComparison.Ordinal),
                Envelope.Replace("Incomplete\":false", "Incomplete\":true", StringComparison.Ordinal),
                Envelope.Replace("Lost\":0", "Lost\":1", StringComparison.Ordinal),
                Envelope.Replace("bootSeq\":1}", "bootSeq\":1},{\"bootSeq\":2}", StringComparison.Ordinal),
                """{"data":{"network":[""" + Row + "]}}",
            })
            {
                System.IO.File.WriteAllText(events, incomplete);
                using JsonDocument limited = await Read(request);
                JsonElement replay = limited.RootElement.GetProperty("data");
                Assert.True(replay.GetProperty("partial").GetBoolean());
                Assert.Equal("Incomplete", replay.GetProperty("packets")[0].GetProperty("attribution").GetString());
            }

            System.IO.File.WriteAllText(events, """{"network":[],"network":[null]}""");
            Assert.NotEqual(0, (await Run(request)).Exit);
        }
        finally
        {
            Directory.Delete(temp, recursive: true);
        }
    }

    private static async Task<JsonDocument> Read(string[] args)
    {
        (int exit, string text) = await Run(args);
        Assert.Equal(0, exit);
        Assert.DoesNotContain("sensitive", text, StringComparison.Ordinal);
        Assert.DoesNotContain("198.51.100", text, StringComparison.Ordinal);
        return JsonDocument.Parse(text);
    }

    private static async Task<(int Exit, string Text)> Run(string[] args)
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var errors = new StringWriter(CultureInfo.InvariantCulture);
        int exit = await Sandvisor.Cli.Program.RunAsync([.. args, "--json"], outputWriter: output, errorWriter: errors);
        return (exit, output.ToString());
    }
}
