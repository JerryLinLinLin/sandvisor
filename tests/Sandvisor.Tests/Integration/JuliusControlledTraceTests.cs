using System.Diagnostics;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class JuliusControlledTraceTests
{
    // Cross the three independent facts without executing an API or modifying user data.
    // These assertions cover what reaches the provider boundary, never a model's opinion.
    public static TheoryData<bool, string, bool> Cases()
    {
        var data = new TheoryData<bool, string, bool>();
        foreach (string status in new[] { "absent", "failed", "ok" })
        {
            data.Add(false, status, false);
            data.Add(false, status, true);
            data.Add(true, status, false);
            data.Add(true, status, true);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void FileEffectsAndCallOutcomesRemainIndependent(bool samePath, string snapshotStatus, bool crypto)
    {
        var epoch = DateTimeOffset.UnixEpoch.AddDays(21000);
        var reader = new TelemetryProcessRecord(300, 0, "AcroRd32.exe", null, null, epoch,
            IsTrackedRoot: true, ProcessStartKey: 101);
        var files = new List<TelemetryFileEvent>();
        for (int index = 0; index < 9; index++)
        {
            string path = $@"C:\Users\Example\Documents\Report{index}.docx";
            files.Add(FileRow(index * 2 + 3, "Read", path));
            files.Add(FileRow(index * 2 + 4, "Modified", samePath ? path : path + ".copy"));
        }

        var hooks = new List<TelemetryApiEvent>();
        if (snapshotStatus != "absent")
        {
            hooks.Add(Call(1, 0x021C, "File", "VssDeleteSnapshots", snapshotStatus == "ok" ? "0" : "0xC0000022"));
        }

        if (crypto)
        {
            hooks.Add(Call(2, 0x0504, "CryptoTls", "BCryptEncrypt", "0"));
        }

        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var clients = new ModelProtocolClients();
            long ticks = 0;
            var pipeline = new SandboxDetectionPipeline("suite", "suite", null, new RulePackManager(root),
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => ticks);
            ticks = 22 * Stopwatch.Frequency;
            pipeline.EvaluateGuestBatch(new(20, [reader], files, [], [], ApiEvents: hooks));
            var output = pipeline.FinalizeSessionEvaluation(epoch);
            string prompt = Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan).ZeroGuestStringPrompt;
            Assert.Contains("loss_reported=0", prompt, StringComparison.Ordinal);
            Assert.Contains("changes(write/rename/delete)=9/0/0", prompt, StringComparison.Ordinal);
            Assert.Contains(samePath ? "same-path(write/rename/delete)=9/0/0 other-path writes=0"
                : "same-path(write/rename/delete)=0/0/0 other-path writes=9", prompt, StringComparison.Ordinal);
            Assert.Contains("no later change seen (any actor)=" + (samePath ? "0/9" : "9/9"), prompt, StringComparison.Ordinal);
            Assert.DoesNotContain("Example", prompt, StringComparison.Ordinal);

            var expected = new List<string> { "b1 p1 process unknown parent=? tracked-root scope=direct x1" };
            if (snapshotStatus != "absent")
            {
                expected.Add($"b1 p1 hook/File VssDeleteSnapshots {snapshotStatus} scope=direct x1");
                string counts = snapshotStatus == "ok" ? "1/0/0/0" : "0/1/0/0";
                Assert.Contains("VssDeleteSnapshots=" + counts, prompt, StringComparison.Ordinal);
            }
            else
            {
                Assert.DoesNotContain("VssDeleteSnapshots", prompt, StringComparison.Ordinal);
            }

            if (crypto)
            {
                expected.Add("b1 p1 hook/CryptoTls BCryptEncrypt ok scope=direct x1");
                Assert.Contains("BCryptEncrypt=1/0/0/0", prompt, StringComparison.Ordinal);
            }
            else
            {
                Assert.DoesNotContain("BCryptEncrypt", prompt, StringComparison.Ordinal);
            }

            for (int index = 0; index < 9; index++)
            {
                expected.Add("b1 p1 read user-data unknown scope=direct x1");
                expected.Add(samePath ? "b1 p1 write user-data prior-read scope=direct x1"
                    : "b1 p1 write user-data unknown scope=direct x1");
            }

            Assert.Equal(expected, JuliusFileAttributionTests.ExpandRows(prompt)
                .Where(static row => row.StartsWith("b1 ", StringComparison.Ordinal)));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }

        TelemetryFileEvent FileRow(int i, string op, string path) =>
            new(i, epoch.AddSeconds(i), op, path, reader.ImageName, 300, 4096, ProcessStartKey: 101);
        TelemetryApiEvent Call(int i, uint id, string category, string name, string status) =>
            new(i, epoch.AddSeconds(i), id, category, name, "module", null, status,
                reader.ImageName, 300, ProcessStartKey: 101);
    }
}
