using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class BehaviorControlTests
{
    private sealed record ControlPair(
        string AdverseName, string BenignName, string RuleId, Func<bool, GuestTelemetryBatch> Build);

    private const int Pid = 4100;
    private const ulong StartKey = 74100;
    private const string Image = "FictionalDesk.exe";
    private static readonly DateTimeOffset s_start = new(2026, 1, 2, 12, 0, 0, TimeSpan.Zero);
    private static readonly TelemetryProcessRecord s_root = new(
        Pid, 0, Image, @"C:\Apps\FictionalDesk.exe", null, s_start, IsTrackedRoot: true, ProcessStartKey: StartKey);

    // Labels describe synthetic observations. Keep them outside the process records and model input.
    private static readonly ControlPair[] s_pairs =
    [
        new("snapshot-delete-overwrites", "encrypted-backup-copies",
            "Specific.Ransomware.VssApiThenDocEncrypt", Documents),
        new("browser-secret-transfer", "protected-settings-sync",
            "Specific.Stealer.ChromeCredDpapiExfil", Settings),
        new("child-memory-rewrite", "normal-child-launch",
            "Specific.Injection.HollowingChain", ChildLaunch),
    ];

    [Fact]
    public void GuestPipelineDistinguishesAdversePatternsFromMatchedRoutineActivity()
    {
        Assert.All(s_pairs, static pair =>
        {
            DetectionBatchOutput adverse = Evaluate(pair.Build(true));
            DetectionBatchOutput benign = Evaluate(pair.Build(false));

            Assert.Contains(adverse.Findings, finding => finding.RuleId == pair.RuleId
                && finding.Layer == AstaRuleLayer.Specific && finding.TrustLevel == TelemetryTrustLevel.GuestReported
                && finding.LeadPid == Pid);
            Assert.DoesNotContain(benign.Findings, static finding => finding.Layer == AstaRuleLayer.Specific);

            string adverseInput = Assert.IsType<AsyncDecisionDispatchPlan>(adverse.AsyncDecisionPlan).ZeroGuestStringPrompt;
            string benignInput = Assert.IsType<AsyncDecisionDispatchPlan>(benign.AsyncDecisionPlan).ZeroGuestStringPrompt;
            Assert.NotEqual(adverseInput, benignInput);
            if (pair.AdverseName == "browser-secret-transfer")
            {
                Assert.Contains("(protect data/unprotect data)=0/1", adverseInput, StringComparison.Ordinal);
                Assert.Contains("(protect data/unprotect data)=1/0", benignInput, StringComparison.Ordinal);
            }

            Assert.DoesNotContain(pair.RuleId, adverseInput, StringComparison.Ordinal);
            Assert.DoesNotContain(Image, adverseInput, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Image, benignInput, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Theory]
    [InlineData("0")]
    [InlineData(null)]
    public void AnUnsuccessfulOrUnconfirmedMiddleStepCannotProveACompletedSequence(string? status)
    {
        GuestTelemetryBatch browser = Settings(true);
        TelemetryApiEvent[] browserCalls = [.. browser.ApiEvents!];
        browserCalls[0] = browserCalls[0] with { ReturnStatus = status };
        var profile = Evaluate(browser with { ApiEvents = browserCalls });
        Assert.DoesNotContain(profile.Findings, static f => f.RuleId is
            "Specific.Stealer.ChromeCredReadThenDpapi" or "Specific.Stealer.ChromeCredDpapiExfil");

        GuestTelemetryBatch child = ChildLaunch(true);
        TelemetryApiEvent[] childCalls = [.. child.ApiEvents!];
        childCalls[1] = childCalls[1] with { ReturnStatus = status };
        var rewrite = Evaluate(child with { ApiEvents = childCalls });
        Assert.DoesNotContain(rewrite.Findings, static f => f.RuleId == "Specific.Injection.HollowingChain");
    }

    [Theory]
    [InlineData(true, 256)]
    [InlineData(true, 0)]
    [InlineData(false, 0)]
    public void BlockedOrEmptyTrafficDoesNotConfirmASend(bool blocked, long bytes)
    {
        GuestTelemetryBatch browser = Settings(true);
        TelemetryNetworkEvent row = browser.Network[0] with { IsBlocked = blocked, BytesSent = bytes };
        var profile = Evaluate(browser with { ApiEvents = [browser.ApiEvents![0]], Network = [row] });
        Assert.DoesNotContain(profile.Findings, static f => f.RuleId == "Specific.Stealer.ChromeCredDpapiExfil");
        var sent = Evaluate(browser with { ApiEvents = [browser.ApiEvents![0]] });
        Assert.Contains(sent.Findings, static f => f.RuleId == "Specific.Stealer.ChromeCredDpapiExfil");
    }

    [Theory]
    [InlineData("chrome.exe", false)]
    [InlineData("viewer.exe", true)]
    public void TheBrowserOwnedProfileExceptionAlsoAppliesToHookedFileOpens(string image, bool matches)
    {
        GuestTelemetryBatch browser = Settings(true);
        var open = Call(1, 0x0201, "File", "NtCreateFile", "ntdll.dll", "0") with
        {
            ArgumentsSummary = "path=" + browser.Files[0].Path + ", access=FILE_READ_DATA",
            ProcessName = null,
        };
        var profile = Evaluate(browser with
        {
            Processes = [s_root with { ImageName = image, ImagePath = @"C:\Apps\" + image }],
            Files = [],
            ApiEvents = [open, .. browser.ApiEvents!.Select(call => call with { ProcessName = image })],
            Network = [],
        });
        Assert.Equal(matches, profile.Findings.Any(static f => f.RuleId == "Specific.Stealer.ChromeCredReadThenDpapi"));
        Assert.Equal(matches, profile.Findings.Any(static f => f.RuleId == "Specific.Stealer.ChromeCredDpapiExfil"));
    }

    [Fact]
    public void FailedSendCannotEstablishTransferWithoutIndependentNetworkActivity()
    {
        GuestTelemetryBatch browser = Settings(true);
        TelemetryApiEvent[] calls = [.. browser.ApiEvents!];
        calls[1] = calls[1] with { ReturnStatus = "0" };
        var profile = Evaluate(browser with { ApiEvents = calls, Network = [] });
        Assert.Contains(profile.Findings, static f => f.RuleId == "Specific.Stealer.ChromeCredReadThenDpapi");
        Assert.DoesNotContain(profile.Findings, static f => f.RuleId == "Specific.Stealer.ChromeCredDpapiExfil");
    }

    [Fact]
    public void OrdinaryChildInitializationDoesNotEstablishMemoryReplacement()
    {
        GuestTelemetryBatch sample = ChildLaunch(true);
        var write = sample.ApiEvents![1];
        var context = sample.ApiEvents[2];
        var resume = sample.ApiEvents[3] with { Flags = write.Flags, ArgumentsSummary = write.ArgumentsSummary };
        var unrelated = sample.Processes[1] with { ProcessId = 4300, ProcessStartKey = 74300 };
        foreach (TelemetryApiEvent finish in new[]
        {
            resume,
            context with { Flags = 0 },
            context with { ArgumentsSummary = "target=pid=4300 (0x8C)" },
            context with { TimestampUtc = write.TimestampUtc.AddSeconds(2) },
            context with { ReturnStatus = "0xC0000022" },
        })
        {
            AssertNoChain(sample with
            {
                Processes = [.. sample.Processes, unrelated],
                ApiEvents = [sample.ApiEvents[0], write, finish],
            });
        }

        AssertNoChain(sample with { Processes = [s_root, sample.Processes[1] with { ParentProcessId = 0 }] });
        AssertNoChain(sample with { ApiEvents = [sample.ApiEvents[0],
            write with { ArgumentsSummary = "target=pid=4100 (0x84)" }, resume] });
        AssertNoChain(sample with { Processes = [.. sample.Processes, sample.Processes[1] with { ProcessStartKey = 98000 }] });

        static void AssertNoChain(GuestTelemetryBatch batch) =>
            Assert.DoesNotContain(Evaluate(batch).Findings, f => f.RuleId == "Specific.Injection.HollowingChain");
    }

    [Theory]
    [InlineData("0")]
    [InlineData("0x103")]
    [InlineData("0xC0000022")]
    [InlineData(null)]
    public void SnapshotDeletionRequiresAnObservedSuccessfulReturn(string? status)
    {
        var batch = Documents(true);
        TelemetryApiEvent[] calls = [.. batch.ApiEvents!];
        calls[0] = calls[0] with { ReturnStatus = status };
        var result = Evaluate(batch with { ApiEvents = calls });
        Assert.Equal(status == "0", result.Findings.Any(f => f.RuleId == "Specific.Ransomware.VssApiThenDocEncrypt"));
    }

    [Theory]
    [InlineData(false, 50, true)]
    [InlineData(false, 0, false)]
    [InlineData(true, 50, false)]
    public void BlockedOrEmptyRowsCannotCompleteAnArchiveTransfer(bool blocked, long bytes, bool expected)
    {
        var events = new GuestTelemetryBatch(3, [s_root], [FileEvent(2, "Modified", @"C:\Users\Test\AppData\Local\Temp\report.zip")],
            [], [new TelemetryNetworkEvent(3, At(3), "TCP", "192.0.2.30", null, 443, Image, Pid, blocked, bytes,
                ProcessStartKey: StartKey)], ApiEvents: [Call(1, 0x050D, "CryptoTls", "CryptUnprotectData", "crypt32.dll", "1")]);
        Assert.Equal(expected, Evaluate(events).Findings.Any(f => f.RuleId == "Specific.Stealer.DpapiArchiveExfil"));
    }

    [Theory]
    [InlineData("0", false)]
    [InlineData("0xFFFFFFFF", false)]
    [InlineData("33", true)]
    public void ArchiveTransferMayUseConfirmedHookBytesWhenConnectHasNone(string status, bool expected)
    {
        var events = new GuestTelemetryBatch(4, [s_root], [FileEvent(2, "Modified", @"C:\Users\Test\AppData\Local\Temp\report.zip")],
            [], [new TelemetryNetworkEvent(3, At(3), "TCP", "192.0.2.30", null, 443, Image, Pid, false, 0,
                ProcessStartKey: StartKey)], ApiEvents: [
                    Call(1, 0x050D, "CryptoTls", "CryptUnprotectData", "crypt32.dll", "1"),
                    Call(4, 0x060F, "Network", "send", "ws2_32.dll", status)]);
        Assert.Equal(expected, Evaluate(events).Findings.Any(f => f.RuleId == "Specific.Stealer.DpapiArchiveExfil"));
    }

    internal static IEnumerable<(string Name, bool Adverse, GuestTelemetryBatch Batch)> Cases()
    {
        foreach (ControlPair pair in s_pairs)
        {
            yield return (pair.AdverseName, true, pair.Build(true));
            yield return (pair.BenignName, false, pair.Build(false));
        }
    }

    private static DetectionBatchOutput Evaluate(GuestTelemetryBatch batch)
    {
        // A fresh boot for every trace prevents a previous case from completing a later sequence.
        string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var clients = new ModelProtocolClients();
        var pipeline = new SandboxDetectionPipeline("control", "control", null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
        return pipeline.EvaluateGuestBatch(batch);
    }

    private static GuestTelemetryBatch Documents(bool overwrite)
    {
        var files = new List<TelemetryFileEvent>();
        var calls = new List<TelemetryApiEvent>();
        int sequence = 0;
        if (overwrite)
        {
            calls.Add(Call(++sequence, 0x021C, "File", "VssDeleteSnapshots", "vssapi.dll", "0"));
        }

        for (int i = 1; i <= 6; i++)
        {
            string original = $@"C:\Users\Example\Documents\Project\Draft{i}.docx";
            files.Add(FileEvent(++sequence, "Read", original));
            calls.Add(Call(++sequence, 0x0504, "CryptoTls", "BCryptEncrypt", "bcrypt.dll", "0"));
            string destination = overwrite ? original : $@"C:\Users\Example\Documents\Backup\Draft{i}.bak";
            if (!overwrite)
            {
                files.Add(FileEvent(++sequence, "Created", destination));
            }

            files.Add(FileEvent(++sequence, "Modified", destination));
        }

        return new GuestTelemetryBatch(sequence, [s_root], files, [], [], ApiEvents: calls);
    }

    private static GuestTelemetryBatch Settings(bool browserProfile)
    {
        string path = browserProfile
            ? @"C:\Users\Example\AppData\Local\Google\Chrome\User Data\Default\Login Data"
            : @"C:\Users\Example\AppData\Local\FictionalDesk\Preferences";
        TelemetryApiEvent protection = browserProfile
            ? Call(2, 0x050D, "CryptoTls", "CryptUnprotectData", "crypt32.dll", "1")
            : Call(2, 0x050E, "CryptoTls", "CryptProtectData", "crypt32.dll", "1");
        return new GuestTelemetryBatch(4, [s_root], [FileEvent(1, "Read", path)], [],
            [new TelemetryNetworkEvent(4, At(4), "TCP", "192.0.2.20", "sync.invalid", 443, Image, Pid,
                BytesSent: 256, ProcessStartKey: StartKey)],
            ApiEvents: [protection, Call(3, 0x0603, "Network", "WinHttpSendRequest", "winhttp.dll", "1")]);
    }

    private static GuestTelemetryBatch ChildLaunch(bool rewrite)
    {
        var child = new TelemetryProcessRecord(4200, Pid, "FictionalWorker.exe", @"C:\Apps\FictionalWorker.exe",
            null, At(1), ProcessStartKey: 74200, ParentProcessStartKey: StartKey);
        var calls = new List<TelemetryApiEvent> { Call(1, 0x0101, "Process", "NtCreateUserProcess", "ntdll.dll", "0") };
        if (rewrite)
        {
            calls.Add(Call(2, 0x0112, "Memory", "WriteProcessMemory", "kernel32.dll", "1") with
            {
                Flags = 0x0400, ArgumentsSummary = "target=pid=4200 (0x84)",
            });
            calls.Add(Call(3, 0x0105, "Process", "NtSetContextThread", "ntdll.dll", "0") with
            {
                Flags = 0x0400, ArgumentsSummary = "target=pid=4200 (0x84)",
            });
        }

        calls.Add(Call(calls.Count + 1, 0x0109, "Process", "NtResumeThread", "ntdll.dll", "0"));
        return new GuestTelemetryBatch(calls.Count, [s_root, child], [], [], [], ApiEvents: calls);
    }

    private static DateTimeOffset At(int sequence) => s_start.AddMilliseconds(sequence * 100);

    private static TelemetryFileEvent FileEvent(int sequence, string action, string path) =>
        new(sequence, At(sequence), action, path, Image, Pid, 4096, ProcessStartKey: StartKey);

    private static TelemetryApiEvent Call(
        int sequence, uint id, string category, string name, string module, string status) =>
        new(sequence, At(sequence), id, category, name, module, null, status, Image, Pid, ProcessStartKey: StartKey);
}
