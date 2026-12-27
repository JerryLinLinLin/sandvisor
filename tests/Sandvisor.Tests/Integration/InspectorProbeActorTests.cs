using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorProbeActorTests
{
    private const int Pid = 818_027;
    private const ulong Current = (1UL << 48) | 52;
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20_000);

    [Fact]
    public void ProbeSignalsAndRuntimeReceiptsRespectTheCurrentGenerationAfterPidReuse()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Guest path normalization requires QueryDosDeviceW.");
        const string Image = @"C:\Demo\Viewer.exe";
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        collector.RecordProcessStart(Pid, 0, Image, startedAtUtc: s_start.AddSeconds(-10), processStartKey: Current - 1);
        collector.RecordProcessStop(Pid, 0, s_start.AddSeconds(-1), Current - 1);
        collector.RecordProcessStart(Pid, 0, Image, startedAtUtc: s_start, processStartKey: Current);

        long time = s_start.AddSeconds(1).ToFileTime();
        byte[] module = new byte[26];
        byte[] file = [.. new byte[32], .. Encoding.Unicode.GetBytes(@"\Device\NamedPipe\" + "\0")];
        byte[] registry = [.. new byte[24], .. Encoding.Unicode.GetBytes(@"\REGISTRY\MACHINE\Demo\WMI\Autologger" + "\0\0")];
        void Observe(ulong key, long timestamp)
        {
            collector.HandleDotNetRuntimeEvent(152, Pid, key, module, timestamp);
            collector.HandleKernelFileEvent(12, 1, Pid, key, 8, file, timestamp);
            collector.HandleKernelRegistryEvent(2, 0, Pid, key, 8, registry, timestamp);
        }

        Observe(Current - 1, time);
        Observe(0, s_start.AddTicks(-1).ToFileTime());
        Observe(Current, 0);
        collector.InspectTierAWmiQuery(Pid, "Win32_Fan", s_start.AddTicks(-1).ToFileTime());
        collector.HandleDotNetRuntimeEvent(152, Pid, Current, module.AsSpan(0, 24), time);
        // A poll prunes synthetic PIDs that have no OS process. Drain once after the positive controls.
        long valid = time + TimeSpan.TicksPerMillisecond;
        Observe(0, valid);
        collector.InspectTierAWmiQuery(Pid, "Win32_Fan", valid);
        collector.RecordProcessStop(Pid, 0, s_start.AddSeconds(2), Current);
        collector.RecordHookCapturedFileEvent("MemoryCapture", "sample.bin", Pid, 4, null,
            s_start.AddSeconds(1), "Viewer.exe", Current);
        GuestTelemetryBatch accepted = collector.DrainOrGetSince(0);
        var artifact = Assert.Single(accepted.Files, f => f.Source == TelemetrySource.UserApiHook);
        Assert.Equal((Current, "Viewer.exe"), (artifact.ProcessStartKey, artifact.ProcessName));
        TelemetryApiEvent receipt = Assert.Single(accepted.ApiEvents!);
        Assert.Equal((Current, valid), (receipt.ProcessStartKey, receipt.TimestampUtc.ToFileTime()));
        Assert.All(accepted.SecuritySignals!, s =>
            Assert.Equal((Current, valid), (s.ProcessStartKey, s.TimestampUtc.ToFileTime())));
        Assert.Equal(["AgentOrEtwRegistryTamperProbe", "DotNetInMemoryAssembly",
            "NamedPipeDirectoryEnumerated", "WmiAntiVmQuery"],
            accepted.SecuritySignals!.Select(s => s.SignalCode).Order(StringComparer.Ordinal));
    }
}
