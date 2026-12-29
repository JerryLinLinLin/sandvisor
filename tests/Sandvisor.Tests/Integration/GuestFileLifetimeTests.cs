using System.Buffers.Binary;
using System.Text;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class GuestFileLifetimeTests
{
    private const int Pid = 713_001;
    private const ulong StartKey = 1234;
    private const string Image = @"C:\Synthetic\writer.exe";
    private const string Target = @"C:\Synthetic\output.txt";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20000);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SuspendedRootRetainsKernelIdentityWhenTheJobExitsBeforeProcessStart(bool jobCallbackFirst)
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        await using var job = new ProcessTreeJobTracker(killOnClose: true);
        CancellationToken token = TestContext.Current.CancellationToken;
        string exe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        DateTimeOffset? created = null;
        int pid = GuestProcessStarter.LaunchAndTrackWithExplorerParent(
            job, exe, "/d /c exit 0", spoofExplorerParent: false, createNoWindow: true,
            onProcessCreatedSuspended: child =>
            {
                created = GuestSystemNative.TryGetProcessCreationTimeUtc(child);
                if (jobCallbackFirst)
                {
                    collector.RegisterJobTrackedProcess(child, isHeadlessExec: true);
                }

                collector.RegisterTrackedRootProcess(child, exe, isHeadlessExec: true, suppressLateAttach: true);
            });
        await job.WaitForAllProcessesExitedAsync(TimeSpan.Zero, token).WaitAsync(TimeSpan.FromSeconds(15), token);
        collector.MarkHeadlessExecProcessExited(pid, 0);

        TelemetryProcessRecord exited = Assert.Single(collector.DrainOrGetSince(0).Processes);
        Assert.NotEqual(0UL, exited.ProcessStartKey);
        Assert.Equal(created, exited.StartedAtUtc);
        collector.RecordProcessStart(pid, 4, exe, startedAtUtc: created, processStartKey: exited.ProcessStartKey);
        long time = exited.StartedAtUtc.ToFileTime();
        collector.HandleKernelFileEvent(12, 1, pid, exited.ProcessStartKey, 8, Open(Target), time);
        collector.HandleKernelFileEvent(15, 1, pid, exited.ProcessStartKey, 8, Transfer(), time);

        GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
        Assert.False(Assert.Single(batch.Processes).IsAlive);
        Assert.Equal(exited.ProcessStartKey, Assert.Single(batch.Files).ProcessStartKey);
    }

    [Fact]
    public void DelayedBulkBufferRetainsWritesAfterProcessStopWithoutReactivatingThePid()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        TrackAndStop(collector);
        GuestTelemetryBatch first = collector.DrainOrGetSince(0);
        Assert.False(Assert.Single(first.Processes).IsAlive);

        // A FILE_OPEN record establishes the object name without reporting a mutation.
        // Its read and write arrive after the independent Critical session delivered the exit.
        long time = s_start.AddMilliseconds(5).ToFileTime();
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, Open(Target), time);
        collector.HandleKernelFileEvent(15, 1, Pid, StartKey, 8, Transfer(), time + 1);
        collector.HandleKernelFileEvent(16, 1, Pid, StartKey, 8, Transfer(), time + 2);
        collector.HandleKernelFileEvent(16, 1, Pid, StartKey, 8, Transfer(), time + 3);

        GuestTelemetryBatch batch = collector.DrainOrGetSince(first.LastSequence);
        Assert.Collection(batch.Files,
            read => Assert.Equal("Read", read.Action),
            write => Assert.Equal("Modified", write.Action));
        Assert.All(batch.Files, file =>
        {
            Assert.Equal(Target, file.Path);
            Assert.Equal(Pid, file.ProcessId);
            Assert.Equal(StartKey, file.ProcessStartKey);
            Assert.Equal("writer.exe", file.ProcessName);
            Assert.Equal(128L, file.SizeBytes);
        });
        Assert.False(collector.IsPidTracked(Pid));
        Assert.Empty(collector.DrainOrGetSince(batch.LastSequence).Files);
    }

    [Fact]
    public void OutOfLifetimeAndRecycledPidRecordsCannotSeedAnUnrelatedFilePath()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        TrackAndStop(collector);
        long time = s_start.AddMilliseconds(5).ToFileTime();
        byte[] stale = Open(@"C:\Synthetic\unrelated.txt");
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, stale, s_start.AddTicks(-1).ToFileTime());
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, stale, s_start.AddMilliseconds(11).ToFileTime());
        collector.HandleKernelFileEvent(12, 1, Pid, 0, 8, stale, time);
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey + 1, 8, stale, time);
        collector.HandleKernelFileEvent(16, 1, Pid, StartKey, 8, Transfer(), time);

        collector.AddWatchedLaunchPaths([Image]);
        collector.RecordProcessStart(Pid, 4, Image, startedAtUtc: s_start.AddSeconds(1), processStartKey: StartKey + 1);
        long later = s_start.AddSeconds(2).ToFileTime();
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey + 1, 8, Open(Target), later);
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, stale, time);
        collector.HandleKernelFileEvent(16, 1, Pid, StartKey + 1, 8, Transfer(), later + 1);

        TelemetryFileEvent row = Assert.Single(collector.DrainOrGetSince(0).Files);
        Assert.Equal(Target, row.Path);
        Assert.Equal(StartKey + 1, row.ProcessStartKey);
    }

    [Fact]
    public void PretrackedOpenResolvesOnlyForItsVerifiedGenerationAndRetiresOnDelete()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        collector.PreTrackSuspendedChildPid(Pid);
        long time = s_start.AddMilliseconds(5).ToFileTime();
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, Open(Target), time);
        collector.RecordProcessStart(Pid, 4, Image, startedAtUtc: s_start, processStartKey: StartKey);
        collector.RecordProcessStart(Pid + 2, 4, Image, startedAtUtc: s_start, processStartKey: StartKey + 1);
        collector.HandleKernelFileEvent(15, 1, Pid + 2, StartKey + 1, 8, Transfer(), time + 1);
        collector.HandleKernelFileEvent(15, 1, Pid, StartKey, 8, Transfer(), time + 2);

        byte[] deletion = new byte[40];
        BinaryPrimitives.WriteUInt64LittleEndian(deletion.AsSpan(8), 0x1000);
        collector.HandleKernelFileEvent(26, 1, Pid + 4, StartKey + 2, 8, deletion, time + 3);
        collector.HandleKernelFileEvent(16, 1, Pid, StartKey, 8, Transfer(), time + 4);

        TelemetryFileEvent row = Assert.Single(collector.DrainOrGetSince(0).Files);
        Assert.Equal(Pid, row.ProcessId);
        Assert.Equal("Read", row.Action);
        Assert.Equal(Target, row.Path);
    }

    [Fact]
    public void SessionResetRejectsQueuedPathsAndClearsEarlierObjectMappings()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.RegisterTrackedRootProcess(Pid, Image, suppressLateAttach: true);
        collector.RecordProcessStart(Pid, 4, Image, startedAtUtc: s_start, processStartKey: StartKey);
        long before = s_start.AddSeconds(1).ToFileTime();
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, Open(Target), before);
        collector.ResetBufferedTelemetryForNewSession();

        long after = DateTimeOffset.UtcNow.ToFileTime();
        collector.HandleKernelFileEvent(16, 1, Pid, StartKey, 8, Transfer(), after);
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, Open(Target), before);
        collector.HandleKernelFileEvent(15, 1, Pid, StartKey, 8, Transfer(), after);
        collector.HandleKernelFileEvent(12, 1, Pid, StartKey, 8, Open(Target), after);
        collector.HandleKernelFileEvent(16, 1, Pid, StartKey, 8, Transfer(), after + 1);

        TelemetryFileEvent row = Assert.Single(collector.DrainOrGetSince(0).Files);
        Assert.Equal(after + 1, row.TimestampUtc.ToFileTime());
    }

    private static void TrackAndStop(KernelTelemetryCollector collector)
    {
        collector.RegisterTrackedRootProcess(Pid, Image, suppressLateAttach: true);
        collector.RecordProcessStart(Pid, 4, Image, startedAtUtc: s_start, processStartKey: StartKey);
        collector.RecordProcessStop(Pid, 0, s_start.AddMilliseconds(10), StartKey);
    }

    private static byte[] Open(string path)
    {
        byte[] payload = new byte[32 + Encoding.Unicode.GetByteCount(path) + 2];
        BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(8), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(20), 1u << 24);
        Encoding.Unicode.GetBytes(path, payload.AsSpan(32));
        return payload;
    }

    private static byte[] Transfer()
    {
        byte[] payload = new byte[48];
        BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(16), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(36), 128);
        return payload;
    }
}
