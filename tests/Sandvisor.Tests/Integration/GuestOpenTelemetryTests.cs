using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class GuestOpenTelemetryTests
{
    private const int Actor = 813_045;
    // Include a boot prefix so kernel normalization is independent of this machine.
    private const ulong ParentKey = (1ul << 48) | 21ul;
    private const ulong ChildKey = (1ul << 48) | 22ul;
    private const string Image = @"C:\Demo\Viewer.exe";
    private const string Document = @"C:\Demo\file.txt";
    private const string Destination = @"C:\Demo\renamed.txt";

    [Theory]
    [InlineData(4, 0)]
    [InlineData(8, 1)]
    public void FileRequestsUseOpenAndCloseLifetimeAndSurviveTheGuestWire(int width, byte version)
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        DateTimeOffset time = DateTimeOffset.UtcNow;
        collector.RecordProcessStart(Actor, 0, Image, startedAtUtc: time, processStartKey: 21);
        long timestamp = time.AddMilliseconds(100).ToFileTime();
        void Feed(ushort id, string? name = null, int pid = Actor)
        {
            byte[] payload = FileRecord(id, version, width, name);
            collector.HandleKernelFileEvent(id, version, pid, 0, width, payload, timestamp++);
        }

        Feed(12, @"C:\Demo\before.txt");
        Feed(15);

        collector.ConfigureTelemetry(true, captureFileReads: true, observeEventLogAccess: false);
        Feed(12, Document);
        Feed(15, pid: Actor + 1);
        Feed(15);
        Feed(15);
        Feed(27, Destination);
        Feed(16);
        Feed(14);
        // No file key on the last request. The closed object must not be reused.
        Feed(15);

        collector.RecordNetworkEvent("TCP", "192.0.2.11", 443, Actor);
        collector.RecordRegistryEvent("SetValue", @"\REGISTRY\MACHINE\Software\Demo", "Feature", null, Actor);
        var format = SandvisorIpcJsonContext.Default.GuestTelemetryBatch;
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(collector.DrainOrGetSince(0), format);
        GuestTelemetryBatch batch = Assert.IsType<GuestTelemetryBatch>(JsonSerializer.Deserialize(wire, format));
        Assert.Collection(batch.Files,
            file =>
            {
                Assert.Equal(TelemetryFileEvent.ReadRequestAction, file.Action);
                Assert.Equal(Document, file.Path);
                Assert.False(file.CanExtract);
            },
            file =>
            {
                Assert.Equal("Renamed", file.Action);
                Assert.Equal(Document, file.OldPath);
                Assert.Equal(Destination, file.Path);
            },
            file =>
            {
                Assert.Equal("Modified", file.Action);
                Assert.Equal(Destination, file.Path);
            });
        Assert.All(batch.Files, file => Assert.Equal(21ul, file.ProcessStartKey));
        Assert.Equal(21ul, Assert.Single(batch.Registry).ProcessStartKey);
        Assert.Equal(21ul, Assert.Single(batch.Network).ProcessStartKey);

        // Reuse within the two-second coalescing window. Ignore a late event from the first generation.
        collector.RecordProcessStart(Actor, 0, Image, startedAtUtc: time.AddMilliseconds(300), processStartKey: 22);
        Feed(12, Document);
        Feed(15);
        timestamp = time.AddMilliseconds(400).ToFileTime();
        Feed(15);
        TelemetryFileEvent current = Assert.Single(collector.DrainOrGetSince(batch.LastSequence).Files);
        Assert.Equal(22ul, current.ProcessStartKey);
        Assert.Equal(time.AddMilliseconds(400), current.TimestampUtc);
    }

    [Theory]
    [InlineData(2u, "Created")]
    [InlineData(5u, "Modified")]
    public void FileOpenAndFirstSizedWriteSurviveCoalescingAndShareTheChildImagePath(uint disposition, string action)
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        DateTimeOffset now = DateTimeOffset.UtcNow.AddSeconds(-1);
        collector.RecordProcessStart(Actor, 0, Image, startedAtUtc: now, processStartKey: 21);
        long timestamp = now.AddMilliseconds(20).ToFileTime();
        const string target = @"\??\C:\Demo\Tool.exe";
        byte[] open = FileRecord(12, 1, 8, target, disposition);
        byte[] write = FileRecord(16, 1, 8, null);
        for (int i = 0; i < 2; i++)
        {
            collector.HandleKernelFileEvent(12, 1, Actor, 21, 8, open, timestamp++);
            collector.HandleKernelFileEvent(16, 1, Actor, 21, 8, write, timestamp++);
        }

        collector.RecordProcessStart(Actor + 1, Actor, target, startedAtUtc: now.AddMilliseconds(30),
            processStartKey: 22, parentProcessStartKey: 21);
        collector.RecordProcessStart(Actor + 2, Actor, @"C:Tool.exe", startedAtUtc: now.AddMilliseconds(40),
            processStartKey: 23, parentProcessStartKey: 21);

        var format = SandvisorIpcJsonContext.Default.GuestTelemetryBatch;
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(collector.DrainOrGetSince(0), format);
        GuestTelemetryBatch batch = Assert.IsType<GuestTelemetryBatch>(JsonSerializer.Deserialize(wire, format));
        TelemetryProcessRecord child = Assert.Single(batch.Processes, p => p.ProcessStartKey == 22);
        Assert.Equal(@"C:\Demo\Tool.exe", child.ImagePath);
        Assert.Equal(@"C:Tool.exe", Assert.Single(batch.Processes, p => p.ProcessStartKey == 23).ImagePath);
        Assert.Equal([action, "Modified"], batch.Files.Select(file => file.Action));
        Assert.Equal([0L, 16L], batch.Files.Select(file => file.SizeBytes));
        Assert.All(batch.Files, file =>
        {
            Assert.Equal(child.ImagePath, file.Path);
            Assert.Equal(child.ParentProcessStartKey, file.ProcessStartKey);
            Assert.True(file.TimestampUtc < child.StartedAtUtc);
            Assert.Null(file.Sha256);
        });
    }

    private static Process StartCommandChild() =>
        Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /q")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
        })!;

    [Fact]
    public void ProcessStartCanRecoverAQualifiedImageOnlyForTheSameGenerationAndLeaf()
    {
        string executable = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using Process child = StartCommandChild();
        try
        {
            long created = child.StartTime.ToFileTimeUtc();
            TelemetryProcessRecord same = DecodeStart("cmd.exe", created);
            Assert.Equal(executable, same.ImagePath, ignoreCase: true);
            Assert.Equal(ParentKey, same.ParentProcessStartKey);
            const string Joined = "cmd.exe /d /q /c echo fixture";
            TelemetryProcessRecord joined = DecodeStart("cmd.exe", created, Joined);
            Assert.Equal(executable, joined.ImagePath, ignoreCase: true);
            Assert.Equal(Joined, joined.CommandLine);
            Assert.Equal("cmd.exe", DecodeStart("cmd.exe", created - 1, Joined).ImagePath);
            Assert.Equal("other.exe", DecodeStart("other.exe", created, Joined).ImagePath);
            Assert.Equal(@"C:cmd.exe", DecodeStart(@"C:cmd.exe", created, Joined).ImagePath);
            Assert.Equal("other.exe", DecodeStart("other.exe", created).ImagePath);
            Assert.Equal(@"C:cmd.exe", DecodeStart(@"C:cmd.exe", created).ImagePath);
            TelemetryProcessRecord stale = DecodeStart("cmd.exe", created - 1);
            Assert.Equal("cmd.exe", stale.ImagePath);
            Assert.Null(stale.CommandLine);
            Assert.Equal("cmd.exe", DecodeStart("cmd.exe", 0).ImagePath);
        }
        finally
        {
            child.StandardInput.Close();
            if (!child.WaitForExit(5000))
            {
                child.Kill();
            }
        }

        TelemetryProcessRecord DecodeStart(string image, long creationTime, string? sysProcCommand = null)
        {
            using var collector = new KernelTelemetryCollector(enableEtwSession: false);
            collector.AddWatchedLaunchPaths([Image]);
            collector.RecordProcessStart(Actor, 0, Image, processStartKey: ParentKey);
            byte[] payload = ProcessStartRecord(child.Id, image, creationTime);
            DateTimeOffset timestamp = DateTimeOffset.UtcNow;
            if (sysProcCommand is not null)
            {
                collector.CorrelateSysProcCommandLine(child.Id, image, sysProcCommand, timestamp);
            }
            collector.HandleKernelProcessEvent(1, 3, Actor, payload, timestamp.ToFileTime());
            return Assert.Single(collector.DrainOrGetSince(0).Processes, p => p.ProcessId == child.Id);
        }
    }

    private static byte[] ProcessStartRecord(int pid, string image, long creationTime)
    {
        // ProcessStart v3 with an empty MandatoryLabel and a UTF-16 image name.
        byte[] payload = new byte[52 + (image.Length + 1) * 2];
        BinaryPrimitives.WriteInt32LittleEndian(payload, pid);
        BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(4), ChildKey);
        BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(12), creationTime);
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(20), Actor);
        BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(24), ParentKey);
        Encoding.Unicode.GetBytes(image, payload.AsSpan(52));
        return payload;
    }

    [Fact]
    public void ThreadObservationRequiresTheSameTargetLifetimeBeforeLiveEnrichment()
    {
        using Process child = StartCommandChild();
        try
        {
            long created = child.StartTime.ToFileTimeUtc();
            Assert.Null(ObserveThread(created - 1));
            Assert.Null(ObserveThread(0));
            TelemetryProcessRecord confirmed = Assert.IsType<TelemetryProcessRecord>(ObserveThread(created));
            Assert.Equal(ChildKey, confirmed.ProcessStartKey);
            Assert.Equal(Actor, confirmed.ParentProcessId);
            Assert.Equal(ParentKey, confirmed.ParentProcessStartKey);
            Assert.Equal(Path.Combine(Environment.SystemDirectory, "cmd.exe"), confirmed.ImagePath, ignoreCase: true);
        }
        finally
        {
            child.StandardInput.Close();
            if (!child.WaitForExit(5000))
            {
                child.Kill();
            }
        }

        TelemetryProcessRecord? ObserveThread(long creationTime)
        {
            const int Source = Actor + 2;
            using var collector = new KernelTelemetryCollector(enableEtwSession: false);
            collector.AddWatchedLaunchPaths([Image]);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            collector.RecordProcessStart(Source, 0, Image, startedAtUtc: now, processStartKey: 51);
            // The event timestamp differs from the kernel creation time. The
            // PID is live, while the queued record may describe an earlier process.
            byte[] start = ProcessStartRecord(child.Id, "cmd.exe", creationTime);
            collector.HandleKernelProcessEvent(1, 3, Actor, start, now.AddMilliseconds(1).ToFileTime());
            Assert.False(collector.IsPidTracked(child.Id));
            Span<byte> thread = stackalloc byte[sizeof(int)];
            BinaryPrimitives.WriteInt32LittleEndian(thread, child.Id);
            collector.HandleKernelProcessEvent(3, 1, Source, thread, now.AddMilliseconds(2).ToFileTime());
            return collector.DrainOrGetSince(0).Processes.SingleOrDefault(p => p.ProcessId == child.Id);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void JobChildCanRecoverItsGenerationAfterPollingSeesExitFirst(bool deliverStart)
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        using Process child = StartCommandChild();
        try
        {
            long created = child.StartTime.ToFileTimeUtc();
            collector.RegisterJobTrackedProcess(child.Id, isHeadlessExec: true);
            // Neither a delayed start nor stop for an older occupant may claim this PID.
            collector.HandleKernelProcessEvent(1, 3, Actor, ProcessStartRecord(child.Id, "cmd.exe", created - 1), created - 1);
            byte[] stop = new byte[32];
            BinaryPrimitives.WriteInt32LittleEndian(stop, child.Id);
            BinaryPrimitives.WriteUInt64LittleEndian(stop.AsSpan(4), ParentKey);
            BinaryPrimitives.WriteInt64LittleEndian(stop.AsSpan(12), created - 1);
            BinaryPrimitives.WriteInt64LittleEndian(stop.AsSpan(20), created);
            collector.HandleKernelProcessEvent(2, 2, child.Id, stop, DateTimeOffset.UtcNow.ToFileTime());
            // Reject the old occupant's operation even while the new key is pending.
            DateTimeOffset boundary = DateTimeOffset.FromFileTime(created);
            const string Key = @"\REGISTRY\MACHINE\Software\Demo";
            collector.RecordRegistryEvent("SetValue", Key, "Stale", null, child.Id, boundary.AddTicks(-1));
            collector.RecordRegistryEvent("SetValue", Key, "Current", null, child.Id, boundary);
            GuestTelemetryBatch pending = collector.DrainOrGetSince(0);
            Assert.Equal("Current", Assert.Single(pending.Registry).ValueName);
            TelemetryProcessRecord provisional = Assert.Single(pending.Processes);
            Assert.True(provisional.IsAlive);
            Assert.Equal(0ul, provisional.ProcessStartKey);

            child.StandardInput.Close();
            Assert.True(child.WaitForExit(5000));
            long exited = child.ExitTime.ToFileTimeUtc();
            TelemetryProcessRecord stopped = Assert.Single(collector.DrainOrGetSince(0).Processes);
            Assert.False(stopped.IsAlive);
            Assert.NotNull(stopped.ExitedAtUtc);

            if (deliverStart)
            {
                byte[] start = ProcessStartRecord(child.Id, "cmd.exe", created);
                collector.HandleKernelProcessEvent(1, 3, Actor, start, created);
                // Check before draining. A drain prunes dead PIDs and can mask reactivation.
                Assert.False(collector.IsPidTracked(child.Id));
                collector.RecordRegistryEvent("SetValue", Key, "AfterExit", null, child.Id, stopped.ExitedAtUtc.Value.AddTicks(1));
                GuestTelemetryBatch recovered = collector.DrainOrGetSince(pending.LastSequence);
                Assert.Empty(recovered.Registry);
                TelemetryProcessRecord historical = Assert.Single(recovered.Processes);
                Assert.Equal(ChildKey, historical.ProcessStartKey);
                Assert.Equal(ParentKey, historical.ParentProcessStartKey);
                Assert.False(historical.IsAlive);
                Assert.Equal(stopped.ExitedAtUtc, historical.ExitedAtUtc);
                Assert.Equal(stopped.ExitCode, historical.ExitCode);
            }
            BinaryPrimitives.WriteUInt64LittleEndian(stop.AsSpan(4), ChildKey);
            BinaryPrimitives.WriteInt64LittleEndian(stop.AsSpan(12), created);
            BinaryPrimitives.WriteInt64LittleEndian(stop.AsSpan(20), exited);
            collector.HandleKernelProcessEvent(2, 2, child.Id, stop, exited);
            TelemetryProcessRecord confirmed = Assert.Single(collector.DrainOrGetSince(0).Processes);
            Assert.False(confirmed.IsAlive);
            Assert.Equal(0, confirmed.ExitCode);
            Assert.Equal(ChildKey, confirmed.ProcessStartKey);
            Assert.Equal(created, confirmed.StartedAtUtc.ToFileTime());
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
            }
        }
    }

    [Theory]
    [InlineData(4)]
    [InlineData(8)]
    public void RegistrySetValueOnlyUsesValidCurrentCapture(int pointerSize)
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        collector.RecordProcessStart(Actor, 0, Image, startedAtUtc: now, processStartKey: 21);
        SetValue(0, 4);
        SetValue(0, 0);
        SetValue(0, 2);
        SetValue(0, 6);
        SetValue(1, 4);

        var format = SandvisorIpcJsonContext.Default.GuestTelemetryBatch;
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(collector.DrainOrGetSince(0), format);
        GuestTelemetryBatch batch = Assert.IsType<GuestTelemetryBatch>(JsonSerializer.Deserialize(wire, format));
        Assert.Equal(5, batch.Registry.Count);
        Assert.Equal("0x00000000 (0)", batch.Registry[0].ValueData);
        Assert.All(batch.Registry.Skip(1), item => Assert.Null(item.ValueData));

        void SetValue(byte version, ushort capturedSize)
        {
            using var payload = new MemoryStream();
            using var writer = new BinaryWriter(payload, Encoding.Unicode, leaveOpen: true);
            writer.Write(new byte[pointerSize]);
            writer.Write(0u);
            writer.Write(4u); // REG_DWORD
            writer.Write(4u);
            writer.Write(Encoding.Unicode.GetBytes("\\REGISTRY\\MACHINE\\Software\\Demo\0Feature\0"));
            writer.Write(capturedSize);
            writer.Write(new byte[capturedSize]);
            writer.Write(4u); // Previous value must never be used as a fallback.
            writer.Write(4u);
            writer.Write((ushort)4);
            writer.Write(1u);
            collector.HandleKernelRegistryEvent(5, version, Actor, 21, pointerSize, payload.ToArray(), now.AddMilliseconds(1).ToFileTime());
        }
    }

    [Fact]
    public void ReadFloodCannotDisplaceMutationsOrBreakOrderedFilePaging()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        collector.RecordProcessStart(Actor, 0, Image, processStartKey: 21);
        collector.ConfigureTelemetry(true, captureFileReads: true, observeEventLogAccess: false);

        const int mutations = KernelTelemetryCollector.MaxEventsPerCategory;
        const int reads = KernelTelemetryCollector.MaxQueuedFileReads;
        const int pageLimit = KernelTelemetryCollector.MaxDrainEventsPerCategory;
        const int overflow = 4;
        for (int i = 0; i < mutations; i++)
        {
            collector.RecordFileEvent("Modified", Document, Actor);
            if (i < reads + overflow)
            {
                collector.RecordFileEvent(TelemetryFileEvent.ReadRequestAction, Document, Actor);
            }
        }

        collector.RecordRegistryEvent("SetValue", @"\REGISTRY\MACHINE\Software\Demo", "Feature", null, Actor);
        GuestTelemetryBatch first = collector.DrainOrGetSince(0);
        Assert.Equal(pageLimit, first.Files.Count);
        Assert.Empty(first.Registry);
        Assert.Equal(first.Files, collector.DrainOrGetSince(0).Files);
        var files = new List<TelemetryFileEvent>(first.Files);
        GuestTelemetryBatch page = first;
        while (page.Files.Count == pageLimit)
        {
            long cursor = page.LastSequence;
            page = collector.DrainOrGetSince(cursor);
            Assert.True(page.LastSequence > cursor);
            Assert.InRange(page.Files.Count, 1, pageLimit);
            files.AddRange(page.Files);
        }

        // Only the four oldest reads are missing. Their sequence numbers stay reserved.
        Assert.Equal(Enumerable.Range(1, mutations + reads + overflow)
            .Where(n => n > 2 * overflow || n % 2 == 1).Select(n => (long)n),
            files.Select(file => file.Sequence));
        Assert.Equal(mutations, files.Count(file => file.Action == "Modified"));
        Assert.Equal(reads, files.Count(file => file.Action == TelemetryFileEvent.ReadRequestAction));
        Assert.Equal(files[^1].Sequence + 1, Assert.Single(page.Registry).Sequence);
        Assert.Empty(collector.DrainOrGetSince(page.LastSequence).Files);
    }

    [Fact]
    public void LateExecStartAndIoAreBoundToTheVerifiedJobLifetime()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        DateTimeOffset created = DateTimeOffset.UtcNow.AddSeconds(-1);
        collector.RegisterTrackedRootProcess(Actor, Image, isHeadlessExec: true);
        DateTimeOffset exited = DateTimeOffset.UtcNow;
        Assert.True(collector.TryDeferExecExit(Actor, 0, created, exited));
        collector.RecordProcessStart(Actor, 0, Image, startedAtUtc: created, processStartKey: 101);
        collector.RecordFileEvent("Modified", Document, Actor, timestampUtc: created.AddTicks(-1));
        collector.RecordFileEvent("Modified", Document, Actor, timestampUtc: created.AddMilliseconds(1));
        collector.RecordFileEvent("Modified", Document, Actor, timestampUtc: exited.AddTicks(1));
        collector.RecordProcessStop(Actor, 0, exited, 101);
        GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
        TelemetryProcessRecord process = Assert.Single(batch.Processes);
        Assert.Equal(created, process.StartedAtUtc);
        Assert.Equal(exited, process.ExitedAtUtc);
        Assert.Equal(101ul, Assert.Single(batch.Files).ProcessStartKey);
        Assert.False(collector.IsPidTracked(Actor));
    }

    [Fact]
    public void ReusedPidCannotInheritACompletedCommandWhileWaitingForItsStop()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        DateTimeOffset created = DateTimeOffset.UtcNow.AddSeconds(-1);
        collector.RegisterTrackedRootProcess(Actor, Image, isHeadlessExec: true);
        DateTimeOffset exited = DateTimeOffset.UtcNow;
        Assert.True(collector.TryDeferExecExit(Actor, 0, created, exited));
        collector.RecordProcessStart(Actor, 0, Image, startedAtUtc: created, processStartKey: 101);
        collector.RecordProcessStart(Actor, 0, @"C:\Demo\New.exe",
            startedAtUtc: exited.AddMilliseconds(1), processStartKey: 102);
        collector.RecordFileEvent("Modified", Destination, Actor, timestampUtc: exited.AddMilliseconds(2));
        GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
        Assert.Empty(batch.Files);
        Assert.Equal(exited, Assert.Single(batch.Processes).ExitedAtUtc);
    }

    [Fact]
    public void EventLogOptionRetainsOnlyDirectReadAndDeleteForTrackedActors()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        collector.RecordProcessStart(Actor, 0, Image, processStartKey: 25);
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\winevt\Logs");
        string log = Path.Combine(directory, "Example.evtx");
        collector.ConfigureTelemetry(true, captureFileReads: true, observeEventLogAccess: false);
        collector.RecordFileEvent(TelemetryFileEvent.ReadRequestAction, log, Actor);
        collector.RecordFileEvent("Deleted", log, Actor);
        collector.ConfigureTelemetry(true, captureFileReads: false, observeEventLogAccess: true);
        collector.RecordFileEvent(TelemetryFileEvent.ReadRequestAction, log, Actor + 1);
        collector.RecordFileEvent("Deleted", Path.Combine(directory, @"nested\Example.evtx"), Actor);
        collector.RecordFileEvent("Modified", log, Actor);
        collector.RecordFileEvent(TelemetryFileEvent.ReadRequestAction, Document, Actor);
        collector.RecordFileEvent(TelemetryFileEvent.ReadRequestAction, log, Actor);
        collector.RecordFileEvent("Deleted", log, Actor);
        collector.SetTelemetryEnabled(false);
        collector.SetTelemetryEnabled(true);
        collector.RecordFileEvent(TelemetryFileEvent.ReadRequestAction, log, Actor);
        collector.RecordFileEvent("Deleted", log, Actor);
        GuestTelemetryBatch batch = collector.DrainOrGetSince(0);
        Assert.Equal([TelemetryFileEvent.ReadRequestAction, "Deleted"], batch.Files.Select(file => file.Action));
    }

    // Synthetic kernel-file payloads with one FileObject, no FileKey and a default open-only disposition.
    private static byte[] FileRecord(ushort id, byte version, int width, string? name, uint disposition = 1)
    {
        int fileObject = (id is 15 or 16 ? 8 : 0) + (version == 0 ? 2 * width : width);
        int tail = fileObject + width;
        if (id == 27)
        {
            tail += 2 * width;
        }
        else if (id is 14 or 15 or 16)
        {
            tail += width;
        }
        tail += version == 0 ? 0 : 4;
        int header = tail + (id switch { 14 => 0, 27 => 4, _ => 12 });
        byte[] bytes = new byte[header + (name is null ? 0 : (name.Length + 1) * 2)];
        bytes[fileObject] = 11;
        if (id is 12 or 15 or 16)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(tail), id == 12 ? disposition << 24 : 16u);
        }
        if (name is not null)
        {
            Encoding.Unicode.GetBytes(name, bytes.AsSpan(header));
        }
        return bytes;
    }
}
