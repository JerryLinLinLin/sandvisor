using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Storage;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class VhdxStorageIntegrationTests : IDisposable
{
    private const ulong TestVhdxVirtualSizeBytes = 16UL * 1024 * 1024;
    private const uint TestVhdxBlockSizeBytes = 1 * 1024 * 1024;

    private readonly string _tempRoot;
    private readonly VhdxManager _vhdxManager = new();

    public VhdxStorageIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorVhdxTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void DifferencingChainEnforcesParentReadOnlyLockAndResolvesThreeLevels()
    {
        string basePath = Path.Combine(_tempRoot, "base", "win11-base.vhdx");
        string templatePath = Path.Combine(_tempRoot, "templates", "dev-template.vhdx");
        string instancePath = Path.Combine(_tempRoot, "instances", "ephemeral-01.vhdx");

        _vhdxManager.CreateDynamicBaseVhdx(basePath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);

        Assert.True(File.Exists(basePath));
        Assert.Null(_vhdxManager.GetParentPath(basePath));

        (ulong virtualSize, ulong physicalSize) = _vhdxManager.GetDiskSizeInfo(basePath);
        Assert.Equal(TestVhdxVirtualSizeBytes, virtualSize);
        Assert.True(physicalSize > 0);
        Assert.False(IsReadOnly(basePath));

        _vhdxManager.CreateDifferencingVhdx(templatePath, basePath);

        Assert.True(File.Exists(templatePath));
        Assert.True(IsReadOnly(basePath));
        Assert.False(IsReadOnly(templatePath));
        Assert.Equal(
            Path.GetFullPath(basePath),
            _vhdxManager.GetParentPath(templatePath),
            StringComparer.OrdinalIgnoreCase);

        _vhdxManager.CreateDifferencingVhdx(instancePath, templatePath);

        Assert.True(File.Exists(instancePath));
        Assert.True(IsReadOnly(templatePath));
        Assert.False(IsReadOnly(instancePath));

        IReadOnlyList<string> chain = _vhdxManager.ResolveParentChain(instancePath);
        Assert.Equal(3, chain.Count);
        Assert.Equal(Path.GetFullPath(instancePath), chain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(templatePath), chain[1], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(basePath), chain[2], StringComparer.OrdinalIgnoreCase);

        _vhdxManager.DeleteEphemeralDisk(instancePath);

        Assert.False(File.Exists(instancePath));
        Assert.True(File.Exists(templatePath));
        Assert.True(File.Exists(basePath));
    }

    [Fact]
    public void SnapshotFreezeAndRollbackRebranchActiveDifferencingDisk()
    {
        string basePath = Path.Combine(_tempRoot, "base.vhdx");
        string templatePath = Path.Combine(_tempRoot, "template.vhdx");
        string activePath = Path.Combine(_tempRoot, "active", "instance.vhdx");
        string snapshot1Path = Path.Combine(_tempRoot, "snapshots", "snap-01.vhdx");
        string snapshot2Path = Path.Combine(_tempRoot, "snapshots", "snap-02.vhdx");

        _vhdxManager.CreateDynamicBaseVhdx(basePath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);
        _vhdxManager.CreateDifferencingVhdx(templatePath, basePath);
        _vhdxManager.CreateDifferencingVhdx(activePath, templatePath);

        // Freeze active layer into snapshot1 in a different directory and spawn a fresh active child.
        _vhdxManager.CreateSnapshot(activePath, snapshot1Path, activePath);

        Assert.True(File.Exists(snapshot1Path));
        Assert.True(IsReadOnly(snapshot1Path));
        Assert.True(File.Exists(activePath));
        Assert.False(IsReadOnly(activePath));

        IReadOnlyList<string> chainAfterSnap1 = _vhdxManager.ResolveParentChain(activePath);
        Assert.Equal(4, chainAfterSnap1.Count);
        Assert.Equal(Path.GetFullPath(activePath), chainAfterSnap1[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(snapshot1Path), chainAfterSnap1[1], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(templatePath), chainAfterSnap1[2], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(basePath), chainAfterSnap1[3], StringComparer.OrdinalIgnoreCase);

        // Create a second snapshot layer on top of snapshot1.
        _vhdxManager.CreateSnapshot(activePath, snapshot2Path, activePath);

        IReadOnlyList<string> chainAfterSnap2 = _vhdxManager.ResolveParentChain(activePath);
        Assert.Equal(5, chainAfterSnap2.Count);
        Assert.Equal(Path.GetFullPath(snapshot2Path), chainAfterSnap2[1], StringComparer.OrdinalIgnoreCase);

        // Rollback active disk to snapshot1: discards current active diff and creates a new child of snapshot1.
        _vhdxManager.RollbackToSnapshot(activePath, snapshot1Path, activePath);

        Assert.True(File.Exists(activePath));
        Assert.False(IsReadOnly(activePath));
        Assert.True(IsReadOnly(snapshot1Path));

        IReadOnlyList<string> chainAfterRollback = _vhdxManager.ResolveParentChain(activePath);
        Assert.Equal(4, chainAfterRollback.Count);
        Assert.Equal(Path.GetFullPath(activePath), chainAfterRollback[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(snapshot1Path), chainAfterRollback[1], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(templatePath), chainAfterRollback[2], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(basePath), chainAfterRollback[3], StringComparer.OrdinalIgnoreCase);

        // DeleteEphemeralDisk removes both writable active disks and read-only orphaned snapshots cleanly.
        _vhdxManager.DeleteEphemeralDisk(activePath);
        _vhdxManager.DeleteEphemeralDisk(snapshot2Path);

        Assert.False(File.Exists(activePath));
        Assert.False(File.Exists(snapshot2Path));
        Assert.True(File.Exists(snapshot1Path));
    }

    [Fact]
    public async Task CompactOfflineRejectsReadOnlyParentVhdx()
    {
        string basePath = Path.Combine(_tempRoot, "compact-ro-base.vhdx");
        string activePath = Path.Combine(_tempRoot, "compact-ro-active.vhdx");

        _vhdxManager.CreateDynamicBaseVhdx(basePath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);
        _vhdxManager.CreateDifferencingVhdx(activePath, basePath);

        // Read-only parent disks must never be compacted.
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _vhdxManager.CompactOfflineAsync(basePath, TestContext.Current.CancellationToken));
    }

    [Fact]
    [Trait("Category", "PrivilegedHyperV")]
    public async Task CompactOfflineCompactsWritableDifferencingDiskCleanly()
    {
        string basePath = Path.Combine(_tempRoot, "compact-base.vhdx");
        string activePath = Path.Combine(_tempRoot, "compact-active.vhdx");

        _vhdxManager.CreateDynamicBaseVhdx(basePath, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);
        _vhdxManager.CreateDifferencingVhdx(activePath, basePath);

        long savedBytes = await _vhdxManager.CompactOfflineAsync(
            activePath,
            TestContext.Current.CancellationToken);

        Assert.True(savedBytes >= 0);
        IReadOnlyList<string> chain = _vhdxManager.ResolveParentChain(activePath);
        Assert.Equal(2, chain.Count);
        Assert.Equal(Path.GetFullPath(activePath), chain[0], StringComparer.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(basePath), chain[1], StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Category", "PrivilegedHyperV")]
    public async Task VolumeReaderReturnsTheSameBytesAsNormalFileReads()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string vhdxPath = Path.Combine(_tempRoot, "reader.vhdx");
        _vhdxManager.CreateDynamicBaseVhdx(vhdxPath, 256UL * 1024 * 1024, TestVhdxBlockSizeBytes);
        await FormatNtfsAsync(vhdxPath, ct);

        HashSet<string> transformedFiles;
        using (ReadOnlyVhdxVolumeMount writable = await ReadOnlyVhdxVolumeMount.AttachReadWriteAsync(vhdxPath, ct))
        {
            transformedFiles = await CreateSampleFilesAsync(writable.VolumeRootPath, ct);
        }

        using ReadOnlyVhdxVolumeMount mount = await ReadOnlyVhdxVolumeMount.AttachAsync(vhdxPath, ct);
        using var reader = new NtfsVolumeReader(mount.VolumeRootPath);
        int residentFiles = 0;
        int extentFiles = 0;
        string sampleDir = Path.Combine(mount.VolumeRootPath, "samples");
        foreach (string path in Directory.GetFiles(sampleDir))
        {
            string name = Path.GetFileName(path);
            byte[] expected = await File.ReadAllBytesAsync(path, ct);
            using Stream stream = reader.OpenRead(path);
            Assert.Equal(expected.Length, stream.Length);
            byte[] actual = new byte[expected.Length];
            stream.ReadExactly(actual);
            Assert.True(expected.AsSpan().SequenceEqual(actual), $"'{name}' was read incorrectly.");
            Assert.Equal(0, stream.Read(new byte[1]));

            // Parsers jump around in the file.
            foreach (int start in new[] { expected.Length / 2, 0, Math.Max(0, expected.Length - 10), expected.Length / 3 })
            {
                int count = Math.Min(100_000, expected.Length - start);
                stream.Position = start;
                stream.ReadExactly(actual, 0, count);
                Assert.True(expected.AsSpan(start, count).SequenceEqual(actual.AsSpan(0, count)), $"'{name}' at {start} was read incorrectly.");
            }

            // Everything else must come from the volume handle, without opening the file.
            Assert.Equal(transformedFiles.Contains(name), stream is FileStream);
            residentFiles += stream is MemoryStream ? 1 : 0;
            extentFiles += stream is NtfsExtentStream ? 1 : 0;
        }

        Assert.True(residentFiles > 5, $"Only {residentFiles} files were stored in their record.");
        Assert.True(extentFiles > 5, $"Only {extentFiles} files were stored in clusters.");
        using (Stream otherCase = reader.OpenRead(Path.Combine(sampleDir, "TINY.TXT")))
        {
            Assert.Equal(4, otherCase.Length);
        }

        using (Stream shortName = reader.OpenRead(Path.Combine(sampleDir, "SPREAD~1.BIN")))
        {
            Assert.Equal(300, shortName.Length);
        }

        Assert.Throws<FileNotFoundException>(() => reader.OpenRead(Path.Combine(sampleDir, "missing.bin")));
        Assert.Throws<IOException>(() => reader.OpenRead(Path.Combine(mount.VolumeRootPath, "link.txt")));
    }

    [Fact]
    [Trait("Category", "PrivilegedHyperV")]
    public async Task OfflineScanAndExportReadGuestFilesThroughTheVolume()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string templatePath = Path.Combine(_tempRoot, "scan-template.vhdx");
        string activePath = Path.Combine(_tempRoot, "scan-active.vhdx");
        byte[] agent = RandomNumberGenerator.GetBytes(200_000);
        byte[] dropped = RandomNumberGenerator.GetBytes(300_000);
        DateTimeOffset startedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-1);
        _vhdxManager.CreateDynamicBaseVhdx(templatePath, 256UL * 1024 * 1024, TestVhdxBlockSizeBytes);
        await FormatNtfsAsync(templatePath, ct);
        using (ReadOnlyVhdxVolumeMount template = await ReadOnlyVhdxVolumeMount.AttachReadWriteAsync(templatePath, ct))
        {
            string desktop = Path.Combine(template.VolumeRootPath, "Users", "admin", "Desktop");
            Directory.CreateDirectory(desktop);
            await File.WriteAllBytesAsync(Path.Combine(desktop, "agent.exe"), agent, ct);
            await File.WriteAllTextAsync(Path.Combine(desktop, "notes.txt"), "before", ct);
        }

        _vhdxManager.CreateDifferencingVhdx(activePath, templatePath);
        using (ReadOnlyVhdxVolumeMount active = await ReadOnlyVhdxVolumeMount.AttachReadWriteAsync(activePath, ct))
        {
            string desktop = Path.Combine(active.VolumeRootPath, "Users", "admin", "Desktop");
            await File.WriteAllBytesAsync(Path.Combine(desktop, "dropped.bin"), dropped, ct);
            await File.WriteAllTextAsync(Path.Combine(desktop, "notes.txt"), "changed by the guest", ct);
        }

        OfflineDiffResult diff = await new VhdxOfflineDiffer().ScanVhdxDiffAsync(
            activePath,
            templatePath,
            startedAtUtc,
            guestAgentExecutablePath: @"C:\Users\admin\Desktop\agent.exe",
            expectedGuestAgentSha256: Convert.ToHexStringLower(SHA256.HashData(agent)),
            cancellationToken: ct);

        Assert.Equal(0, diff.UnreadableFileCount);
        Assert.False(diff.GuestAgentBinaryTampered, diff.GuestAgentBinaryTamperDetail);
        Assert.Equal(
            [
                (@"C:\Users\admin\Desktop\dropped.bin", "Created", Convert.ToHexStringLower(SHA256.HashData(dropped))),
                (@"C:\Users\admin\Desktop\notes.txt", "Modified", Convert.ToHexStringLower(SHA256.HashData("changed by the guest"u8))),
            ],
            diff.Files.OrderBy(f => f.Path, StringComparer.Ordinal).Select(f => (f.Path, f.Action, f.Sha256!)));

        // The export of a stopped sandbox uses the same reader.
        using IOfflineVolumeMount export = await SandboxTelemetryCoordinator.AttachVhdxReadOnlyAsync(activePath, ct);
        using Stream exported = export.OpenRead(Path.Combine(export.VolumeRootPath, "Users", "admin", "Desktop", "dropped.bin"));
        Assert.IsNotType<FileStream>(exported);
        byte[] exportedBytes = new byte[dropped.Length];
        exported.ReadExactly(exportedBytes);
        Assert.Equal(dropped, exportedBytes);
    }

    [Fact]
    public void VolumeThatCannotBeOpenedFailsForEachFile()
    {
        string volumeRoot = $@"\\?\Volume{{{Guid.NewGuid()}}}\";
        using var reader = new NtfsVolumeReader(volumeRoot);
        Assert.ThrowsAny<IOException>(() => reader.OpenRead(volumeRoot + "first.bin"));
        Assert.ThrowsAny<IOException>(() => reader.OpenRead(volumeRoot + "second.bin"));
    }

    [Fact]
    public void NtfsParsersRejectDamagedDataInsteadOfReadingWrongClusters()
    {
        const ulong FileId = 0x0005_0000_0000_0042;
        const int ClusterBytes = 4096;

        NtfsDataLocation valid = NtfsFileLayout.Parse(CreateLayout(FileId, 10_000, 9_000, [(2, 100), (3, 50)]), FileId, ClusterBytes);
        Assert.Equal(9_000, valid.ValidLength);
        Assert.Equal(
            [new NtfsExtent(0, 100 * ClusterBytes, 2 * ClusterBytes), new NtfsExtent(2 * ClusterBytes, 50 * ClusterBytes, ClusterBytes)],
            valid.Extents);

        // A hole, too few clusters, clusters in the wrong order, an overflowing cluster and another file's answer.
        AssertRejected(CreateLayout(FileId, 10_000, 9_000, [(2, -1), (3, 50)]), FileId);
        AssertRejected(CreateLayout(FileId, 10_000, 9_000, [(2, 100)]), FileId);
        AssertRejected(CreateLayout(FileId, 10_000, 9_000, [(2, 100), (1, 50)]), FileId);
        AssertRejected(CreateLayout(FileId, 10_000, 9_000, [(3, long.MaxValue / 2)]), FileId);
        AssertRejected(CreateLayout(FileId, 10_000, 9_000, [(3, 100)]), FileId + 1);

        // Any cut-off answer and any damaged offset ends in an I/O error, never in an invalid memory access.
        byte[] layout = CreateLayout(FileId, 10_000, 9_000, [(2, 100), (3, 50)]);
        for (int length = 0; length < layout.Length; length += 4)
        {
            AssertRejected(layout.AsSpan(0, length).ToArray(), FileId);
        }

        // A file that Windows stored in pieces still fills the caller's buffer, because scans check the header in
        // their first read. Everything after the valid length reads as zeros.
        byte[] volume = RandomNumberGenerator.GetBytes(8 * ClusterBytes);
        string volumePath = Path.Combine(_tempRoot, "pieces.img");
        File.WriteAllBytes(volumePath, volume);
        NtfsDataLocation pieces = NtfsFileLayout.Parse(CreateLayout(FileId, 12_000, 11_000, [(1, 6), (2, 1), (3, 4)]), FileId, ClusterBytes);
        byte[] expected =
        [
            .. volume.AsSpan(6 * ClusterBytes, ClusterBytes),
            .. volume.AsSpan(ClusterBytes, ClusterBytes),
            .. volume.AsSpan(4 * ClusterBytes, 11_000 - (2 * ClusterBytes)),
            .. new byte[1_000],
        ];
        using (SafeFileHandle volumeHandle = File.OpenHandle(volumePath))
        using (var stream = new NtfsExtentStream(volumeHandle, bytesPerSector: 512, pieces))
        {
            byte[] actual = new byte[64 * 1024];
            Assert.Equal(expected.Length, stream.Read(actual));
            Assert.Equal(expected, actual.AsSpan(0, expected.Length).ToArray());
            stream.Position = 5_000;
            Assert.Equal(6_500, stream.Read(actual.AsSpan(0, 6_500)));
            Assert.Equal(expected.AsSpan(5_000, 6_500).ToArray(), actual.AsSpan(0, 6_500).ToArray());
        }

        // Small files live in the record. On disk, the last two bytes of each 512-byte block are replaced.
        byte[] content = RandomNumberGenerator.GetBytes(600);
        byte[] record = CreateFileRecord(FileId, content);
        Assert.True(NtfsFileRecord.TryGetResidentData(record.ToArray(), FileId, out byte[] plainForm));
        Assert.Equal(content, plainForm);
        byte[] diskForm = record.ToArray();
        for (int block = 1; block <= 2; block++)
        {
            diskForm.AsSpan((block * 512) - 2, 2).CopyTo(diskForm.AsSpan(48 + (block * 2)));
            diskForm.AsSpan(48, 2).CopyTo(diskForm.AsSpan((block * 512) - 2));
        }

        Assert.True(NtfsFileRecord.TryGetResidentData(diskForm, FileId, out byte[] restored));
        Assert.Equal(content, restored);
        for (int i = 0; i < 80; i++)
        {
            byte[] damaged = record.ToArray();
            damaged[i] ^= 0xFF;
            Exception? error = Record.Exception(() => NtfsFileRecord.TryGetResidentData(damaged, FileId, out _));
            Assert.True(error is null or IOException, $"Byte {i} caused {error}.");
        }

        static void AssertRejected(byte[] layout, ulong fileId) =>
            Assert.Throws<IOException>(() => NtfsFileLayout.Parse(layout, fileId, ClusterBytes));
    }

    public void Dispose()
    {
        TestFsHelpers.CleanupDirectory(_tempRoot);
    }

    private static bool IsReadOnly(string path)
    {
        return (File.GetAttributes(path) & FileAttributes.ReadOnly) != 0;
    }

    private async Task FormatNtfsAsync(string vhdxPath, CancellationToken cancellationToken)
    {
        string scriptPath = Path.Combine(_tempRoot, "format.txt");
        string script = string.Join(
            "\r\n",
            $"select vdisk file=\"{vhdxPath}\"",
            "attach vdisk",
            "convert gpt",
            "create partition primary",
            "format quick fs=ntfs",
            "remove all noerr",
            "detach vdisk",
            "exit",
            string.Empty);
        await File.WriteAllTextAsync(scriptPath, script, Encoding.ASCII, cancellationToken);
        _ = await DiskpartRunner.RunScriptAsync(scriptPath, cancellationToken);
    }

    /// <summary>Returns the names of the files that NTFS does not store as they are.</summary>
    private static async Task<HashSet<string>> CreateSampleFilesAsync(string volumeRoot, CancellationToken cancellationToken)
    {
        string dir = Path.Combine(volumeRoot, "samples");
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, "empty.txt"), []);
        File.WriteAllText(Path.Combine(dir, "tiny.txt"), "tiny");
        File.WriteAllText(Path.Combine(dir, "样本 文件.txt"), "样本");
        File.WriteAllText(Path.Combine(volumeRoot, "target.txt"), "target");
        File.CreateSymbolicLink(Path.Combine(volumeRoot, "link.txt"), "target.txt");

        // Around the size where NTFS moves the content out of the file's record.
        for (int size = 400; size <= 760; size += 20)
        {
            File.WriteAllBytes(Path.Combine(dir, $"small-{size}.bin"), RandomNumberGenerator.GetBytes(size));
        }

        foreach (int size in new[] { 4095, 4096, 4097, 65536, 3_000_001 })
        {
            File.WriteAllBytes(Path.Combine(dir, $"clusters-{size}.bin"), RandomNumberGenerator.GetBytes(size));
        }

        // Two files that grow in turns get their clusters in many pieces.
        using (FileStream first = File.Create(Path.Combine(dir, "pieces-1.bin")))
        using (FileStream second = File.Create(Path.Combine(dir, "pieces-2.bin")))
        {
            for (int i = 0; i < 40; i++)
            {
                first.Write(RandomNumberGenerator.GetBytes(20_000));
                first.Flush(flushToDisk: true);
                second.Write(RandomNumberGenerator.GetBytes(20_000));
                second.Flush(flushToDisk: true);
            }
        }

        // The end was reserved but never written.
        using (FileStream reserved = File.Create(Path.Combine(dir, "reserved.bin")))
        {
            reserved.Write(RandomNumberGenerator.GetBytes(5000));
            reserved.Flush(flushToDisk: true);
            reserved.SetLength(300_000);
        }

        // Enough names and streams to spread the file over several records. The short name must find it, too.
        string spreadPath = Path.Combine(dir, "spread.bin");
        File.WriteAllBytes(spreadPath, RandomNumberGenerator.GetBytes(300));
        for (int i = 0; i < 40; i++)
        {
            File.WriteAllBytes($"{spreadPath}:stream{i}", RandomNumberGenerator.GetBytes(200));
        }

        _ = await DiskpartRunner.RunSystemToolAsync("fsutil.exe", ["file", "setshortname", spreadPath, "SPREAD~1.BIN"], cancellationToken);

        byte[] compressible = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("compressible text ", 20_000)));
        foreach (string name in new[] { "compressed.txt", "compactos.txt", "sparse.bin" })
        {
            File.WriteAllBytes(Path.Combine(dir, name), compressible);
        }

        _ = await DiskpartRunner.RunSystemToolAsync("compact.exe", ["/c", Path.Combine(dir, "compressed.txt")], cancellationToken);
        _ = await DiskpartRunner.RunSystemToolAsync("compact.exe", ["/c", "/exe:lzx", Path.Combine(dir, "compactos.txt")], cancellationToken);
        _ = await DiskpartRunner.RunSystemToolAsync("fsutil.exe", ["sparse", "setflag", Path.Combine(dir, "sparse.bin")], cancellationToken);
        _ = await DiskpartRunner.RunSystemToolAsync("fsutil.exe", ["sparse", "setrange", Path.Combine(dir, "sparse.bin"), "65536", "131072"], cancellationToken);
        return ["compressed.txt", "compactos.txt", "sparse.bin"];
    }

    /// <summary>An answer with a named stream first, then the file's data.</summary>
    private static byte[] CreateLayout(ulong fileId, long length, long validLength, (long NextCluster, long VolumeCluster)[] extents)
    {
        const int FileOffset = 16;
        const int NamedStreamOffset = 40;
        const int StreamBytes = 56;
        const int ExtentsOffset = 48;
        int informationOffset = ExtentsOffset + 24 + (extents.Length * 16);
        byte[] layout = new byte[FileOffset + NamedStreamOffset + StreamBytes + informationOffset + 24];
        Span<byte> output = layout;
        BinaryPrimitives.WriteInt32LittleEndian(output, 1);
        BinaryPrimitives.WriteInt32LittleEndian(output[4..], FileOffset);

        Span<byte> file = output[FileOffset..];
        BinaryPrimitives.WriteUInt64LittleEndian(file[16..], fileId);
        BinaryPrimitives.WriteInt32LittleEndian(file[28..], NamedStreamOffset);

        Span<byte> namedStream = file[NamedStreamOffset..];
        BinaryPrimitives.WriteInt32LittleEndian(namedStream[4..], StreamBytes);
        BinaryPrimitives.WriteInt32LittleEndian(namedStream[36..], 0x80);
        BinaryPrimitives.WriteInt32LittleEndian(namedStream[44..], 2);

        Span<byte> data = namedStream[StreamBytes..];
        BinaryPrimitives.WriteInt32LittleEndian(data[12..], ExtentsOffset);
        BinaryPrimitives.WriteInt64LittleEndian(data[24..], length);
        BinaryPrimitives.WriteInt32LittleEndian(data[32..], informationOffset);
        BinaryPrimitives.WriteInt32LittleEndian(data[36..], 0x80);
        BinaryPrimitives.WriteInt32LittleEndian(data[ExtentsOffset..], 3);
        BinaryPrimitives.WriteInt32LittleEndian(data[(ExtentsOffset + 8)..], extents.Length);
        for (int i = 0; i < extents.Length; i++)
        {
            BinaryPrimitives.WriteInt64LittleEndian(data[(ExtentsOffset + 24 + (i * 16))..], extents[i].NextCluster);
            BinaryPrimitives.WriteInt64LittleEndian(data[(ExtentsOffset + 32 + (i * 16))..], extents[i].VolumeCluster);
        }

        BinaryPrimitives.WriteInt64LittleEndian(data[(informationOffset + 16)..], validLength);
        return layout;
    }

    private static byte[] CreateFileRecord(ulong fileId, byte[] content)
    {
        const int AttributeOffset = 56;
        int attributeBytes = (24 + content.Length + 7) / 8 * 8;
        byte[] record = new byte[1024];
        "FILE"u8.CopyTo(record);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(4), 48);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(6), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(16), (ushort)(fileId >> 48));
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(20), AttributeOffset);
        BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(24), AttributeOffset + attributeBytes + 8);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(48), 0x1234);

        Span<byte> attribute = record.AsSpan(AttributeOffset);
        BinaryPrimitives.WriteInt32LittleEndian(attribute, 0x80);
        BinaryPrimitives.WriteInt32LittleEndian(attribute[4..], attributeBytes);
        BinaryPrimitives.WriteInt32LittleEndian(attribute[16..], content.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(attribute[20..], 24);
        content.CopyTo(attribute[24..]);
        BinaryPrimitives.WriteUInt32LittleEndian(attribute[attributeBytes..], uint.MaxValue);
        return record;
    }
}
