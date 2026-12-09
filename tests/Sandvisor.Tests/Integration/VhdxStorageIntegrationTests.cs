using Sandvisor.Core.Storage;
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

    public void Dispose()
    {
        CleanupDirectory(_tempRoot);
    }

    private static bool IsReadOnly(string path)
    {
        return (File.GetAttributes(path) & FileAttributes.ReadOnly) != 0;
    }

    private static void CleanupDirectory(string directoryPath)
    {
        if (!Directory.Exists(directoryPath))
        {
            return;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(directoryPath, "*", SearchOption.AllDirectories))
            {
                FileAttributes attributes = File.GetAttributes(file);
                if ((attributes & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(file, attributes & ~FileAttributes.ReadOnly);
                }
            }

            Directory.Delete(directoryPath, recursive: true);
        }
        catch (IOException)
        {
            // Best-effort cleanup if OS virtual disk handle teardown is still draining.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup.
        }
    }
}
