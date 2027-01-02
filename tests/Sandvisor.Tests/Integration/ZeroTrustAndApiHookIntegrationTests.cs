using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

/// <summary>
/// Real end-to-end integration tests for:
/// 1. Pure-C# user-mode <see cref="OfflineRegistryHiveDiffer"/> binary <c>regf</c> + <c>.LOG1</c>
///    <c>HvLE</c> Marvin32 dirty transaction log replay and adversarial corrupt/cyclic hive safety.
/// 2. Live C# <see cref="GuestApiHookManager"/> staging (multi-chunk 128 KiB + SHA-256 rejection) and
///    Early-Bird APC injection of native <c>Sandvisor.Hook.x64.dll</c> and <c>Sandvisor.Hook.x86.dll</c>
///    into BOTH <c>sv_poc_target_x64.exe</c> and <c>sv_poc_target_x86.exe</c> (WoW64), draining real
///    telemetry through <see cref="TelemetryStreamProtocol"/> into <see cref="SandboxTelemetryDatabase"/>.
/// </summary>
public sealed partial class ZeroTrustAndApiHookIntegrationTests : IAsyncDisposable
{
    private const uint CreateSuspendedFlag = 0x00000004u;
    private const uint CreateNoWindowFlag = 0x08000000u;
    private const uint WaitObject0 = 0x00000000u;
    private const uint InfiniteTimeout = 0xFFFF_FFFFu;

    private readonly List<string> _tempDirectories = [];
    private readonly List<string> _tempDbPaths = [];
    private readonly List<IDisposable> _disposables = [];

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoW
    {
        public uint Cb;
        public nint Reserved;
        public nint Desktop;
        public nint Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort CbReserved2;
        public nint Reserved2;
        public nint StdInput;
        public nint StdOutput;
        public nint StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint ProcessHandle;
        public nint ThreadHandle;
        public uint ProcessId;
        public uint ThreadId;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateProcessW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessW(
        string? applicationName,
        string? commandLine,
        nint processAttributes,
        nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint creationFlags,
        nint environment,
        string? currentDirectory,
        ref StartupInfoW startupInfo,
        out ProcessInformation processInformation);

    [LibraryImport("kernel32.dll", EntryPoint = "ResumeThread", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint ResumeThread(nint threadHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "WaitForSingleObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint WaitForSingleObject(nint handle, uint milliseconds);

    [LibraryImport("kernel32.dll", EntryPoint = "GetExitCodeProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(nint processHandle, out uint exitCode);

    [LibraryImport("kernel32.dll", EntryPoint = "TerminateProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateProcess(nint processHandle, uint exitCode);

    public ValueTask DisposeAsync()
    {
        for (int i = _disposables.Count - 1; i >= 0; i--)
        {
            try
            {
                _disposables[i].Dispose();
            }
            catch
            {
                // Best-effort cleanup.
            }
        }

        _disposables.Clear();

        for (int i = 0; i < _tempDbPaths.Count; i++)
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(_tempDbPaths[i]);
        }

        _tempDbPaths.Clear();

        for (int i = 0; i < _tempDirectories.Count; i++)
        {
            string dir = _tempDirectories[i];
            if (!Directory.Exists(dir))
            {
                continue;
            }

            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    Directory.Delete(dir, recursive: true);
                    break;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Thread.Sleep(50);
                }
            }
        }

        _tempDirectories.Clear();
        return ValueTask.CompletedTask;
    }

    [Fact]
    public void OfflineRegistryHiveDifferReplaysRealHvleLogDetectsPersistenceAndResistsCorruptCyclicHives()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = CreateTempWorkspace("SandvisorRegfDiff");
        string templateRoot = Path.Combine(workspace, "template-vol");
        string activeRoot = Path.Combine(workspace, "active-vol");
        string templateUserDir = Path.Combine(templateRoot, "Users", "admin");
        string activeUserDir = Path.Combine(activeRoot, "Users", "admin");
        Directory.CreateDirectory(templateUserDir);
        Directory.CreateDirectory(activeUserDir);

        // 1. Build real binary baseline REGF hive (clean: PrimarySeq == SecondarySeq == 10)
        //    containing Software\Microsoft\Windows\CurrentVersion\Run\BaselineAgent = C:\Apps\clean.exe.
        byte[] baselineHive = HookTestPayloads.BuildMinimalRunHive(
            primarySeq: 10u,
            secondarySeq: 10u,
            ("BaselineAgent", @"C:\Apps\clean.exe"));
        string templateNtUserPath = Path.Combine(templateUserDir, "NTUSER.DAT");
        File.WriteAllBytes(templateNtUserPath, baselineHive);

        // 2. Build real dirty active REGF hive (PrimarySeq=11 != SecondarySeq=10) whose on-disk hbin
        //    STILL contains the stale baseline bytes, paired with a real .LOG1 HvLE transaction log
        //    (with valid Marvin32 Hash1 & Hash2) that mutates BaselineAgent AND adds DroppedBeacon!
        byte[] dirtyBaseHive = HookTestPayloads.BuildMinimalRunHive(
            primarySeq: 11u,
            secondarySeq: 10u,
            ("BaselineAgent", @"C:\Apps\clean.exe"));
        byte[] replayedTargetHive = HookTestPayloads.BuildMinimalRunHive(
            primarySeq: 11u,
            secondarySeq: 11u,
            ("BaselineAgent", @"C:\Users\admin\AppData\Local\hijacked-agent.exe"),
            ("DroppedBeacon", @"C:\Users\admin\AppData\Local\beacon-persist.exe"));

        byte[] dirtyHbinPage = replayedTargetHive[4096..8192];
        byte[] hvleLog1 = HookTestPayloads.BuildValidHvleLog1(sequenceNumber: 11u, hiveBinsDataSize: 4096u, dirtyPageOffset: 0u, dirtyPageBytes: dirtyHbinPage);

        string activeNtUserPath = Path.Combine(activeUserDir, "NTUSER.DAT");
        File.WriteAllBytes(activeNtUserPath, dirtyBaseHive);
        File.WriteAllBytes(activeNtUserPath + ".LOG1", hvleLog1);

        // 3. Run pure-C# OfflineRegistryHiveDiffer across baseline vs active volumes.
        OfflineRegistryDiffResult diff = OfflineRegistryHiveDiffer.DiffMountedVolumes(
            templateVolumeRoot: templateRoot,
            activeVolumeRoot: activeRoot,
            guestAgentServiceName: null,
            cancellationToken: ct);

        Assert.Equal(1, diff.ReplayedDirtyHiveCount);
        Assert.Equal(2, diff.Entries.Count);

        OfflineRegistryDiffEntry modifiedEntry = Assert.Single(
            diff.Entries,
            e => string.Equals(e.ValueName, "BaselineAgent", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Modified", modifiedEntry.Action);
        Assert.True(modifiedEntry.IsPersistence);
        Assert.Equal(@"HKU\admin\Software\Microsoft\Windows\CurrentVersion\Run", modifiedEntry.KeyPath);
        Assert.Equal(@"C:\Apps\clean.exe", modifiedEntry.PreviousValue);
        Assert.Equal(@"C:\Users\admin\AppData\Local\hijacked-agent.exe", modifiedEntry.CurrentValue);

        OfflineRegistryDiffEntry addedEntry = Assert.Single(
            diff.Entries,
            e => string.Equals(e.ValueName, "DroppedBeacon", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Added", addedEntry.Action);
        Assert.True(addedEntry.IsPersistence);
        Assert.Equal(@"HKU\admin\Software\Microsoft\Windows\CurrentVersion\Run", addedEntry.KeyPath);
        Assert.Null(addedEntry.PreviousValue);
        Assert.Equal(@"C:\Users\admin\AppData\Local\beacon-persist.exe", addedEntry.CurrentValue);

        // 4. Adversarial fuzzing: truncated, corrupted signature, tampered HvLE hash, out-of-bounds offsets,
        //    and cyclic nk -> lf -> self nk + ri -> ri loops MUST NEVER crash, hang, or OOM!
        string fuzzRoot = Path.Combine(workspace, "fuzz-vol");
        string fuzzConfigDir = Path.Combine(fuzzRoot, "Windows", "System32", "config");
        string fuzzUserDir = Path.Combine(fuzzRoot, "Users", "malicious");
        Directory.CreateDirectory(fuzzConfigDir);
        Directory.CreateDirectory(fuzzUserDir);

        // (a) Truncated hive
        string truncatedPath = Path.Combine(workspace, "truncated.dat");
        File.WriteAllBytes(truncatedPath, [0x72, 0x65, 0x67, 0x66, 0x01, 0x00]);
        Assert.Null(OfflineRegistryHiveDiffer.LoadHiveWithDirtyLogReplay(truncatedPath, out bool replayedTrunc));
        Assert.False(replayedTrunc);

        // (b) Dirty hive with tampered Marvin32 Hash1 in .LOG1 -> replay rejected cleanly without throwing.
        string badHashHivePath = Path.Combine(workspace, "badhash.dat");
        File.WriteAllBytes(badHashHivePath, dirtyBaseHive);
        byte[] tamperedLog = (byte[])hvleLog1.Clone();
        tamperedLog[512 + 0x18] ^= 0xFF; // flip byte inside Hash1
        File.WriteAllBytes(badHashHivePath + ".LOG1", tamperedLog);
        byte[]? loadedNoReplay = OfflineRegistryHiveDiffer.LoadHiveWithDirtyLogReplay(badHashHivePath, out bool replayedTampered);
        Assert.NotNull(loadedNoReplay);
        Assert.False(replayedTampered);

        // (c) Cyclic nk -> lf -> root nk self-loop in SOFTWARE hive + cyclic ri -> ri list in NTUSER.DAT.
        byte[] cyclicNkHive = HookTestPayloads.BuildCyclicSubkeyHive(useRiCycle: false);
        byte[] cyclicRiHive = HookTestPayloads.BuildCyclicSubkeyHive(useRiCycle: true);
        File.WriteAllBytes(Path.Combine(fuzzConfigDir, "SOFTWARE"), cyclicNkHive);
        File.WriteAllBytes(Path.Combine(fuzzUserDir, "NTUSER.DAT"), cyclicRiHive);

        // (d) Corrupted SYSTEM hive with int.MinValue cell size and invalid root offset.
        byte[] corruptSystemHive = new byte[8192];
        BinaryPrimitives.WriteUInt32LittleEndian(corruptSystemHive.AsSpan(0, 4), 0x66676572u); // "regf"
        BinaryPrimitives.WriteUInt32LittleEndian(corruptSystemHive.AsSpan(0x24, 4), 0x20u);
        BinaryPrimitives.WriteUInt32LittleEndian(corruptSystemHive.AsSpan(0x28, 4), 4096u);
        BinaryPrimitives.WriteInt32LittleEndian(corruptSystemHive.AsSpan(4096 + 0x20, 4), int.MinValue);
        File.WriteAllBytes(Path.Combine(fuzzConfigDir, "SYSTEM"), corruptSystemHive);

        OfflineRegistryHiveDiffer.VolumeRegistrySnapshot fuzzSnapshot = OfflineRegistryHiveDiffer.CaptureVolumeSnapshot(
            fuzzRoot,
            guestAgentServiceName: "SandvisorAgent",
            cancellationToken: ct);
        Assert.NotNull(fuzzSnapshot);
        Assert.Equal(0, fuzzSnapshot.ReplayedDirtyHiveCount);
    }

    [Fact]
    public async Task GuestApiHookManagerInjectsX64AndX86Wow64TargetsAndPersistsEndToEndSqliteTelemetry()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hookReleaseDir = LocateHookReleaseDirectory();

        string hookX64Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);
        string targetX64Src = Path.Combine(hookReleaseDir, "sv_poc_target_x64.exe");
        string targetX86Src = Path.Combine(hookReleaseDir, "sv_poc_target_x86.exe");
        string opensslX64Src = Path.Combine(hookReleaseDir, "sv_test_openssl_x64.dll");
        string nssX64Src = Path.Combine(hookReleaseDir, "sv_test_nss_x64.dll");
        string opensslX86Src = Path.Combine(hookReleaseDir, "sv_test_openssl_x86.dll");
        string nssX86Src = Path.Combine(hookReleaseDir, "sv_test_nss_x86.dll");

        string[] requiredBinaries =
        [
            hookX64Src, hookX86Src,
            targetX64Src, targetX86Src,
            opensslX64Src, nssX64Src,
            opensslX86Src, nssX86Src,
        ];
        foreach (string binary in requiredBinaries)
        {
            Assert.True(File.Exists(binary), $"Required compiled hook verification binary not found: '{binary}'.");
        }

        string workspace = CreateTempWorkspace("SandvisorLiveHookE2E");
        string stagingDir = Path.Combine(workspace, "hook-staging");
        string memCapDir = Path.Combine(workspace, "mem-captures");
        string targetRunDir = Path.Combine(workspace, "targets");
        Directory.CreateDirectory(targetRunDir);

        // Copy targets + sibling test OpenSSL/NSS DLLs into isolated temp directory.
        string targetX64Path = CopyInto(targetX64Src, targetRunDir);
        string targetX86Path = CopyInto(targetX86Src, targetRunDir);
        _ = CopyInto(opensslX64Src, targetRunDir);
        _ = CopyInto(nssX64Src, targetRunDir);
        _ = CopyInto(opensslX86Src, targetRunDir);
        _ = CopyInto(nssX86Src, targetRunDir);

        var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorHookE2E_{Guid.NewGuid():N}",
            enableEtwSession: false);
        _disposables.Add(collector);
        collector.SetTelemetryEnabled(true);

        var hookManager = new GuestApiHookManager(
            collector,
            logger: null,
            hookStagingDirectory: stagingDir,
            localFallbackDirectory: null,
            memoryCaptureDirectory: memCapDir);
        _disposables.Add(hookManager);

        // 1. Verify SHA-256 mismatch rejection via StageHookBinaryChunk, then stage BOTH x64 & x86 in 128 KiB chunks.
        byte[] hookX64Bytes = await File.ReadAllBytesAsync(hookX64Src, ct);
        byte[] hookX86Bytes = await File.ReadAllBytesAsync(hookX86Src, ct);
        string expectedX64Sha = Convert.ToHexStringLower(SHA256.HashData(hookX64Bytes));
        string expectedX86Sha = Convert.ToHexStringLower(SHA256.HashData(hookX86Bytes));

        _ = Assert.Throws<InvalidDataException>(() => StageIn128KiBChunks(
            hookManager,
            "x64",
            hookX64Bytes,
            expectedSha256: new string('0', 64)));

        StagedHookBinaryInfo stagedX64 = StageIn128KiBChunks(hookManager, "x64", hookX64Bytes, expectedX64Sha);
        StagedHookBinaryInfo stagedX86 = StageIn128KiBChunks(hookManager, "x86", hookX86Bytes, expectedX86Sha);

        Assert.Equal("x64", stagedX64.Architecture);
        Assert.Equal(expectedX64Sha, stagedX64.Sha256);
        Assert.StartsWith(stagingDir, stagedX64.StagedPath, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(stagedX64.StagedPath));

        Assert.Equal("x86", stagedX86.Architecture);
        Assert.Equal(expectedX86Sha, stagedX86.Sha256);
        Assert.StartsWith(stagingDir, stagedX86.StagedPath, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(stagedX86.StagedPath));

        hookManager.SetEnabled(true);
        Assert.True(hookManager.CanInjectNewProcesses);

        // 2. Run BOTH x64 AND x86 (WoW64) targets end-to-end and assert EVERY telemetry category,
        //    grandchild PID event, security signal, and extracted MZ payload artifact persists in SQLite!
        List<string> deferredBugDiagnostics = [];
        await RunTargetAndVerifyEndToEndSqliteAsync("x64", targetX64Path, targetRunDir, workspace, memCapDir, collector, hookManager, deferredBugDiagnostics, ct);
        await RunTargetAndVerifyEndToEndSqliteAsync("x86", targetX86Path, targetRunDir, workspace, memCapDir, collector, hookManager, deferredBugDiagnostics, ct);
        Assert.True(deferredBugDiagnostics.Count == 0, string.Join(Environment.NewLine, deferredBugDiagnostics));
    }

    private async Task RunTargetAndVerifyEndToEndSqliteAsync(
        string architecture,
        string targetExePath,
        string workingDirectory,
        string workspace,
        string memCapDir,
        KernelTelemetryCollector collector,
        GuestApiHookManager hookManager,
        List<string> deferredBugDiagnostics,
        CancellationToken ct)
    {
        string sandboxId = $"sbx-live-hook-{architecture}";
        string sandboxName = $"Live Hook E2E ({architecture})";
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sandboxId);
        _tempDbPaths.Add(dbPath);

        var db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance);
        _disposables.Add(db);

        // Advance past any prior events in the shared collector before starting this architecture's run.
        long drainCursor = 0;
        long? drainProcRev = null;
        while (true)
        {
            GuestTelemetryBatch stale = collector.DrainOrGetSince(drainCursor, $"hook-e2e-{architecture}", drainProcRev);
            drainProcRev = stale.ProcessRevision;
            if (stale.LastSequence <= drainCursor
                && stale.Files.Count == 0
                && (stale.ApiEvents is null || stale.ApiEvents.Count == 0)
                && (stale.SecuritySignals is null || stale.SecuritySignals.Count == 0))
            {
                break;
            }

            drainCursor = stale.LastSequence;
        }

        StartupInfoW si = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
        bool created = CreateProcessW(
            applicationName: targetExePath,
            commandLine: $"\"{targetExePath}\"",
            processAttributes: nint.Zero,
            threadAttributes: nint.Zero,
            inheritHandles: false,
            creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
            environment: nint.Zero,
            currentDirectory: workingDirectory,
            startupInfo: ref si,
            out ProcessInformation pi);
        int createErr = Marshal.GetLastPInvokeError();
        Assert.True(created, $"CreateProcessW({architecture}) failed with Win32 error {createErr}.");

        using var procHandle = new SafeKernelHandle(pi.ProcessHandle, ownsHandle: true);
        using var threadHandle = new SafeKernelHandle(pi.ThreadHandle, ownsHandle: true);
        int rootPid = unchecked((int)pi.ProcessId);

        collector.RegisterTrackedRootProcess(rootPid, targetExePath, $"\"{targetExePath}\"");

        bool resumed = false;
        try
        {
            HookInjectionResult injection = hookManager.TryInjectSuspendedProcess(
                rootPid,
                pi.ProcessHandle,
                pi.ThreadHandle);
            Assert.True(
                injection.Status == HookInjectionStatus.Injected,
                $"[{architecture}] Expected HookInjectionStatus.Injected, got {injection.Status} (reason={injection.Reason}).");

            // The session can read which user its process runs as, or every program would count as part of Windows.
            Assert.NotEqual(HookEvidence.RunsAsSystem, injection.Session!.Evidence.FindGap(DateTimeOffset.UtcNow));

            uint prevSuspend = ResumeThread(pi.ThreadHandle);
            Assert.NotEqual(0xFFFF_FFFFu, prevSuspend);
            resumed = true;

            // Continuously drain collector -> TelemetryStreamProtocol -> SandboxTelemetryDatabase while target runs
            // so the 8-thread stress phase (~14k events) never overflows collector's 20k bounded queue.
            DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(45);
            bool exited = false;
            while (DateTimeOffset.UtcNow < exitDeadline)
            {
                ct.ThrowIfCancellationRequested();
                DrainCollectorThroughWireProtocolIntoDb(collector, db, sandboxName, $"hook-e2e-{architecture}", ref drainCursor, ref drainProcRev);

                if (WaitForSingleObject(pi.ProcessHandle, 50u) == WaitObject0)
                {
                    exited = true;
                    break;
                }
            }

            Assert.True(exited, $"[{architecture}] Target process PID {rootPid} did not exit within 45s.");
            Assert.True(GetExitCodeProcess(pi.ProcessHandle, out uint exitCode));
            Assert.Equal(0u, exitCode);
        }
        finally
        {
            if (!resumed)
            {
                _ = TerminateProcess(pi.ProcessHandle, 1u);
            }
        }

        // Wait for HookRingConsumer to finish final tail-drain on both root and grandchild sessions.
        DateTimeOffset sessionDrainDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < sessionDrainDeadline)
        {
            DrainCollectorThroughWireProtocolIntoDb(collector, db, sandboxName, $"hook-e2e-{architecture}", ref drainCursor, ref drainProcRev);
            await Task.Delay(30, ct);
        }

        Assert.Equal(0, hookManager.ActiveSessionCount);
        DrainCollectorThroughWireProtocolIntoDb(collector, db, sandboxName, $"hook-e2e-{architecture}", ref drainCursor, ref drainProcRev);

        // Query persisted SQLite data directly via SandboxTelemetryDatabase!
        TelemetrySummaryResponse summary = db.GetSummary(
            sandboxNameOverride: sandboxName,
            isRunning: false,
            isMonitoringEnabled: true,
            canOfflineScan: false);

        Assert.True(summary.ApiCount > 50, $"[{architecture}] Expected > 50 persisted API events, got {summary.ApiCount}.");
        Assert.True(summary.SecuritySignalCount >= 5, $"[{architecture}] Expected >= 5 persisted security signals, got {summary.SecuritySignalCount}.");

        static bool HasApi(SandboxTelemetryDatabase database, string sbId, string apiName, string? search = null)
        {
            TelemetryPageResponse page = database.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: sbId,
                Tab: TelemetryPageTab.Api,
                Page: 1,
                PageSize: 50,
                SearchText: search,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, apiName)])));
            return page.TotalCount > 0;
        }

        // Query ALL persisted security_signals from SQLite directly (in addition to summary's top-100)
        // so we can verify every signal code AND verify whether summary.SecuritySignals was flooded.
        var allSignalCodes = new HashSet<string>(StringComparer.Ordinal);
        int unhookProtectTextCount = 0;
        var rawConnBuilder = new SqliteConnectionStringBuilder { DataSource = dbPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false };
        using (var rawConn = new SqliteConnection(rawConnBuilder.ToString()))
        {
            rawConn.Open();
            using SqliteCommand sigCmd = rawConn.CreateCommand();
            sigCmd.CommandText = "SELECT signal_code, COUNT(*) FROM security_signals GROUP BY signal_code;";
            using SqliteDataReader reader = sigCmd.ExecuteReader();
            while (reader.Read())
            {
                string code = reader.GetString(0);
                int count = reader.GetInt32(1);
                allSignalCodes.Add(code);
                if (string.Equals(code, "UnhookProtectText", StringComparison.Ordinal))
                {
                    unhookProtectTextCount = count;
                }
            }
        }

        // 1. Process APIs + Grandchild PID events
        Assert.True(HasApi(db, sandboxId, "NtCreateUserProcess"), $"[{architecture}] Missing NtCreateUserProcess.");
        Assert.True(HasApi(db, sandboxId, "CreateProcessInternalW"), $"[{architecture}] Missing CreateProcessInternalW.");
        Assert.True(HasApi(db, sandboxId, "NtResumeThread"), $"[{architecture}] Missing NtResumeThread.");

        TelemetryPageResponse grandchildApis = db.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Api,
            Page: 1,
            PageSize: 50,
            FilterGroup: new TelemetryFilterGroup(
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Pid", TelemetryFilterOperator.NotEquals, rootPid.ToString(CultureInfo.InvariantCulture))])));
        Assert.True(
            grandchildApis.TotalCount > 0,
            $"[{architecture}] Expected hooked API events from grandchild PID != {rootPid}, found 0.");
        Assert.True(
            HasApi(db, sandboxId, "NtCreateFile", search: "sv_grandchild_probe_marker"),
            $"[{architecture}] Expected grandchild NtCreateFile probe marker in api_events.");

        // 2. File + Tier B \\.\VBoxGuest root-device anti-VM signal
        Assert.True(HasApi(db, sandboxId, "NtCreateFile"), $"[{architecture}] Missing NtCreateFile.");
        Assert.True(
            allSignalCodes.Contains("AntiVmRootDevice"),
            $"[{architecture}] Missing AntiVmRootDevice. ringDrops={collector.HookRingDroppedCount}, apiCount={summary.ApiCount}, hasVBoxApi={HasApi(db, sandboxId, "NtCreateFile", "VBoxGuest")}, signals=[{string.Join(", ", allSignalCodes)}]");

        // 3. Memory (NtProtectVirtualMemory RW->RX + MemoryCapture extracted MZ payload artifact!)
        Assert.True(HasApi(db, sandboxId, "NtProtectVirtualMemory"), $"[{architecture}] Missing NtProtectVirtualMemory.");
        Assert.True(HasApi(db, sandboxId, "MemoryPayloadCapture"), $"[{architecture}] Missing MemoryPayloadCapture.");
        Assert.Contains("RwToRxUnpack", allSignalCodes);

        TelemetryPageResponse fileEventsPage = db.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Files,
            Page: 1,
            PageSize: 50,
            FilterGroup: new TelemetryFilterGroup(
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "MemoryCapture")])));
        TelemetryFileEvent memCaptureFile = Assert.Single(
            fileEventsPage.Files!,
            f => f.ProcessId == rootPid && f.Path.EndsWith(".pe.bin", StringComparison.OrdinalIgnoreCase));
        Assert.StartsWith(memCapDir, memCaptureFile.Path, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(memCaptureFile.Path), $"[{architecture}] MemoryCapture file missing on disk: {memCaptureFile.Path}");
        byte[] capturedPayload = await File.ReadAllBytesAsync(memCaptureFile.Path, ct);
        Assert.True(capturedPayload.Length >= 128);
        Assert.Equal((byte)'M', capturedPayload[0]);
        Assert.Equal((byte)'Z', capturedPayload[1]);
        Assert.Contains("SANDVISOR_RW_TO_RX_MEMORY_EXTRACT_TEST", Encoding.ASCII.GetString(capturedPayload), StringComparison.Ordinal);

        // 4. Crypto & TLS: Windows CNG + OpenSSL + Mozilla NSS
        Assert.True(HasApi(db, sandboxId, "BCryptHashData"), $"[{architecture}] Missing BCryptHashData.");
        Assert.True(HasApi(db, sandboxId, "BCryptEncrypt"), $"[{architecture}] Missing BCryptEncrypt.");
        Assert.True(HasApi(db, sandboxId, "SSL_set_tlsext_host_name", search: "api.sandvisor.test"), $"[{architecture}] Missing OpenSSL SSL_set_tlsext_host_name (api.sandvisor.test).");
        Assert.True(HasApi(db, sandboxId, "SSL_write"), $"[{architecture}] Missing OpenSSL SSL_write.");
        Assert.True(HasApi(db, sandboxId, "SSL_read"), $"[{architecture}] Missing OpenSSL SSL_read.");
        Assert.True(HasApi(db, sandboxId, "PR_Write"), $"[{architecture}] Missing Mozilla NSS PR_Write.");
        Assert.True(HasApi(db, sandboxId, "PR_Read"), $"[{architecture}] Missing Mozilla NSS PR_Read.");

        // 5. Anti-Evasion & Unhook
        Assert.True(HasApi(db, sandboxId, "GetSystemMetrics"), $"[{architecture}] Missing GetSystemMetrics.");
        Assert.True(HasApi(db, sandboxId, "GetSystemFirmwareTable"), $"[{architecture}] Missing GetSystemFirmwareTable.");
        Assert.True(HasApi(db, sandboxId, "IsDebuggerPresent"), $"[{architecture}] Missing IsDebuggerPresent.");
        Assert.True(HasApi(db, sandboxId, "NtOpenSection", search: "KnownDlls"), $"[{architecture}] Missing NtOpenSection (KnownDlls).");
        Assert.Contains("AntiRdpProbe", allSignalCodes);
        Assert.Contains("AntiVmFirmware", allSignalCodes);
        Assert.Contains("AntiDebugQuery", allSignalCodes);
        Assert.Contains("KnownDllsNtdllOpen", allSignalCodes);

        // 5b. Verify Compact Binary TLV v2 decoded ArgumentsSummary strings on live hooked events!
        Assert.True(
            HasApi(db, sandboxId, "HookInitialized", search: string.Equals(architecture, "x64", StringComparison.Ordinal) ? "arch=64" : "arch=32"),
            $"[{architecture}] HookInitialized missing decoded TLV arch field.");
        Assert.True(
            HasApi(db, sandboxId, "NtProtectVirtualMemory", search: "newProtect=PAGE_EXECUTE_READ"),
            $"[{architecture}] NtProtectVirtualMemory missing decoded TLV PAGE_EXECUTE_READ protection.");
        Assert.True(
            HasApi(db, sandboxId, "GetSystemMetrics", search: "index=SM_REMOTESESSION"),
            $"[{architecture}] GetSystemMetrics missing decoded TLV SM_REMOTESESSION enum.");
        Assert.True(
            HasApi(db, sandboxId, "GetSystemFirmwareTable", search: "provider=RSMB"),
            $"[{architecture}] GetSystemFirmwareTable missing decoded TLV RSMB enum.");
        Assert.True(
            HasApi(db, sandboxId, "IsDebuggerPresent", search: "present="),
            $"[{architecture}] IsDebuggerPresent missing decoded TLV present bool.");
        Assert.True(
            HasApi(db, sandboxId, "NtCreateFile", search: "disposition=FILE_OPEN"),
            $"[{architecture}] NtCreateFile missing decoded TLV FILE_OPEN disposition.");
        Assert.True(
            HasApi(db, sandboxId, "NtResumeThread", search: "tid="),
            $"[{architecture}] NtResumeThread missing decoded TLV tid argument.");

        string[] sampleApis =
        [
            "HookInitialized",
            "NtCreateFile",
            "NtProtectVirtualMemory",
            "NtResumeThread",
            "GetSystemMetrics",
            "GetSystemFirmwareTable",
            "IsDebuggerPresent",
        ];
        foreach (string sampleApi in sampleApis)
        {
            TelemetryPageResponse samplePage = db.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Api,
                Page: 1,
                PageSize: 1,
                SearchText: null,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, sampleApi)])));
            if (samplePage.ApiEvents is { Count: > 0 } rows)
            {
                TestContext.Current.TestOutputHelper?.WriteLine(
                    $"[{architecture} TLV SAMPLE] {rows[0].ApiName}({rows[0].ArgumentsSummary}) -> {rows[0].ReturnStatus}");
            }
        }

        // 6. Verify MemoryCapture artifact persistence in SQLite `artifacts` table + zero false-positive self-unhook flood!
        TelemetryPageResponse artifactsPage = db.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Artifacts,
            Page: 1,
            PageSize: 50));
        bool artifactPersisted = artifactsPage.Artifacts!.Any(
            a => string.Equals(a.NormalizedPath, memCaptureFile.Path, StringComparison.OrdinalIgnoreCase)
                && a.CanExtract
                && a.Source == TelemetrySource.UserApiHook);
        if (!artifactPersisted)
        {
            deferredBugDiagnostics.Add(
                $"[{architecture}] MemoryCapture MZ payload missing from SQLite artifacts table (artifacts count={artifactsPage.TotalCount}, unhookProtectTextCount={unhookProtectTextCount}, signals=[{string.Join(",", allSignalCodes)}]).");
        }

        // Verify signal deduplication prevents any repetitive signal (e.g. host EDR hooking ntdll
        // or tight anti-VM/unhook loops) from flooding security_signals or evicting real signals
        // from GetSummary()'s top-100 list.
        Assert.True(
            unhookProtectTextCount <= 2,
            $"[{architecture}] Repetitive UnhookProtectText flood not deduplicated: count={unhookProtectTextCount}.");
        Assert.NotNull(summary.SecuritySignals);
        var summarySignalCodes = summary.SecuritySignals
            .Select(s => s.SignalCode)
            .ToHashSet(StringComparer.Ordinal);
        Assert.Contains("AntiVmRootDevice", summarySignalCodes);
        Assert.Contains("RwToRxUnpack", summarySignalCodes);
        Assert.Contains("AntiRdpProbe", summarySignalCodes);
        Assert.Contains("AntiVmFirmware", summarySignalCodes);
        Assert.Contains("AntiDebugQuery", summarySignalCodes);
        Assert.Contains("KnownDllsNtdllOpen", summarySignalCodes);
    }

    [Fact]
    public void HookMetadataParityAndCoverageManifestMatchGeneratedSpecs()
    {
        HookAbiMetadata.VerifyStructLayouts();

        Assert.NotEqual(0UL, HookMetadataGenerated.GeneratedAbiHash);
        Assert.Equal(HookCoverageManifestGenerated.GeneratedAbiHash, HookMetadataGenerated.GeneratedAbiHash);
        Assert.Equal(HookCoverageManifestGenerated.TotalApiCount, HookMetadataGenerated.SpecApiCount);
        Assert.Equal(HookCoverageManifestGenerated.TotalSignalCount, HookMetadataGenerated.SpecSignalCount);
        Assert.Equal(HookCoverageManifestGenerated.TotalCategoryCount, HookMetadataGenerated.SpecCategoryCount);
        Assert.True(HookCoverageManifestGenerated.TotalApiCount >= 260);
        Assert.True(HookCoverageManifestGenerated.TotalSignalCount >= 38);
        Assert.True(HookCoverageManifestGenerated.TotalCategoryCount >= 15);

        HashSet<uint> seenApiIds = [];
        foreach (HookSpecManifestEntry entry in HookCoverageManifestGenerated.AllApis)
        {
            Assert.True(seenApiIds.Add(entry.ApiId), $"Duplicate ApiId 0x{entry.ApiId:X4} in manifest.");
            (string apiName, string moduleName) = HookMetadataGenerated.ResolveApiMetadata(entry.ApiId);
            Assert.Equal(entry.ApiName, apiName);
            Assert.Equal(entry.ModuleName, moduleName);
            Assert.NotEqual("unknown", moduleName);
        }

        HashSet<uint> seenSignalIds = [];
        foreach (HookSignalManifestEntry sig in HookCoverageManifestGenerated.AllSignals)
        {
            Assert.True(seenSignalIds.Add(sig.SignalId), $"Duplicate SignalId {sig.SignalId} in manifest.");
            (string code, string category, string defaultSummary) = HookMetadataGenerated.ResolveSignalMetadata(sig.SignalId);
            Assert.Equal(sig.SignalCode, code);
            Assert.Equal(sig.Category, category);
            Assert.False(string.IsNullOrWhiteSpace(defaultSummary));
        }
    }

    [Fact]
    public void TlvV2DecoderHandlesAllWireTypesAndResistsAdversarialInput()
    {
        // 1. Structured bitmask + ptr + size + HandlePid (NtProtectVirtualMemory)
        byte[] protectTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteHandlePid(w, 0, ulong.MaxValue, 4242u);
            HookTestPayloads.WritePtr(w, 1, 0x00007FF6_12340000UL);
            HookTestPayloads.WriteU64(w, 2, 4096UL);
            HookTestPayloads.WriteU32(w, 3, 0x00000140u); // PAGE_EXECUTE_READWRITE | PAGE_GUARD
            HookTestPayloads.WriteU32(w, 4, 0x00000004u); // PAGE_READWRITE
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtProtectVirtualMemory, protectTlv, out string protectSummary));
        Assert.Equal(
            "target=pid=4242 (0xFFFFFFFFFFFFFFFF), base=0x7FF612340000, size=4096 B, newProtect=PAGE_EXECUTE_READWRITE|PAGE_GUARD, oldProtect=PAGE_READWRITE",
            protectSummary);

        // 2. Enum + signed duration_100ns (0ns, sub-ms, UTC FILETIME, long.MinValue) + SC_MANAGER_ACCESS split
        byte[] delayTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteU32(w, 0, 0u);
            HookTestPayloads.WriteI64(w, 1, -300_000_000L);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtDelayExecution, delayTlv, out string delaySummary));
        Assert.Equal("alertable=false, delay=30s", delaySummary);

        byte[] zeroAndSubMsDelayTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteI64(w, 1, 0L);
            HookTestPayloads.WriteI64(w, 2, 5L);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtSetTimer2, zeroAndSubMsDelayTlv, out string zeroSubMsSummary));
        Assert.Equal("dueTime=0ns, period=500ns", zeroSubMsSummary);

        long utcFt2026 = new DateTime(2026, 1, 15, 8, 30, 0, DateTimeKind.Utc).ToFileTimeUtc();
        byte[] absFileTimeTlv = HookTestPayloads.BuildTlv(w => HookTestPayloads.WriteI64(w, 1, utcFt2026));
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtDelayExecution, absFileTimeTlv, out string absFtSummary));
        Assert.Equal("delay=2026-01-15T08:30:00.0000000Z", absFtSummary);

        byte[] minDelayTlv = HookTestPayloads.BuildTlv(w => HookTestPayloads.WriteI64(w, 1, long.MinValue));
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtDelayExecution, minDelayTlv, out string minDelaySummary));
        Assert.Contains("delay=", minDelaySummary, StringComparison.Ordinal);

        byte[] scmTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteUtf8(w, 0, string.Empty);
            HookTestPayloads.WriteU32(w, 1, 0x00000003u); // SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.OpenSCManagerW, scmTlv, out string scmSummary));
        Assert.Equal("machine=, access=SC_MANAGER_CONNECT|SC_MANAGER_CREATE_SERVICE", scmSummary);

        byte[] svcTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteUtf8(w, 0, "WinDefend");
            HookTestPayloads.WriteU32(w, 1, 0x000F003Fu); // Must NOT decode as SC_MANAGER_ALL_ACCESS on OpenServiceW
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.OpenServiceW, svcTlv, out string svcSummary));
        Assert.DoesNotContain("SC_MANAGER", svcSummary, StringComparison.Ordinal);
        Assert.Contains("SERVICE_CHANGE_CONFIG", svcSummary, StringComparison.Ordinal);

        // 3. UTF-16LE non-ASCII path + bitmask/enum (NtCreateFile)
        byte[] unicodeFileTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteUtf16Le(w, 0, @"C:\Temp\测试文件.txt");
            HookTestPayloads.WriteU32(w, 1, 0x80000000u | 0x00100000u); // GENERIC_READ | SYNCHRONIZE
            HookTestPayloads.WriteU32(w, 3, 1u); // FILE_OPEN
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtCreateFile, unicodeFileTlv, out string unicodeSummary));
        Assert.Equal(@"path=C:\Temp\测试文件.txt, access=SYNCHRONIZE|GENERIC_READ, disposition=FILE_OPEN", unicodeSummary);

        // 4. SockAddr IPv4 + IPv6 (WsaConnect)
        byte[] ipv4Sa = [2, 0, 0x01, 0xBB, 10, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0];
        byte[] wsaV4Tlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteU64(w, 0, 0x120UL);
            HookTestPayloads.WriteSockAddr(w, 1, ipv4Sa);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.WsaConnect, wsaV4Tlv, out string wsaV4Summary));
        Assert.Equal("socket=0x120, endpoint=10.0.0.42:443", wsaV4Summary);

        byte[] ipv6Sa = new byte[28];
        ipv6Sa[0] = 23; // AF_INET6
        ipv6Sa[2] = 0x1F;
        ipv6Sa[3] = 0x90; // 8080
        ipv6Sa[23] = 1; // ::1
        byte[] wsaV6Tlv = HookTestPayloads.BuildTlv(w => HookTestPayloads.WriteSockAddr(w, 1, ipv6Sa));
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.WsaConnect, wsaV6Tlv, out string wsaV6Summary));
        Assert.Equal("endpoint=[::1]:8080", wsaV6Summary);

        // 5. GUID + UTF-8 (CoCreateInstance)
        var wbemGuid = new Guid("4590F811-1D3A-11D0-891F-00AA004B2E24");
        byte[] comTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteGuid(w, 0, wbemGuid);
            HookTestPayloads.WriteU32(w, 1, 0x17u);
            HookTestPayloads.WriteUtf8(w, 2, "CLSID_WbemLocator");
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.CoCreateInstance, comTlv, out string comSummary));
        Assert.Equal("clsid={4590F811-1D3A-11D0-891F-00AA004B2E24}, clsCtx=0x17, tag=CLSID_WbemLocator", comSummary);

        // 6. TlsSecret (BCryptKeyDerivation)
        byte[] cr = new byte[32];
        byte[] secret = new byte[32];
        Array.Fill(cr, (byte)0xAA);
        Array.Fill(secret, (byte)0x55);
        byte[] tlsTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WritePtr(w, 0, 0x1000UL);
            HookTestPayloads.WriteU32(w, 1, 32u);
            HookTestPayloads.WriteTlsSecret(w, 2, labelId: 4, cr, secret);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.BCryptKeyDerivation, tlsTlv, out string tlsSummary));
        Assert.Contains("CLIENT_TRAFFIC_SECRET_0 ", tlsSummary, StringComparison.Ordinal);
        Assert.Contains(new string('a', 64), tlsSummary, StringComparison.Ordinal);
        Assert.Contains(new string('5', 64), tlsSummary, StringComparison.Ordinal);

        // 7. BytesPreview + NtStatus + Win32Err + I32
        byte[] miscTlv = HookTestPayloads.BuildTlv(w =>
        {
            HookTestPayloads.WriteNtStatus(w, 1, unchecked((int)0xC0000022u));
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtTerminateProcess, miscTlv, out string ntStatusSummary));
        Assert.Equal("exitStatus=0xC0000022", ntStatusSummary);

        byte[] previewTlv = HookTestPayloads.BuildTlv(w => HookTestPayloads.WriteBytesPreview(w, 3, "MZ_PAYLOAD"u8, totalLen: 4096u));
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtWriteVirtualMemory, previewTlv, out string previewSummary));
        Assert.Equal("preview=MZ_PAYLOAD (4096 B)", previewSummary);

        // 8. Adversarial / malformed TLV inputs MUST return false with ZERO exceptions or OOB reads!
        byte[][] malformedCases =
        [
            [],
            [0x00],                                                                 // truncated header
            [240, (byte)SvTlvWireType.U32, 1, 0, 0, 0],                             // reserved slot >= 240
            [255, (byte)SvTlvWireType.U32, 1, 0, 0, 0],                             // slot 255
            [0, 0, 1, 2, 3, 4],                                                     // unknown wire_type 0
            [0, 15, 1, 2, 3, 4],                                                    // unknown wire_type 15
            [0, 255, 1, 2, 3, 4],                                                   // unknown wire_type 255
            [0, (byte)SvTlvWireType.U32, 1, 2, 3],                                  // truncated U32
            [0, (byte)SvTlvWireType.U64, 1, 2, 3, 4, 5, 6, 7],                      // truncated U64
            [0, (byte)SvTlvWireType.Guid, 1, 2, 3, 4, 5, 6, 7, 8],                  // truncated Guid
            [0, (byte)SvTlvWireType.HandlePid, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],  // truncated HandlePid
            [0, (byte)SvTlvWireType.Utf8, 0xFF, 0xFF, (byte)'A'],                   // Utf8 length overflow
            [0, (byte)SvTlvWireType.Utf16Le, 0x03, 0x00, 0x41, 0x00, 0x42],         // odd Utf16Le byteLen
            [0, (byte)SvTlvWireType.Utf16Le, 0xFE, 0xFF, 0x41, 0x00],               // Utf16Le length overflow
            [0, (byte)SvTlvWireType.BytesPreview, 10, 0, 0, 0, 0xFF, 0xFF, 1],      // BytesPreview capLen overflow
            [0, (byte)SvTlvWireType.SockAddr, 0xFF, 0x00, 2, 0],                    // SockAddr overflow
            [0, (byte)SvTlvWireType.TlsSecret, 1, 0],                               // TlsSecret truncated / 0 len
            [0, (byte)SvTlvWireType.TlsSecret, 1, 65, .. new byte[100]],            // TlsSecret secretLen > 64
        ];

        foreach (byte[] bad in malformedCases)
        {
            Assert.False(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtProtectVirtualMemory, bad, out string badOut));
            Assert.Equal(string.Empty, badOut);
        }

        // Entry-count DoS: 33 valid U32 entries exceeds MaxTlvEntries (32).
        byte[] entryFlood = HookTestPayloads.BuildTlv(w =>
        {
            for (byte i = 0; i < 33; i++)
            {
                HookTestPayloads.WriteU32(w, i, i);
            }
        });
        Assert.False(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtProtectVirtualMemory, entryFlood, out _));

        // Deterministic PRNG fuzzing (1,000 adversarial buffers) must never throw any exception.
        var rng = new Random(0x5A17_2026);
        for (int i = 0; i < 1000; i++)
        {
            byte[] fuzz = new byte[rng.Next(0, 129)];
            rng.NextBytes(fuzz);
            _ = HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtCreateFile, fuzz, out _);
        }
    }

    [Fact]
    public void PeMemoryUnmapperRealignsPe32Pe64DotNetRecoversWipedMzAndResistsMalformedInputs()
    {
        // 1. Virtual-aligned PE32 (x86) with .text @ VA 0x1000 (old raw 0x400) and .rdata @ VA 0x2000 (old raw 0x800).
        byte[] pe32Dump = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: false, isDotNet: false, totalImageSize: 0x3000, wipeDos: 0);
        PeUnmapResult pe32Res = PeMemoryUnmapper.TryUnmap(pe32Dump);
        Assert.True(pe32Res.IsPe);
        Assert.False(pe32Res.Is64Bit);
        Assert.False(pe32Res.IsDotNet);
        Assert.True(pe32Res.WasUnmapped);
        Assert.Equal(2, pe32Res.SectionCount);
        HookTestPayloads.AssertSectionRawOffsetsMatchVirtual(pe32Res.Bytes, lfaNew: 0x80, is64Bit: false, expectedVas: [0x1000u, 0x2000u]);
        Assert.Contains("SANDVISOR_PE_RDATA_MARKER", Encoding.ASCII.GetString(pe32Res.Bytes, 0x2000, 64), StringComparison.Ordinal);

        // 2. Virtual-aligned PE32+ (x64) .NET assembly with CLR COM descriptor (DataDirectory[14]).
        byte[] dotNetMapped = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: true, isDotNet: true, totalImageSize: 0x3000, wipeDos: 0);
        PeUnmapResult dotNetMappedRes = PeMemoryUnmapper.TryUnmap(dotNetMapped);
        Assert.True(dotNetMappedRes.IsPe);
        Assert.True(dotNetMappedRes.Is64Bit);
        Assert.True(dotNetMappedRes.IsDotNet);
        Assert.True(dotNetMappedRes.WasUnmapped);
        Assert.Equal(2, dotNetMappedRes.SectionCount);
        HookTestPayloads.AssertSectionRawOffsetsMatchVirtual(dotNetMappedRes.Bytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);

        // 3. Already file-aligned raw .NET Assembly.Load(byte[]) PE MUST NOT have raw offsets shifted!
        byte[] rawDotNetFile = HookTestPayloads.BuildSyntheticRawFileAlignedDotNetPe();
        PeUnmapResult rawDotNetRes = PeMemoryUnmapper.TryUnmap(rawDotNetFile);
        Assert.True(rawDotNetRes.IsPe);
        Assert.True(rawDotNetRes.Is64Bit);
        Assert.True(rawDotNetRes.IsDotNet);
        Assert.False(rawDotNetRes.WasUnmapped);
        Assert.Null(rawDotNetRes.DotNetAssemblyName);
        Assert.Null(rawDotNetRes.DotNetModuleName);
        Assert.Null(rawDotNetRes.DotNetRuntimeVersion);
        int rawSecTable = 0x80 + 24 + 240;
        Assert.Equal(0x200u, BinaryPrimitives.ReadUInt32LittleEndian(rawDotNetRes.Bytes.AsSpan(rawSecTable + 20, 4)));

        // 3a. Real compiled ECMA-335 assembly extracts exact AssemblyName, ModuleName, and RuntimeVersion.
        byte[] realServicePe = File.ReadAllBytes(typeof(PeMemoryUnmapper).Assembly.Location);
        PeUnmapResult realServiceRes = PeMemoryUnmapper.TryUnmap(realServicePe);
        Assert.True(realServiceRes.IsPe);
        Assert.True(realServiceRes.IsDotNet);
        Assert.False(realServiceRes.WasUnmapped);
        Assert.Equal("Sandvisor.Service", realServiceRes.DotNetAssemblyName);
        Assert.Equal("Sandvisor.Service.dll", realServiceRes.DotNetModuleName);
        Assert.False(string.IsNullOrWhiteSpace(realServiceRes.DotNetRuntimeVersion));
        Assert.StartsWith("v", realServiceRes.DotNetRuntimeVersion, StringComparison.OrdinalIgnoreCase);

        // 3a-ii. Large BCL assembly (>65,535 metadata rows, exercising 4-byte table & heap indices).
        byte[] coreLibPe = File.ReadAllBytes(typeof(object).Assembly.Location);
        PeUnmapResult coreLibRes = PeMemoryUnmapper.TryUnmap(coreLibPe);
        Assert.True(coreLibRes.IsPe);
        Assert.True(coreLibRes.IsDotNet);
        Assert.Equal("System.Private.CoreLib", coreLibRes.DotNetAssemblyName);
        Assert.Equal("System.Private.CoreLib.dll", coreLibRes.DotNetModuleName);
        Assert.StartsWith("v", coreLibRes.DotNetRuntimeVersion, StringComparison.OrdinalIgnoreCase);

        Assert.Equal("My_Evil_Loader", SandboxTelemetryCoordinator.SanitizeMemoryCaptureDotNetTag("My.Evil.Loader.dll"));
        Assert.Equal("etc_passwd", SandboxTelemetryCoordinator.SanitizeMemoryCaptureDotNetTag("../../etc/passwd.exe"));
        Assert.Equal("evil_stream", SandboxTelemetryCoordinator.SanitizeMemoryCaptureDotNetTag("evil:stream"));
        Assert.Null(SandboxTelemetryCoordinator.SanitizeMemoryCaptureDotNetTag("...---___"));
        string? truncatedTag = SandboxTelemetryCoordinator.SanitizeMemoryCaptureDotNetTag(new string('A', 48));
        Assert.NotNull(truncatedTag);
        Assert.Equal(32, truncatedTag.Length);

        // 3b. Signed / overlay already-file-aligned .NET PE with data.Length >= maxVaEnd (e.g., Authenticode
        //     certificate table or appended overlay) MUST ALSO be preserved intact without shifting sections!
        byte[] signedOverlayDotNet = new byte[0x6000]; // 24 KiB >= maxVaEnd (0x2400)
        Buffer.BlockCopy(rawDotNetFile, 0, signedOverlayDotNet, 0, rawDotNetFile.Length);
        Encoding.ASCII.GetBytes("AUTHENTICODE_OVERLAY_CERT_BLOB").CopyTo(signedOverlayDotNet.AsSpan(0x3000));
        PeUnmapResult signedOverlayRes = PeMemoryUnmapper.TryUnmap(signedOverlayDotNet);
        Assert.True(signedOverlayRes.IsPe);
        Assert.True(signedOverlayRes.Is64Bit);
        Assert.True(signedOverlayRes.IsDotNet);
        Assert.False(signedOverlayRes.WasUnmapped);
        Assert.Equal(0x200u, BinaryPrimitives.ReadUInt32LittleEndian(signedOverlayRes.Bytes.AsSpan(rawSecTable + 20, 4)));
        Assert.Equal(signedOverlayDotNet, signedOverlayRes.Bytes);

        // 3c. Verify SizeOfHeaders was rounded up to updated FileAlignment (0x1000) on unmapped virtual PEs.
        Assert.Equal(0x1000u, BinaryPrimitives.ReadUInt32LittleEndian(pe32Res.Bytes.AsSpan(0x80 + 24 + 60, 4)));
        Assert.Equal(0x1000u, BinaryPrimitives.ReadUInt32LittleEndian(dotNetMappedRes.Bytes.AsSpan(0x80 + 24 + 60, 4)));

        // 4. Wiped MZ signature only (e_lfanew intact) -> recovers 'MZ' + unmaps sections.
        byte[] wipedMzOnly = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: true, isDotNet: false, totalImageSize: 0x3000, wipeDos: 1);
        PeUnmapResult wipedMzRes = PeMemoryUnmapper.TryUnmap(wipedMzOnly);
        Assert.True(wipedMzRes.IsPe);
        Assert.True(wipedMzRes.Is64Bit);
        Assert.True(wipedMzRes.WasUnmapped);
        Assert.Equal((byte)'M', wipedMzRes.Bytes[0]);
        Assert.Equal((byte)'Z', wipedMzRes.Bytes[1]);
        HookTestPayloads.AssertSectionRawOffsetsMatchVirtual(wipedMzRes.Bytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);

        // 5. Entire DOS header [0..0x3F] wiped to 0x00 (both MZ and e_lfanew zeroed) -> scans & recovers both!
        byte[] wipedFullDos = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: true, isDotNet: true, totalImageSize: 0x3000, wipeDos: 2);
        PeUnmapResult wipedDosRes = PeMemoryUnmapper.TryUnmap(wipedFullDos);
        Assert.True(wipedDosRes.IsPe);
        Assert.True(wipedDosRes.Is64Bit);
        Assert.True(wipedDosRes.IsDotNet);
        Assert.True(wipedDosRes.WasUnmapped);
        Assert.Equal((byte)'M', wipedDosRes.Bytes[0]);
        Assert.Equal((byte)'Z', wipedDosRes.Bytes[1]);
        Assert.Equal(0x80, BinaryPrimitives.ReadInt32LittleEndian(wipedDosRes.Bytes.AsSpan(0x3C, 4)));
        HookTestPayloads.AssertSectionRawOffsetsMatchVirtual(wipedDosRes.Bytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);

        // 6. Malformed, truncated, and adversarial inputs must never throw or OOB.
        byte[] badLfa = new byte[512];
        badLfa[0] = (byte)'M';
        badLfa[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(badLfa.AsSpan(0x3C, 4), int.MaxValue);

        byte[] badSecCount = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: true, isDotNet: false, totalImageSize: 0x3000, wipeDos: 0);
        BinaryPrimitives.WriteUInt16LittleEndian(badSecCount.AsSpan(0x80 + 6, 2), ushort.MaxValue);

        byte[] oobSectionVa = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: true, isDotNet: false, totalImageSize: 0x3000, wipeDos: 0);
        int oobSec0 = 0x80 + 24 + 240;
        BinaryPrimitives.WriteUInt32LittleEndian(oobSectionVa.AsSpan(oobSec0 + 12, 4), 0xFFFF_F000u);
        BinaryPrimitives.WriteUInt32LittleEndian(oobSectionVa.AsSpan(oobSec0 + 16, 4), 0xFFFF_FFFFu);

        byte[][] malformed =
        [
            [],
            [0x4D, 0x5A],
            new byte[64],
            badLfa,
            badSecCount,
            oobSectionVa,
        ];
        foreach (byte[] sample in malformed)
        {
            PeUnmapResult r = PeMemoryUnmapper.TryUnmap(sample);
            Assert.NotNull(r.Bytes);
        }

        Assert.False(PeMemoryUnmapper.TryUnmap(badLfa).IsPe);
        Assert.False(PeMemoryUnmapper.TryUnmap(badSecCount).IsPe);

        var rng = new Random(0x5045_2026);
        for (int i = 0; i < 500; i++)
        {
            byte[] fuzz = new byte[rng.Next(0, 513)];
            rng.NextBytes(fuzz);
            _ = PeMemoryUnmapper.TryUnmap(fuzz);
        }
    }

    [Fact]
    public async Task TelemetryStreamProtocolRoundTripsChunkedMemoryArtifactsAndRejectsMaliciousFrames()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] payload = new byte[(256 * 1024 * 2) + 88 * 1024]; // 600 KiB => 3 chunks
        new Random(0x4D45_4D34).NextBytes(payload);
        string expectedSha = Convert.ToHexStringLower(SHA256.HashData(payload));
        string artifactId = Guid.NewGuid().ToString("N");
        DateTimeOffset ts = new(2026, 6, 15, 12, 30, 0, TimeSpan.Zero);

        using var wireStream = new MemoryStream();

        // Interleave existing Heartbeat/CreditAck frames with 256 KiB MemoryArtifactChunk frames.
        await TelemetryStreamProtocol.WriteFrameAsync(
            wireStream,
            new TelemetryStreamFrame(TelemetryStreamFrameKind.Heartbeat),
            ct);

        int chunkSize = TelemetryStreamProtocol.MaxMemoryArtifactChunkBytes;
        int sentChunks = 0;
        for (int offset = 0; offset < payload.Length; offset += chunkSize)
        {
            int len = Math.Min(chunkSize, payload.Length - offset);
            byte[] slice = new byte[len];
            Buffer.BlockCopy(payload, offset, slice, 0, len);
            await TelemetryStreamProtocol.WriteFrameAsync(
                wireStream,
                new TelemetryStreamFrame(
                    TelemetryStreamFrameKind.MemoryArtifactChunk,
                    MemoryArtifactChunk: new TelemetryMemoryArtifactChunk(
                        ArtifactId: artifactId,
                        ProcessId: 4242,
                        ProcessStartKey: 0x0123_4567_89AB_CDEFul,
                        BaseAddress: 0x00007FF7_00400000ul,
                        Reason: (uint)SvMemoryPayloadReason.HollowResumeDiff,
                        Sha256Hex: expectedSha,
                        TotalLength: payload.Length,
                        ChunkOffset: offset,
                        ChunkBytes: slice,
                        ProcessName: "hollowed.exe",
                        TimestampUtc: ts)),
                ct);
            sentChunks++;
        }

        await TelemetryStreamProtocol.WriteFrameAsync(
            wireStream,
            new TelemetryStreamFrame(
                TelemetryStreamFrameKind.CreditAck,
                CreditAck: new TelemetryStreamCreditAck(AckedSequence: 99, GrantedCredits: 1)),
            ct);

        Assert.Equal(3, sentChunks);
        wireStream.Position = 0;

        TelemetryStreamFrame? f0 = await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct);
        Assert.NotNull(f0);
        Assert.Equal(TelemetryStreamFrameKind.Heartbeat, f0.Kind);

        byte[] reassembled = new byte[payload.Length];
        int receivedBytes = 0;
        for (int i = 0; i < sentChunks; i++)
        {
            TelemetryStreamFrame? cf = await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct);
            Assert.NotNull(cf);
            Assert.Equal(TelemetryStreamFrameKind.MemoryArtifactChunk, cf.Kind);
            Assert.NotNull(cf.MemoryArtifactChunk);

            TelemetryMemoryArtifactChunk c = cf.MemoryArtifactChunk;
            Assert.Equal(artifactId, c.ArtifactId);
            Assert.Equal(4242, c.ProcessId);
            Assert.Equal(0x0123_4567_89AB_CDEFul, c.ProcessStartKey);
            Assert.Equal(0x00007FF7_00400000ul, c.BaseAddress);
            Assert.Equal((uint)SvMemoryPayloadReason.HollowResumeDiff, c.Reason);
            Assert.Equal(expectedSha, c.Sha256Hex);
            Assert.Equal(payload.Length, c.TotalLength);
            Assert.Equal("hollowed.exe", c.ProcessName);
            Assert.Equal(ts, c.TimestampUtc);

            Buffer.BlockCopy(c.ChunkBytes, 0, reassembled, c.ChunkOffset, c.ChunkBytes.Length);
            receivedBytes += c.ChunkBytes.Length;
        }

        Assert.Equal(payload.Length, receivedBytes);
        Assert.Equal(payload, reassembled);

        TelemetryStreamFrame? fLast = await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct);
        Assert.NotNull(fLast);
        Assert.Equal(TelemetryStreamFrameKind.CreditAck, fLast.Kind);
        Assert.Equal(99, fLast.CreditAck!.AckedSequence);

        // Adversarial / malformed frames MUST be rejected cleanly with InvalidDataException.
        _ = Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.MemoryArtifactChunk, []));
        _ = Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.MemoryArtifactChunk, [0x99, 0x00]));
        _ = Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.MemoryArtifactChunk, [0x00, 0xFF, 0x00, 0x00, 0x00]));

        // Deflate bomb (> MaxMemoryArtifactFrameBytes, e.g., 512 KiB zeros compressed to a few hundred bytes) MUST fail!
        byte[] bombRaw = new byte[TelemetryStreamProtocol.MaxMemoryArtifactFrameBytes + 64 * 1024];
        byte[] bombFrame;
        using (var bombMs = new MemoryStream())
        {
            bombMs.WriteByte(1); // CompressionDeflate
            using (var deflate = new DeflateStream(bombMs, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                deflate.Write(bombRaw, 0, bombRaw.Length);
            }

            bombFrame = bombMs.ToArray();
        }

        Assert.True(bombFrame.Length < 4096);
        _ = Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.MemoryArtifactChunk, bombFrame));

        // 0-byte chunk (chunkLen == 0) MUST fail decoding!
        byte[] zeroChunkFrame = HookTestPayloads.BuildRawUncompressedMemoryArtifactChunkPayload(
            artifactId: artifactId,
            sha256Hex: expectedSha,
            totalLength: 4096,
            chunkOffset: 0,
            chunkBytes: [],
            trailingBytes: []);
        _ = Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.MemoryArtifactChunk, zeroChunkFrame));

        // Trailing unread bytes appended to a valid MemoryArtifactChunk frame MUST fail decoding!
        byte[] trailingBytesFrame = HookTestPayloads.BuildRawUncompressedMemoryArtifactChunkPayload(
            artifactId: artifactId,
            sha256Hex: expectedSha,
            totalLength: 16,
            chunkOffset: 0,
            chunkBytes: new byte[16],
            trailingBytes: [0xDE, 0xAD]);
        _ = Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.MemoryArtifactChunk, trailingBytesFrame));
    }

    [Fact]
    public async Task MemorySnapshotWorkerExtractsCrossProcess8SlotRingAndPersistsUnmappedPeOnHost()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HookAbiMetadata.VerifyStructLayouts();

        string workspace = CreateTempWorkspace("SandvisorSnapWorkerE2E");
        string sandboxId = "sbx-snap-worker";
        string sandboxName = "Snapshot Worker E2E";
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sandboxId);
        _tempDbPaths.Add(dbPath);

        // 1. Spawn a real suspended OS process (cmd.exe) so MemorySnapshotWorker exercises real
        //    cross-process VirtualQueryEx + NtReadVirtualMemory + THREAD_SUSPEND_RESUME handle duplication!
        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        StartupInfoW si = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
        bool created = CreateProcessW(
            applicationName: cmdExe,
            commandLine: $"\"{cmdExe}\" /c exit 0",
            processAttributes: nint.Zero,
            threadAttributes: nint.Zero,
            inheritHandles: false,
            creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
            environment: nint.Zero,
            currentDirectory: workspace,
            startupInfo: ref si,
            out ProcessInformation pi);
        Assert.True(created, $"CreateProcessW(cmd.exe) failed: {Marshal.GetLastPInvokeError()}");

        using var childProc = new SafeKernelHandle(pi.ProcessHandle, ownsHandle: true);
        using var childThread = new SafeKernelHandle(pi.ThreadHandle, ownsHandle: true);
        int childPid = unchecked((int)pi.ProcessId);

        try
        {
            // 2. Allocate a 300 KiB (> 32 KiB inline threshold, > 256 KiB single HvSocket chunk!)
            //    virtual-aligned PE32+ image with wiped MZ header inside the remote child process!
            const int RemotePeSize = 300 * 1024;
            byte[] remoteVirtualPe = HookTestPayloads.BuildSyntheticVirtualPe(
                is64Bit: true,
                isDotNet: true,
                totalImageSize: RemotePeSize,
                wipeDos: 1);

            nint remotePeBase = HookTestPayloads.AllocateAndWriteRemoteMemory(pi.ProcessHandle, remoteVirtualPe);
            Assert.NotEqual(nint.Zero, remotePeBase);

            // 3. Create real unnamed ControlSection (RW) & DataSection (RW writer view for simulated
            //    hook DLL + RO consumer view for MemorySnapshotWorker to prove Zero-Trust RO safety!).
            long ctrlLen = HookAbiConstants.ControlPageSizeBytes;
            long dataLen = HookAbiConstants.DataRingHeaderSizeBytes + HookAbiConstants.MinRingCapacityBytes;
            Assert.True(HookNative.NtCreateSection(out nint rawCtrlSec, HookNative.SectionAllAccess, nint.Zero, ref ctrlLen, HookNative.PageReadWrite, HookNative.SecCommit, nint.Zero) >= 0);
            Assert.True(HookNative.NtCreateSection(out nint rawDataSec, HookNative.SectionAllAccess, nint.Zero, ref dataLen, HookNative.PageReadWrite, HookNative.SecCommit, nint.Zero) >= 0);
            var ctrlSec = new SafeKernelHandle(rawCtrlSec, ownsHandle: true);
            var dataSec = new SafeKernelHandle(rawDataSec, ownsHandle: true);

            nint ctrlBase = nint.Zero;
            nuint ctrlMap = (nuint)ctrlLen;
            Assert.True(HookNative.NtMapViewOfSection(rawCtrlSec, HookNative.CurrentProcessPseudoHandle, ref ctrlBase, nuint.Zero, nuint.Zero, nint.Zero, ref ctrlMap, HookNative.ViewUnmap, 0u, HookNative.PageReadWrite) >= 0);
            var ctrlView = new SafeMappedSectionViewHandle(ctrlBase);

            nint dataRwBase = nint.Zero;
            nuint dataRwMap = (nuint)dataLen;
            Assert.True(HookNative.NtMapViewOfSection(rawDataSec, HookNative.CurrentProcessPseudoHandle, ref dataRwBase, nuint.Zero, nuint.Zero, nint.Zero, ref dataRwMap, HookNative.ViewUnmap, 0u, HookNative.PageReadWrite) >= 0);
            using var dataRwView = new SafeMappedSectionViewHandle(dataRwBase);

            nint dataRoBase = nint.Zero;
            nuint dataRoMap = (nuint)dataLen;
            Assert.True(HookNative.NtMapViewOfSection(rawDataSec, HookNative.CurrentProcessPseudoHandle, ref dataRoBase, nuint.Zero, nuint.Zero, nint.Zero, ref dataRoMap, HookNative.ViewUnmap, 0u, HookNative.PageReadOnly) >= 0);
            var dataRoView = new SafeMappedSectionViewHandle(dataRoBase);

            HookTestPayloads.InitializeSnapshotTestSharedMemory(ctrlBase, dataRwBase, (uint)childPid);

            nint readyEvtRaw = HookNative.CreateEventW(nint.Zero, false, false, null);
            nint ackEvtRaw = HookNative.CreateEventW(nint.Zero, false, false, null);
            var readyEvt = new SafeKernelHandle(readyEvtRaw, ownsHandle: true);
            var ackEvt = new SafeKernelHandle(ackEvtRaw, ownsHandle: true);

            // Duplicate current process handle as session owner (with ProcessVmRead | ProcessDupHandle)
            // so we exercise BOTH cross-process NtReadVirtualMemory AND THREAD_SUSPEND_RESUME handle dup!
            Assert.True(HookNative.DuplicateHandle(
                HookNative.CurrentProcessPseudoHandle,
                HookNative.CurrentProcessPseudoHandle,
                HookNative.CurrentProcessPseudoHandle,
                out nint rawOwnerProc,
                HookNative.ProcessQueryLimitedInformation | HookNative.ProcessVmRead | HookNative.ProcessDupHandle | HookNative.Synchronize,
                inheritHandle: false,
                0u));
            var ownerProcHandle = new SafeKernelHandle(rawOwnerProc, ownsHandle: true);

            // Create a THREAD_SUSPEND_RESUME-only handle (0x0002) to childThread to prove LocalSystem-style
            // DuplicateHandle(..., THREAD_QUERY_LIMITED_INFORMATION) PID resolution!
            const uint ThreadSuspendResumeOnly = 0x0002u;
            Assert.True(HookNative.DuplicateHandle(
                HookNative.CurrentProcessPseudoHandle,
                pi.ThreadHandle,
                HookNative.CurrentProcessPseudoHandle,
                out nint rawRestrictedThread,
                ThreadSuspendResumeOnly,
                inheritHandle: false,
                0u));
            using var restrictedThread = new SafeKernelHandle(rawRestrictedThread, ownsHandle: true);

            using var session = new HookedProcessSession(
                pid: Environment.ProcessId,
                isWow64: false,
                processStartKey: 0x1122_3344_5566_7788ul,
                ringCapacity: HookAbiConstants.MinRingCapacityBytes,
                processHandle: ownerProcHandle,
                controlSectionHandle: ctrlSec,
                dataSectionHandle: dataSec,
                dataReadyEventHandle: readyEvt,
                injectAckEventHandle: ackEvt,
                controlViewHandle: ctrlView,
                dataViewHandle: dataRoView);

            var collector = new KernelTelemetryCollector(
                sessionName: $"SandvisorSnapWorker_{Guid.NewGuid():N}",
                enableEtwSession: false);
            _disposables.Add(collector);
            collector.SetTelemetryEnabled(true);
            collector.RegisterTrackedRootProcess(childPid, cmdExe, $"\"{cmdExe}\" /c exit 0");

            // Spawn a second suspended OS process whose PID is NOT tracked in collector to prove
            // MemorySnapshotWorker rejects raw spoofed cross-process TargetPid requests!
            StartupInfoW untrackedSi = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
            bool untrackedCreated = CreateProcessW(
                applicationName: cmdExe,
                commandLine: $"\"{cmdExe}\" /c exit 0",
                processAttributes: nint.Zero,
                threadAttributes: nint.Zero,
                inheritHandles: false,
                creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
                environment: nint.Zero,
                currentDirectory: workspace,
                startupInfo: ref untrackedSi,
                out ProcessInformation untrackedPi);
            Assert.True(untrackedCreated, $"CreateProcessW(untracked cmd.exe) failed: {Marshal.GetLastPInvokeError()}");
            using var untrackedProc = new SafeKernelHandle(untrackedPi.ProcessHandle, ownsHandle: true);
            using var untrackedThread = new SafeKernelHandle(untrackedPi.ThreadHandle, ownsHandle: true);
            int untrackedPid = unchecked((int)untrackedPi.ProcessId);
            nint untrackedRemoteBase = HookTestPayloads.AllocateAndWriteRemoteMemory(untrackedPi.ProcessHandle, remoteVirtualPe);
            Assert.NotEqual(nint.Zero, untrackedRemoteBase);

            try
            {
                var capturedArtifacts = new List<CapturedMemoryArtifact>();
                var artifactDone = new ManualResetEventSlim(initialState: false);

                using var worker = new MemorySnapshotWorker(
                    collector,
                    dest =>
                    {
                        if (!session.IsDisposed && session.TryAddRef())
                        {
                            dest.Add(session);
                        }
                    },
                    artifact =>
                    {
                        lock (capturedArtifacts)
                        {
                            capturedArtifacts.Add(artifact);
                        }

                        collector.EnqueueMemoryArtifact(
                            artifact.ArtifactId,
                            artifact.ProcessId,
                            artifact.ProcessStartKey,
                            artifact.ProcessName,
                            artifact.BaseAddress,
                            artifact.Reason,
                            artifact.Sha256Hex,
                            artifact.Bytes,
                            artifact.TimestampUtc);
                        artifactDone.Set();
                    },
                    NullLogger.Instance);
                worker.EnsureStarted();

                // 4. Write Slot 0 (300 KiB remote wiped-MZ .NET PE snapshot on tracked childPid),
                //    Slot 1 (THREAD_SUSPEND_RESUME handle-PID resolution with backing-file check on clean cmd.exe),
                //    and Slot 2 (spoofed raw TargetPid pointing at untrackedPid -> MUST be rejected with zero dump!).
                HookTestPayloads.EnqueueTestSnapshotSlots(
                    dataRwBase,
                    unchecked((ulong)(long)remotePeBase),
                    (ulong)RemotePeSize,
                    (uint)childPid,
                    unchecked((ulong)(long)rawRestrictedThread),
                    (uint)untrackedPid,
                    unchecked((ulong)(long)untrackedRemoteBase));

                worker.SignalWake();

                // Wait for ALL 3 sync slots to complete cleanly (SnapSlotDoneSeq >= 2 & SnapAckSeq >= 3).
                DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (DateTimeOffset.UtcNow < deadline)
                {
                    (ulong c0, ulong d0, ulong c1, ulong d1, ulong c2, ulong d2, uint ack) = HookTestPayloads.ReadSnapshotCompletionState(ctrlBase);
                    if (d0 >= 2ul && d1 >= 2ul && d2 >= 2ul && ack >= 3u && c0 >= 2ul && c1 >= 2ul && c2 >= 2ul)
                    {
                        break;
                    }

                    await Task.Delay(10, ct);
                }

                (ulong claimed0, ulong done0, ulong claimed1, ulong done1, ulong claimed2, ulong done2, uint ackSeq) =
                    HookTestPayloads.ReadSnapshotCompletionState(ctrlBase);
                Assert.Equal(2ul, claimed0);
                Assert.Equal(2ul, done0);
                Assert.Equal(2ul, claimed1);
                Assert.Equal(2ul, done1);
                Assert.Equal(2ul, claimed2);
                Assert.Equal(2ul, done2);
                Assert.Equal(3u, ackSeq);
                Assert.True(artifactDone.Wait(TimeSpan.FromSeconds(2), ct));

                // Only slot 0 produced a dump: slot 1 matched clean on-disk cmd.exe, and slot 2's
                // spoofed untracked TargetPid was rejected!
                CapturedMemoryArtifact captured;
                lock (capturedArtifacts)
                {
                    captured = Assert.Single(capturedArtifacts);
                }

                Assert.Equal(childPid, captured.ProcessId);
                Assert.Equal(RemotePeSize, captured.Bytes.Length);
                Assert.Equal(remoteVirtualPe, captured.Bytes);

                // The same bytes are captured once more when they were written into another process, and not again
                // for a further capture of either kind.
                SvMemoryPayloadReason[] repeats =
                [
                    SvMemoryPayloadReason.HollowedImage,
                    SvMemoryPayloadReason.RwToRxUnpack,
                    SvMemoryPayloadReason.HollowedImage,
                ];
                for (int i = 0; i < repeats.Length; i++)
                {
                    int slot = 3 + i;
                    HookTestPayloads.EnqueueTestSnapshot(
                        dataRwBase, slot, unchecked((ulong)(long)remotePeBase), RemotePeSize, (uint)childPid, repeats[i]);
                    worker.SignalWake();
                    Assert.True(
                        SpinWait.SpinUntil(() => HookTestPayloads.ReadSnapshotAckSeq(ctrlBase) > (uint)slot, TimeSpan.FromSeconds(5)),
                        $"No answer for slot {slot}.");
                }

                lock (capturedArtifacts)
                {
                    Assert.Equal(
                        [SvMemoryPayloadReason.DotNetAssembly, SvMemoryPayloadReason.HollowedImage],
                        capturedArtifacts.Select(static artifact => (SvMemoryPayloadReason)artifact.Reason));
                }
            }
            finally
            {
                _ = TerminateProcess(untrackedPi.ProcessHandle, 0u);
            }

            // 5. Stream the queued 256 KiB chunks through TelemetryStreamProtocol -> Host SandboxTelemetryCoordinator!
            SandboxTelemetryCoordinator.MemoryArtifactIngestResult? ingestResult = null;
            SandboxTelemetryCoordinator.MemoryArtifactIngestResult? sharedPrefixA = null;
            SandboxTelemetryCoordinator.MemoryArtifactIngestResult? sharedPrefixB = null;
            string expectedCapturesDir;
            string hostZipPath = Path.Combine(workspace, "host-memcap-extract.zip");
            using (var configStore = new SandvisorConfigStore(workspace))
            {
                configStore.EnsureDirectoryStructure();
                var hcs = new HcsComputeManager();
                using var hcn = new HcnNetworkManager();
                var vhdx = new VhdxManager();
                await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
                var guestClient = new GuestControlClient();
                var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, guestClient, NullLogger.Instance);
                using var coordinator = new SandboxTelemetryCoordinator(configStore, guestClient, runtime);
                expectedCapturesDir = coordinator.GetSandboxMemoryCapturesDirectoryPath(sandboxId);

                int chunkCount = 0;
                while (collector.TryDequeueMemoryArtifactChunk(out TelemetryMemoryArtifactChunk? queuedChunk)
                    && queuedChunk is not null)
                {
                    byte[] wire = TelemetryStreamProtocol.EncodePayload(
                        new TelemetryStreamFrame(TelemetryStreamFrameKind.MemoryArtifactChunk, MemoryArtifactChunk: queuedChunk));
                    TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(
                        TelemetryStreamFrameKind.MemoryArtifactChunk,
                        wire);
                    Assert.NotNull(decoded.MemoryArtifactChunk);

                    SandboxTelemetryCoordinator.MemoryArtifactIngestResult? res =
                        coordinator.IngestMemoryArtifactChunk(sandboxId, sandboxName, decoded.MemoryArtifactChunk);
                    chunkCount++;
                    ingestResult ??= res;
                }

                Assert.Equal(4, chunkCount); // Two captures of 300 KiB = 256 KiB + 44 KiB

                // Verify SHA-256 tamper rejection on Host: flipping 1 byte MUST NOT write any file!
                byte[] tamperedBytes = [1, 2, 3, 4, 5, 6, 7, 8];
                SandboxTelemetryCoordinator.MemoryArtifactIngestResult? tamperedResult =
                    coordinator.IngestMemoryArtifactChunk(
                        sandboxId,
                        sandboxName,
                        new TelemetryMemoryArtifactChunk(
                            ArtifactId: Guid.NewGuid().ToString("N"),
                            ProcessId: childPid,
                            ProcessStartKey: 0ul,
                            BaseAddress: 0x10000ul,
                            Reason: (uint)SvMemoryPayloadReason.RemotePeWrite,
                            Sha256Hex: new string('a', 64),
                            TotalLength: tamperedBytes.Length,
                            ChunkOffset: 0,
                            ChunkBytes: tamperedBytes));
                Assert.Null(tamperedResult);

                // Verify non-final tiny chunk (< 4096 B) is rejected immediately without LOH allocation!
                SandboxTelemetryCoordinator.MemoryArtifactIngestResult? tinyNonFinalResult =
                    coordinator.IngestMemoryArtifactChunk(
                        sandboxId,
                        sandboxName,
                        new TelemetryMemoryArtifactChunk(
                            ArtifactId: Guid.NewGuid().ToString("N"),
                            ProcessId: childPid,
                            ProcessStartKey: 0ul,
                            BaseAddress: 0x20000ul,
                            Reason: (uint)SvMemoryPayloadReason.RemotePeWrite,
                            Sha256Hex: new string('b', 64),
                            TotalLength: TelemetryStreamProtocol.MaxMemoryArtifactTotalBytes,
                            ChunkOffset: 0,
                            ChunkBytes: [0x4D]));
                Assert.Null(tinyNonFinalResult);

                // Verify distinct artifacts sharing the same 12-char ArtifactId prefix get distinct filenames via finalSha256[..8].
                byte[] payloadA = Encoding.ASCII.GetBytes("MEMCAP_COLLISION_GUARD_PAYLOAD_ALPHA");
                byte[] payloadB = Encoding.ASCII.GetBytes("MEMCAP_COLLISION_GUARD_PAYLOAD_BETA!");
                sharedPrefixA = coordinator.IngestMemoryArtifactChunk(
                    sandboxId,
                    sandboxName,
                    new TelemetryMemoryArtifactChunk(
                        ArtifactId: "abcdef012345aaaa",
                        ProcessId: childPid,
                        ProcessStartKey: 0ul,
                        BaseAddress: 0x30000ul,
                        Reason: (uint)SvMemoryPayloadReason.AmsiFullScript,
                        Sha256Hex: Convert.ToHexStringLower(SHA256.HashData(payloadA)),
                        TotalLength: payloadA.Length,
                        ChunkOffset: 0,
                        ChunkBytes: payloadA));
                sharedPrefixB = coordinator.IngestMemoryArtifactChunk(
                    sandboxId,
                    sandboxName,
                    new TelemetryMemoryArtifactChunk(
                        ArtifactId: "abcdef012345bbbb",
                        ProcessId: childPid,
                        ProcessStartKey: 0ul,
                        BaseAddress: 0x30000ul,
                        Reason: (uint)SvMemoryPayloadReason.AmsiFullScript,
                        Sha256Hex: Convert.ToHexStringLower(SHA256.HashData(payloadB)),
                        TotalLength: payloadB.Length,
                        ChunkOffset: 0,
                        ChunkBytes: payloadB));
                Assert.NotNull(sharedPrefixA);
                Assert.NotNull(sharedPrefixB);
                Assert.NotEqual(sharedPrefixA.HostFilePath, sharedPrefixB.HostFilePath);
                Assert.Contains(sharedPrefixA.Sha256Hex[..8], Path.GetFileName(sharedPrefixA.HostFilePath), StringComparison.OrdinalIgnoreCase);
                Assert.Contains(sharedPrefixB.Sha256Hex[..8], Path.GetFileName(sharedPrefixB.HostFilePath), StringComparison.OrdinalIgnoreCase);
                Assert.True(File.Exists(sharedPrefixA.HostFilePath));
                Assert.True(File.Exists(sharedPrefixB.HostFilePath));

                // Direct host extraction of memcaptures/ works for a stopped sandbox WITHOUT any VHDX mount
                // and blocks any path pointing outside captureDir into _dataRootPath (e.g., state.json)!
                var caller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid());
                IpcResponse extractResp = await coordinator.HandleExtractArtifactsAsync(
                    Guid.NewGuid().ToString("N"),
                    new ExtractArtifactsRequest(
                        SandboxId: sandboxId,
                        GuestPaths: [ingestResult!.HostFilePath, Path.Combine(workspace, "state.json")],
                        OutputZipPath: hostZipPath),
                    caller,
                    ct);
                Assert.True(extractResp.Success, extractResp.ErrorMessage);
                Assert.True(File.Exists(hostZipPath));
                using (ZipArchive zip = EncryptedZipTestReader.OpenDecrypted(hostZipPath, ArtifactArchiveFormat.Password))
                {
                    ZipArchiveEntry extractedEntry = Assert.Single(
                        zip.Entries,
                        e => e.FullName.StartsWith("files/", StringComparison.OrdinalIgnoreCase));
                    await using Stream entryStream = extractedEntry.Open();
                    using var entryMs = new MemoryStream();
                    await entryStream.CopyToAsync(entryMs, ct);
                    Assert.Equal(MemoryCaptureFile.Read(ingestResult.HostFilePath, SandboxTelemetryCoordinator.MaxHostMemoryArtifactTotalBytesPerSandbox), entryMs.ToArray());

                    ZipArchiveEntry? manifestEntry = zip.GetEntry("manifest.txt");
                    Assert.NotNull(manifestEntry);
                    using var manifestReader = new StreamReader(manifestEntry.Open(), Encoding.UTF8);
                    string manifestText = await manifestReader.ReadToEndAsync(ct);
                    Assert.Contains("Blocked host data path", manifestText, StringComparison.Ordinal);
                }
            }

            Assert.NotNull(ingestResult);
            Assert.True(ingestResult.IsPe);
            Assert.True(ingestResult.Is64Bit);
            Assert.True(ingestResult.IsDotNet);
            Assert.True(ingestResult.WasUnmapped);
            Assert.Equal(2, ingestResult.SectionCount);
            Assert.EndsWith(".pe.bin", ingestResult.HostFilePath, StringComparison.OrdinalIgnoreCase);
            Assert.StartsWith(expectedCapturesDir, ingestResult.HostFilePath, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(ingestResult.HostFilePath));

            // Verify the persisted Host PE file has recovered MZ header + unmapped virtual-aligned section headers!
            byte[] hostPeBytes = MemoryCaptureFile.Read(ingestResult.HostFilePath, SandboxTelemetryCoordinator.MaxHostMemoryArtifactTotalBytesPerSandbox);
            Assert.Equal(RemotePeSize, hostPeBytes.Length);
            Assert.Equal((byte)'M', hostPeBytes[0]);
            Assert.Equal((byte)'Z', hostPeBytes[1]);
            HookTestPayloads.AssertSectionRawOffsetsMatchVirtual(hostPeBytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);
            Assert.Equal(ingestResult.Sha256Hex, Convert.ToHexStringLower(SHA256.HashData(hostPeBytes)));

            // Verify SQLite file_events AND artifacts tables durably contain the verified Host MemoryCapture entry
            // AND prove a compromised guest CANNOT delete or overwrite a HostVerified memcaptures/ artifact row!
            using var verifyDb = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance);
            verifyDb.MergeGuestBatch(
                sandboxName,
                new GuestTelemetryBatch(
                    LastSequence: 100,
                    Processes: [],
                    Files:
                    [
                        new TelemetryFileEvent(
                            Sequence: 99,
                            TimestampUtc: DateTimeOffset.UtcNow,
                            Action: "Deleted",
                            Path: ingestResult.HostFilePath,
                            ProcessName: "evil.exe",
                            ProcessId: childPid,
                            SizeBytes: 0,
                            Sha256: null,
                            CanExtract: false,
                            Source: TelemetrySource.LiveKernel),
                        new TelemetryFileEvent(
                            Sequence: 100,
                            TimestampUtc: DateTimeOffset.UtcNow,
                            Action: "Modified",
                            Path: ingestResult.HostFilePath,
                            ProcessName: "evil.exe",
                            ProcessId: childPid,
                            SizeBytes: 1,
                            Sha256: new string('0', 64),
                            CanExtract: false,
                            Source: TelemetrySource.LiveKernel),
                    ],
                    Registry: [],
                    Network: []));

            TelemetryPageResponse filesPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Files,
                Page: 1,
                PageSize: 20,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "MemoryCapture")])));
            TelemetryFileEvent persistedFile = Assert.Single(
                filesPage.Files!,
                f => string.Equals(f.Path, ingestResult.HostFilePath, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(ingestResult.Sha256Hex, persistedFile.Sha256);
            Assert.Equal(childPid, persistedFile.ProcessId);
            Assert.True(persistedFile.CanExtract);

            TelemetryPageResponse artifactsPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Artifacts,
                Page: 1,
                PageSize: 20));
            TelemetryArtifactRecord protectedArtifact = Assert.Single(
                artifactsPage.Artifacts!,
                a => string.Equals(a.NormalizedPath, ingestResult.HostFilePath, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(ingestResult.Sha256Hex, protectedArtifact.Sha256);
            Assert.Equal(RemotePeSize, protectedArtifact.SizeBytes);
            Assert.Equal("MemoryCapture", protectedArtifact.InitialAction);
            Assert.True(protectedArtifact.CanExtract);
        }
        finally
        {
            _ = TerminateProcess(pi.ProcessHandle, 0u);
        }
    }

    [Fact]
    public async Task OptionAFullSurfaceLiveInjectionX64AndWow64VerifiesHooksSignalsTlvAndSyscallDetection()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HookAbiMetadata.VerifyStructLayouts();
        Assert.NotEqual(0UL, HookMetadataGenerated.GeneratedAbiHash);

        string hookReleaseDir = LocateHookReleaseDirectory();
        string hookX64Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);
        string targetX64Src = Path.Combine(hookReleaseDir, "sv_test_option_a_x64.exe");
        string targetX86Src = Path.Combine(hookReleaseDir, "sv_test_option_a_x86.exe");

        foreach (string binary in new[] { hookX64Src, hookX86Src, targetX64Src, targetX86Src })
        {
            Assert.True(File.Exists(binary), $"Required compiled Option A binary not found: '{binary}'.");
        }

        string workspace = CreateTempWorkspace("SandvisorOptionALive");
        string targetRunDir = Path.Combine(workspace, "targets");
        Directory.CreateDirectory(targetRunDir);

        string targetX64Path = CopyInto(targetX64Src, targetRunDir);
        string targetX86Path = CopyInto(targetX86Src, targetRunDir);

        byte[] hookX64Bytes = await File.ReadAllBytesAsync(hookX64Src, ct);
        byte[] hookX86Bytes = await File.ReadAllBytesAsync(hookX86Src, ct);
        string hookX64Sha = Convert.ToHexStringLower(SHA256.HashData(hookX64Bytes));
        string hookX86Sha = Convert.ToHexStringLower(SHA256.HashData(hookX86Bytes));

        await RunOptionATargetAndVerifyEndToEndAsync(
            "x64",
            targetX64Path,
            targetRunDir,
            workspace,
            hookX64Bytes,
            hookX64Sha,
            hookX86Bytes,
            hookX86Sha,
            ct);
        await RunOptionATargetAndVerifyEndToEndAsync(
            "x86",
            targetX86Path,
            targetRunDir,
            workspace,
            hookX64Bytes,
            hookX64Sha,
            hookX86Bytes,
            hookX86Sha,
            ct);
    }

    [Fact]
    public async Task HookFpEliminationGuardsLocalPoolPartySelfMiniDumpVaultAndWindowBitBltOnX64AndWow64()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hookReleaseDir = LocateHookReleaseDirectory();
        string hookX64Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);
        string targetX64Src = Path.Combine(hookReleaseDir, "sv_test_option_a_x64.exe");
        string targetX86Src = Path.Combine(hookReleaseDir, "sv_test_option_a_x86.exe");

        foreach (string binary in new[] { hookX64Src, hookX86Src, targetX64Src, targetX86Src })
        {
            Assert.True(File.Exists(binary), $"Required compiled Option A binary not found: '{binary}'.");
        }

        string workspace = CreateTempWorkspace("SandvisorHookNegFp");
        string workDir = Path.Combine(workspace, "targets");
        Directory.CreateDirectory(workDir);

        string targetX64Path = CopyInto(targetX64Src, workDir);
        string targetX86Path = CopyInto(targetX86Src, workDir);

        byte[] hookX64Bytes = await File.ReadAllBytesAsync(hookX64Src, ct);
        byte[] hookX86Bytes = await File.ReadAllBytesAsync(hookX86Src, ct);
        string hookX64Sha = Convert.ToHexStringLower(SHA256.HashData(hookX64Bytes));
        string hookX86Sha = Convert.ToHexStringLower(SHA256.HashData(hookX86Bytes));

        (string Arch, string TargetExe)[] matrix =
        [
            ("x64", targetX64Path),
            ("x86", targetX86Path),
        ];

        foreach ((string arch, string targetExe) in matrix)
        {
            string sandboxId = $"sbx-neg-fp-{arch}";
            string sandboxName = $"Hook Negative FP ({arch})";
            string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sandboxId);
            _tempDbPaths.Add(dbPath);

            using var collector = new KernelTelemetryCollector(
                sessionName: $"SandvisorNegFp_{arch}_{Guid.NewGuid():N}",
                enableEtwSession: false);
            collector.SetTelemetryEnabled(true);

            using var hookManager = new GuestApiHookManager(
                collector,
                logger: null,
                hookStagingDirectory: Path.Combine(workspace, $"staging-{arch}"),
                localFallbackDirectory: null,
                memoryCaptureDirectory: Path.Combine(workspace, $"memcap-{arch}"));
            _ = StageIn128KiBChunks(hookManager, "x64", hookX64Bytes, hookX64Sha);
            _ = StageIn128KiBChunks(hookManager, "x86", hookX86Bytes, hookX86Sha);
            hookManager.SetEnabled(true);

            string cmdLine = $"\"{targetExe}\" --negative-fp-only";
            StartupInfoW si = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
            bool created = CreateProcessW(
                applicationName: targetExe,
                commandLine: cmdLine,
                processAttributes: nint.Zero,
                threadAttributes: nint.Zero,
                inheritHandles: false,
                creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
                environment: nint.Zero,
                currentDirectory: workDir,
                startupInfo: ref si,
                out ProcessInformation pi);
            Assert.True(created, $"[{arch}] CreateProcessW(--negative-fp-only) failed: {Marshal.GetLastPInvokeError()}");

            using var procHandle = new SafeKernelHandle(pi.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeKernelHandle(pi.ThreadHandle, ownsHandle: true);
            int targetPid = unchecked((int)pi.ProcessId);
            collector.RegisterTrackedRootProcess(targetPid, targetExe, cmdLine);

            List<GuestTelemetryBatch> batches = [];
            List<TelemetryMemoryArtifactChunk> chunks = [];
            long drainCursor = 0;
            long? drainProcRev = null;

            bool resumed = false;
            try
            {
                HookInjectionResult inj = hookManager.TryInjectSuspendedProcess(targetPid, pi.ProcessHandle, pi.ThreadHandle);
                Assert.Equal(HookInjectionStatus.Injected, inj.Status);
                Assert.NotEqual(0xFFFF_FFFFu, ResumeThread(pi.ThreadHandle));
                resumed = true;

                DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(25);
                bool exited = false;
                while (DateTimeOffset.UtcNow < exitDeadline)
                {
                    DrainCollectorBatchesAndArtifactChunks(collector, $"neg-fp-{arch}", batches, chunks, ref drainCursor, ref drainProcRev);
                    if (WaitForSingleObject(pi.ProcessHandle, 40u) == WaitObject0)
                    {
                        exited = true;
                        break;
                    }
                }

                Assert.True(exited, $"[{arch}] --negative-fp-only target did not exit within 25s.");
                Assert.True(GetExitCodeProcess(pi.ProcessHandle, out uint exitCode));
                Assert.Equal(0u, exitCode);
            }
            finally
            {
                if (!resumed)
                {
                    _ = TerminateProcess(pi.ProcessHandle, 1u);
                }
            }

            DateTimeOffset drainDeadline = DateTimeOffset.UtcNow.AddSeconds(8);
            while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < drainDeadline)
            {
                DrainCollectorBatchesAndArtifactChunks(collector, $"neg-fp-{arch}", batches, chunks, ref drainCursor, ref drainProcRev);
                await Task.Delay(25, ct);
            }

            DrainCollectorBatchesAndArtifactChunks(collector, $"neg-fp-{arch}", batches, chunks, ref drainCursor, ref drainProcRev);
            Assert.Equal(0, hookManager.ActiveSessionCount);
            Assert.False(hookManager.IsCircuitBreakerTripped);

            using (var db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance))
            {
                MergeBatchesThroughWireProtocol(db, sandboxName, batches);
            }

            HashSet<string> signals = ReadAllSignalCodesFromSqlite(dbPath);
            Assert.DoesNotContain("PoolPartyInjection", signals);
            Assert.DoesNotContain("CredentialDump", signals);
            Assert.DoesNotContain("ScreenCapture", signals);

            // Prove hooks actually executed for all local/negative APIs (no silent hook miss).
            using var verifyDb = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance);
            foreach (string apiName in new[]
            {
                "NtQueryInformationWorkerFactory",
                "NtSetIoCompletion",
                "MiniDumpWriteDump",
                "VaultEnumerateVaults",
                "CredEnumerateW",
                "BitBlt",
            })
            {
                TelemetryPageResponse page = verifyDb.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: sandboxId,
                    Tab: TelemetryPageTab.Api,
                    Page: 1,
                    PageSize: 10,
                    FilterGroup: new TelemetryFilterGroup(
                        TelemetryFilterLogic.And,
                        [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, apiName)])));
                Assert.True(page.TotalCount > 0, $"[{arch}] Expected {apiName} API event in --negative-fp-only run.");
            }
        }
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookFoldsZeroAccessHandleFloodsWithoutLosingCallsOrderOrOtherCopies(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "dup-flood", TestContext.Current.CancellationToken);
        uint sourceA = run.Report["sourceA"];
        uint sourceB = run.Report["sourceB"];

        // Phase 1: thousands of calls become a handful of records that still add up. The first call is
        // a record of its own, so the consumer learns at once that the process was touched.
        List<HandleCopy> flood = run.CopiesInPhase(1);
        Assert.All(flood, copy => Assert.Equal((sourceA, 0u, 0u), (copy.SourcePid, copy.Access, copy.Options)));
        Assert.Equal(1u, flood[0].Repeat);
        Assert.Equal(run.Report["flood"], SumCalls(flood));
        Assert.InRange(flood.Count, 2, 10 + (int)(run.Report["floodMs"] / 500u));

        // Phase 2: the copy with rights is a record of its own, after exactly the calls made before it.
        List<HandleCopy> mixed = run.CopiesInPhase(2);
        int rightsIndex = mixed.FindIndex(static copy => copy.Access != 0u);
        Assert.True(rightsIndex > 0);
        Assert.Equal((0x2u, 1u), (mixed[rightsIndex].Access, mixed[rightsIndex].Repeat));
        Assert.Equal(run.Report["mixedEachSide"], SumCalls(mixed.Take(rightsIndex)));
        Assert.Equal(run.Report["mixedEachSide"], SumCalls(mixed.Skip(rightsIndex + 1)));
        Assert.All(mixed.Skip(rightsIndex + 1), static copy => Assert.Equal(0u, copy.Access));

        // Phase 3: pseudo-handle sources, same-access, close-source, inheritable and own-process copies.
        List<HandleCopy> shapes = run.CopiesInPhase(3);
        int shapeCalls = (int)run.Report["shapeCalls"];
        Assert.All(shapes, static copy => Assert.Equal(1u, copy.Repeat));
        Assert.Equal(shapeCalls * 5, shapes.Count(static copy => copy.Options == 0u));
        Assert.Equal(shapeCalls, shapes.Count(static copy => copy.Options == 1u));
        Assert.Equal(shapeCalls * 2, shapes.Count(static copy => copy.Options == 2u));

        // Phase 4: two sources in turn are counted apart.
        List<HandleCopy> interleaved = run.CopiesInPhase(4).FindAll(static copy => copy.Access == 0u);
        Assert.Equal(run.Report["interleavedEach"], SumCalls(interleaved.Where(copy => copy.SourcePid == sourceA)));
        Assert.Equal(run.Report["interleavedEach"], SumCalls(interleaved.Where(copy => copy.SourcePid == sourceB)));
        Assert.InRange(interleaved.Count, 2, 40);

        // Phase 5: a record never mixes calls that worked with calls that failed.
        List<HandleCopy> statuses = run.CopiesInPhase(5);
        Assert.Equal(run.Report["statusEach"], SumCalls(statuses.Where(static copy => copy.Status == 0u)));
        Assert.Equal(
            run.Report["statusEach"],
            SumCalls(statuses.Where(copy => copy.Status == run.Report["bogusStatus"])));
        Assert.NotEqual(0u, run.Report["bogusStatus"]);

        // Phase 6: code without a backing module is never folded.
        List<HandleCopy> unbacked = run.CopiesInPhase(6);
        Assert.Equal((int)run.Report["unbackedCalls"], unbacked.Count);
        Assert.All(unbacked, static copy => Assert.Equal((1u, 2u), (copy.Repeat, copy.TrustTier)));

        // Phase 7: held calls are reported by the next unrelated API call, not by the next handle copy.
        long unrelatedCall = run.Events
            .Single(ev => ev.ApiName == "GetSystemMetrics" && ev.Sequence > run.MarkerSequence(7))
            .Sequence;
        Assert.Equal(
            run.Report["idleCalls"],
            SumCalls(run.CopiesInPhase(7).Where(copy => copy.Sequence < unrelatedCall)));

        // No copy of the whole run gives rights to a handle of the caller that had none.
        Assert.DoesNotContain(run.Copies, static copy => copy.Raises);

        // Phase 8: process exit reports what is still held.
        Assert.Equal(
            run.Report["tailCalls"],
            SumCalls(run.CopiesInPhase(8).Where(static copy => copy.Access == 0u)));
        Assert.DoesNotContain("PoolPartyInjection", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookCountsEveryZeroAccessCopyWhenManyThreadsFloodOneSource(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "dup-threads", TestContext.Current.CancellationToken);

        List<HandleCopy> copies = run.CopiesInPhase(1);
        List<HandleCopy> withoutRights = copies.FindAll(static copy => copy.Access == 0u);
        List<HandleCopy> withRights = copies.FindAll(static copy => copy.Access != 0u);
        Assert.All(copies, copy => Assert.Equal(run.Report["sourceA"], copy.SourcePid));
        Assert.Equal(run.Report["threadCalls"], SumCalls(withoutRights));
        Assert.Equal((int)run.Report["threadRightsCopies"], withRights.Count);
        Assert.All(withRights, static copy => Assert.Equal(1u, copy.Repeat));
        Assert.InRange((uint)withoutRights.Count, 1u, run.Report["threadCalls"] / 40u);
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookReportsThreadPoolInjectionThroughZeroAccessCopyThatIsRaised(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "dup-raise", TestContext.Current.CancellationToken);
        Assert.Contains("PoolPartyInjection", run.SignalCodes);
        HandleCopy raise = Assert.Single(run.Copies, static copy => copy.Access == 0x1F0003u);
        Assert.Equal(((uint)run.ProcessId, 0u, 1u), (raise.SourcePid, raise.Status, raise.Repeat));

        // The copies that give rights to a handle without any say so, whichever process receives them. An
        // ordinary copy that asks for rights (0x100002, an own event given to the child) does not.
        Assert.Equal(
            [(0u, false), (0x2u, true), (0x10_0002u, false), (0x1F_0003u, true)],
            run.Copies
                .Where(static copy => copy.Options == 0u)
                .Select(static copy => (copy.Access, copy.Raises)));
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookReportsCopyThatAsksForMoreRightsOverAnotherProcess(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "dup-more-rights", TestContext.Current.CancellationToken);
        List<HandleCopy> RecordsAfterMarker(uint phase) =>
            [.. run.Copies.Where(copy =>
                copy.Sequence > run.MarkerSequence(phase) && copy.Sequence < run.MarkerSequence(phase + 1u))];

        // Processes with full access (two), VM write and a closed source, GENERIC_READ and MAXIMUM_ALLOWED, then
        // threads with full access and THREAD_SET_CONTEXT. Windows checks the target again and grants all of them.
        List<HandleCopy> raised = RecordsAfterMarker(1u);
        Assert.Equal(
            [(0x1F_FFFFu, 0u), (0x1F_FFFFu, 0u), (0x20u, 1u), (0x8000_0000u, 0u), (0x200_0000u, 0u), (0x1F_FFFFu, 0u), (0x10u, 0u)],
            raised.Select(static copy => (copy.Access, copy.Options)));
        Assert.All(raised, copy =>
            Assert.Equal(((uint)run.ProcessId, 0u, 1u, true), (copy.SourcePid, copy.Status, copy.Repeat, copy.Raises)));

        // Refused ones, equal or fewer rights, and what runtimes, browsers and builds do with their own handles.
        Assert.Empty(RecordsAfterMarker(2u));
    }

    [Theory]
    [InlineData("x64", "dup-direct")]
    [InlineData("x64", "dup-direct-closed")]
    [InlineData("x86", "dup-direct")]
    [InlineData("x86", "dup-direct-closed")]
    public async Task HookReportsThreadPoolInjectionThroughCopiedHandle(string arch, string scenario)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, scenario, TestContext.Current.CancellationToken);
        Assert.Contains("PoolPartyInjection", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64", "dup-raise-twice")]
    [InlineData("x64", "dup-move-raise-twice")]
    [InlineData("x64", "dup-recopy")]
    [InlineData("x64", "dup-recopy-tagged")]
    [InlineData("x86", "dup-raise-twice")]
    [InlineData("x86", "dup-move-raise-twice")]
    [InlineData("x86", "dup-recopy")]
    [InlineData("x86", "dup-recopy-tagged")]
    public async Task HookReportsThreadPoolInjectionThroughCopiesOfCopiedHandle(string arch, string scenario)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, scenario, TestContext.Current.CancellationToken);
        Assert.Contains("PoolPartyInjection", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64", "dup-weak-source")]
    [InlineData("x64", "dup-weak-target")]
    [InlineData("x86", "dup-weak-source")]
    [InlineData("x86", "dup-weak-target")]
    public async Task HookReportsThreadPoolInjectionWhenProcessHandleOnlyAllowsCopying(string arch, string scenario)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, scenario, TestContext.Current.CancellationToken);
        Assert.Contains("PoolPartyInjection", run.SignalCodes);

        // The record does not guess: the process that could not be identified stays unknown.
        TelemetryApiEvent copy = run.Events.Last(static ev => ev.ApiName == "NtDuplicateObject");
        bool isSourceUnknown = scenario == "dup-weak-source";
        Assert.Equal(
            isSourceUnknown ? (0u, (uint)run.ProcessId) : (run.Report["sourceA"], 0u),
            (ReadUIntArgument(copy, "src=pid=") ?? 0u, ReadUIntArgument(copy, "dst=pid=") ?? 0u));
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookReportsThreadPoolInjectionWhenTargetClosesItsHandleDuringTheCall(string arch)
    {
        string[] functions =
        [
            "NtQueryInformationWorkerFactory",
            "NtSetInformationWorkerFactory",
            "NtSetIoCompletion",
            "NtSetIoCompletionEx",
            "NtAssociateWaitCompletionPacket",
            "NtAlpcSetInformation",
            "NtSetInformationJobObject",
            "NtSetTimer2",
            "TpAllocIoCompletion",
            "TpAllocAlpcCompletion",
            "TpAllocAlpcCompletionEx",
            "TpAllocJobNotification",
        ];

        // One run each: the collector keeps one signal of a kind per process.
        List<string> missed = [];
        foreach (string function in functions)
        {
            HandleProbeRun run = await RunHandleProbeAsync(
                arch, $"dup-target-ends-{function}", TestContext.Current.CancellationToken);
            Assert.Contains(run.Events, ev => ev.ApiName == function);
            if (!run.SignalCodes.Contains("PoolPartyInjection"))
            {
                missed.Add(function);
            }
        }

        Assert.True(missed.Count == 0, $"[{arch}] No signal for: {string.Join(", ", missed)}");
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookIgnoresOwnPortCopiedThroughProcessHandleThatOnlyAllowsCopying(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "dup-weak-own", TestContext.Current.CancellationToken);
        Assert.Contains(run.Events, static ev => ev.ApiName == "NtSetIoCompletion");
        Assert.DoesNotContain("PoolPartyInjection", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookIgnoresHandlesOfOtherProcessesThatAreOnlyQueriedAndClosed(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "dup-weak-list", TestContext.Current.CancellationToken);
        Assert.Equal(
            (int)run.Report["listed"],
            run.Copies.Count(static copy => copy is { Options: 2u, SourcePid: 0u, Status: 0u }));
        Assert.DoesNotContain("PoolPartyInjection", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookReportsTypeQueriesOnlyForDebugObjectsAndUnbackedCode(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "object-types", TestContext.Current.CancellationToken);
        Assert.Equal(
            [("ObjectTypeInformation", 1u), ("ObjectTypesInformation", 1u), ("ObjectTypeInformation", 2u)],
            run.Events
                .Where(static ev => ev.ApiName == "NtQueryObject")
                .Select(static ev => (ev.ArgumentsSummary!.Split("infoClass=")[1].Split(',')[0], ev.CallerTrustTier)));
        Assert.Contains("AntiDebugQuery", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64", "list-handles")]
    [InlineData("x64", "list-handles-weak")]
    [InlineData("x86", "list-handles")]
    [InlineData("x86", "list-handles-weak")]
    public async Task HookKeepsUpWithProgramThatListsHandlesAndCountsEveryCopy(string arch, string scenario)
    {
        // The run fails when a single record is dropped.
        HandleProbeRun run = await RunHandleProbeAsync(arch, scenario, TestContext.Current.CancellationToken);
        bool isWeak = scenario.EndsWith("weak", StringComparison.Ordinal);
        uint sourceA = isWeak ? 0u : run.Report["sourceA"];
        uint sourceB = isWeak ? 0u : run.Report["sourceB"];
        string handleA = $"0x{run.Report["handleA"]:X}";
        string handleB = $"0x{run.Report["handleB"]:X}";

        // Phase 1: the list.
        List<HandleCopy> list = run.CopiesInPhase(1);
        Assert.All(list, copy => Assert.Equal((sourceA, handleA, 0u), (copy.SourcePid, copy.SourceHandle, copy.Access)));
        Assert.Equal(run.Report["listed"], SumCalls(list));
        Assert.InRange(list.Count, 2, 50 + (int)(run.Report["listMs"] / 500u));
        Assert.DoesNotContain(run.Events, static ev => ev.ApiName == "NtQueryObject");

        // Phase 2: the copy with rights comes after exactly the calls made before it, also when only one of the two
        // handles for the process tells which process that is.
        List<HandleCopy> mixed = run.CopiesInPhase(2);
        int rightsIndex = mixed.FindIndex(static copy => copy.Access != 0u);
        Assert.True(rightsIndex > 0);
        Assert.Equal(run.Report["sourceA"], mixed[rightsIndex].SourcePid);
        Assert.Equal(run.Report["mixedEachSide"], SumCalls(mixed.Take(rightsIndex)));
        Assert.Equal(run.Report["mixedEachSide"], SumCalls(mixed.Skip(rightsIndex + 1)));

        // Phase 3: two sources in turn are counted apart.
        List<HandleCopy> interleaved = run.CopiesInPhase(3);
        Assert.Equal(run.Report["interleavedEach"], SumCalls(interleaved.Where(copy => copy.SourceHandle == handleA)));
        Assert.Equal(run.Report["interleavedEach"], SumCalls(interleaved.Where(copy => copy.SourceHandle == handleB)));
        Assert.InRange(interleaved.Count, 2, 40);

        // Phase 4: one handle value for two processes in turn. Records that name a process never mix the two, and those
        // that cover both name none.
        List<HandleCopy> reused = run.CopiesInPhase(4);
        Assert.Equal(run.Report["mixedEachSide"] * 2u, SumCalls(reused));
        if (isWeak)
        {
            Assert.All(reused, copy => Assert.Equal((0u, handleA), (copy.SourcePid, copy.SourceHandle)));
        }
        else
        {
            Assert.Equal(run.Report["mixedEachSide"], SumCalls(reused.Where(copy => copy.SourcePid == sourceA)));
            Assert.Equal(run.Report["mixedEachSide"], SumCalls(reused.Where(copy => copy.SourcePid == sourceB)));
        }

        // Phase 5: many handles for one process in turn. They are counted apart unless the process is known.
        List<HandleCopy> many = run.CopiesInPhase(5);
        uint handles = run.Report["sourceHandles"];
        Assert.Equal(run.Report["mixedEachSide"] * handles, SumCalls(many));
        Assert.InRange(many.Count, 1, (int)handles * 10);
        if (isWeak)
        {
            IEnumerable<uint> callsPerHandle = many.GroupBy(static copy => copy.SourceHandle).Select(SumCalls);
            Assert.Equal(Enumerable.Repeat(run.Report["mixedEachSide"], (int)handles), callsPerHandle);
        }
    }

    [Theory]
    [InlineData("x64", "dup-reuse")]
    [InlineData("x64", "dup-reuse-direct")]
    [InlineData("x64", "dup-reuse-recopy")]
    [InlineData("x86", "dup-reuse")]
    [InlineData("x86", "dup-reuse-direct")]
    [InlineData("x86", "dup-reuse-recopy")]
    public async Task HookIgnoresOwnPortsThatReuseTheValueOfClosedCopy(string arch, string scenario)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, scenario, TestContext.Current.CancellationToken);
        Assert.Contains(run.Events, static ev => ev.ApiName == "NtSetIoCompletion");
        Assert.DoesNotContain("PoolPartyInjection", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookReportsEveryPrivilegeBeingEnabledOrThatTheListIsUnknown(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "privileges", TestContext.Current.CancellationToken);
        List<TelemetryApiEvent> calls = [.. run.Events.Where(static ev => ev.ApiName == "NtAdjustPrivilegesToken")];
        const uint Backup = 17u;
        const uint Debug = 20u;

        // Number of entries in the list, reported first privilege, reported mask (null: unknown).
        (uint Count, uint FirstLuid, uint? Enabled)[] expected =
        [
            (1u, Debug, 1u << (int)Debug),
            (3u, Backup, (1u << (int)Backup) | (1u << (int)Debug)),
            (4u, 8u, 1u << 8),
            (18u, Debug, 1u << (int)Debug),
            (35u, 3u, 0xFFFF_FFFCu),
            (65u, 23u, null),
            (2u, Debug, 0u),
            (24u, 23u, null),
        ];
        Assert.Equal(
            expected,
            calls.Select(static ev => (
                ReadUIntArgument(ev, "privCount=")!.Value,
                ReadUIntArgument(ev, "firstLuid=")!.Value,
                ReadUIntArgument(ev, "enabledPrivs="))));
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookMarksThreadTokensThatGiveNothingTheProcessLacks(string arch)
    {
        // The hook has room for about 30 groups and marks nothing for an account with more.
        using (var account = WindowsIdentity.GetCurrent())
        {
            Assert.SkipWhen(account.Groups?.Count > 25, "This account is in too many groups.");
        }

        HandleProbeRun run = await RunHandleProbeAsync(arch, "thread-tokens", TestContext.Current.CancellationToken);
        const string SetToken = "SetThreadToken";
        const string Impersonate = "ImpersonateLoggedOnUser";
        (string Case, string Api, bool IsMarked)[] cases =
        [
            ("plainCopy", SetToken, true),
            ("switchedOn", SetToken, true),
            ("identifyOnly", SetToken, true),
            ("ownThread", SetToken, true),
            ("childThread", SetToken, false),
            ("noQuery", SetToken, false),
            ("refused", SetToken, false),
            ("otherLogon", SetToken, false),
            ("linkedLogon", SetToken, false),
            ("otherGroups", SetToken, false),
            ("impersonateOwn", Impersonate, true),
            ("impersonateOther", Impersonate, false),
            ("impersonateRefused", Impersonate, false),
            ("impersonateLowered", Impersonate, false),
            ("morePrivileges", SetToken, false),
            ("moreIntegrity", SetToken, false),
            ("impersonateLimited", Impersonate, false),
        ];

        // An account without elevation has no second logon.
        (string Case, string Api, bool IsMarked)[] expected = [.. cases.Where(item => run.Report[item.Case] != 0u)];
        Assert.Equal(run.Report["linkedLogon"] != 0u ? cases.Length : cases.Length - 1, expected.Length);
        Assert.Equal(
            expected.Select(item => (item.Api, run.Report[item.Case], item.IsMarked ? "true" : null)),
            run.Events
                .Where(static ev => ev.ApiName is SetToken or Impersonate)
                .Select(static ev => (
                    ev.ApiName,
                    ReadUIntArgument(ev, "token=")!.Value,
                    ev.ArgumentsSummary!.Split(", sameLogon=") is [_, string mark] ? mark : null)));
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookMarksNamesWithNulAsCutOff(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "key-names", TestContext.Current.CancellationToken);
        (string Name, bool CutOff)[] NamesOf(string apiName) =>
        [
            .. run.Events
                .Where(ev => ev.ApiName == apiName)
                .Select(static ev => (
                    Name: ev.ArgumentsSummary?.Split(',')[0].Replace("path=", string.Empty, StringComparison.Ordinal) ?? string.Empty,
                    CutOff: (ev.Flags & HookAbiConstants.EventFlagTruncated) != 0))
                .Where(static name => name.Name.StartsWith("Sv", StringComparison.Ordinal)),
        ];

        // Windows uses all characters of these names, so each NUL makes it another key, value or file.
        (string, bool)[] expected = [("SvPlain", false), ("SvInside", true), ("SvFinal", true)];
        Assert.Equal(expected, NamesOf("NtCreateKey"));
        Assert.Equal(expected, NamesOf("NtOpenKeyEx"));
        Assert.Equal(expected, NamesOf("NtSetValueKey"));
        Assert.Equal(expected, NamesOf("NtDeleteValueKey"));
        Assert.Equal(expected, NamesOf("NtCreateFile"));

        // The last one asked for the part before the NUL only. Without the mark it looks the same as the second.
        Assert.Equal([.. expected, ("SvInside", false)], NamesOf("NtOpenKey"));

        // An ordinary string ends at its NUL, so nothing was cut off.
        Assert.Equal([(@"SvNoSuchFolder\SvPlain", false)], NamesOf("DeleteFileW"));

        // What Windows itself reads is only recorded for the sessions of the event log: SvUnreported is not listed above.
        Assert.Single(run.Events, static ev => ev.ApiName == "NtOpenKey"
            && ev.ArgumentsSummary?.Contains("EventLog-SvSession", StringComparison.Ordinal) == true);
    }

    [Theory]
    [InlineData(false, "query {0} /s", 1, false)]
    [InlineData(true, "query {0} /s", 1, false)]
    [InlineData(false, @"query {0}\{1}", 1, false)]
    [InlineData(true, @"query {0}\{1}", 1, false)]
    [InlineData(false, @"add {0}\{1} /v Start /t REG_DWORD /d 4 /f", 1, true)]
    [InlineData(true, @"add {0}\{1} /v Start /t REG_DWORD /d 4 /f", 1, true)]
    [InlineData(false, @"delete {0}\{1} /v Start /f", 1, true)]
    [InlineData(true, @"delete {0}\{1} /v Start /f", 1, true)]
    [InlineData(false, @"delete {0}\{1} /f", 2, true)]
    [InlineData(true, @"delete {0}\{1} /f", 2, true)]
    public async Task RegExeMayReadTheAgentKeyButNotChangeIt(bool isX86, string command, int opens, bool isTampering)
    {
        // A key below HKCU stands in for the services key, and the test tells the guest what the kernel would say.
        const string AgentService = SandvisorConstants.GuestAgentServiceName;
        const string AgentKey = @"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\" + AgentService;
        string root = $@"Software\SandvisorTests-{Guid.NewGuid():N}";
        try
        {
            foreach (string name in new[] { "Contoso", AgentService, "Tailspin" })
            {
                using RegistryKey service = Registry.CurrentUser.CreateSubKey(
                    $@"{root}\{name}", writable: true, RegistryOptions.Volatile);
                service.SetValue("Start", 2);
            }

            string regExe = Path.Combine(
                Environment.GetFolderPath(isX86 ? Environment.SpecialFolder.SystemX86 : Environment.SpecialFolder.System),
                "reg.exe");
            HookedProgramRun run = await RunHookedProgramAsync(
                regExe,
                string.Format(CultureInfo.InvariantCulture, command, $@"HKCU\{root}", AgentService),
                CreateTempWorkspace("SandvisorRegExe"),
                TestContext.Current.CancellationToken,
                (collector, events) =>
                {
                    TelemetryApiEvent[] agentKeyOpens =
                    [
                        .. events.Where(static ev => ev.ApiName is "NtOpenKey" or "NtOpenKeyEx" or "NtCreateKey"
                            && ev.ArgumentsSummary?.EndsWith(AgentService, StringComparison.Ordinal) == true),
                    ];
                    Assert.Equal(opens, agentKeyOpens.Length);

                    // The kernel events of a program come before the event of its end.
                    TelemetryApiEvent first = agentKeyOpens[0];
                    collector.RegisterTrackedRootProcess(first.ProcessId, regExe, commandLine: null);
                    collector.RecordProcessStart(
                        first.ProcessId, parentProcessId: 0, regExe, processStartKey: first.ProcessStartKey);
                    foreach (TelemetryApiEvent open in agentKeyOpens)
                    {
                        // The event does not show the access. Creating a key that exists only opens it.
                        collector.HandleKernelRegistryEvent(
                            eventId: 2,
                            open.ProcessId,
                            open.ProcessStartKey,
                            pointerSize: 8,
                            EtwTestPayloads.OpenKey(AgentKey),
                            open.TimestampUtc.ToFileTime());
                    }

                    collector.FlushHeldAgentOpens();
                });

            string[] expected = isTampering ? ["AgentOrEtwRegistryTamperProbe"] : ["AgentRegistryObserved"];
            Assert.Equal(
                expected,
                run.Signals.Select(static signal => signal.SignalCode).Where(static code => code.Contains("Registry")).Distinct());
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(root, throwOnMissingSubKey: false);
        }
    }

    [Theory]
    [InlineData("x64", "dump-honest")]
    [InlineData("x64", "dump-wrong-id")]
    [InlineData("x64", "dump-own")]
    [InlineData("x64", "dump-no-query")]
    [InlineData("x64", "dump-snapshot")]
    [InlineData("x64", "dump-snapshot-as-own")]
    [InlineData("x64", "dump-own-snapshot-forged")]
    [InlineData("x64", "dump-swapped")]
    [InlineData("x86", "dump-honest")]
    [InlineData("x86", "dump-wrong-id")]
    [InlineData("x86", "dump-own")]
    [InlineData("x86", "dump-no-query")]
    [InlineData("x86", "dump-snapshot")]
    [InlineData("x86", "dump-snapshot-as-own")]
    [InlineData("x86", "dump-own-snapshot-forged")]
    [InlineData("x86", "dump-swapped")]
    public async Task HookNamesTheDumpedProcessByItsHandleAndNeverByTheCallersClaim(string arch, string scenario)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, scenario, TestContext.Current.CancellationToken);
        uint argument = run.Report["argument"];
        uint target = scenario switch
        {
            "dump-honest" or "dump-wrong-id" => run.Report["child"],
            "dump-own" => (uint)run.ProcessId,
            _ => 0u,
        };

        // With an unknown target the call record keeps a claim that names another process, so a dump of
        // lsass through a snapshot is still found, but never a claim that the caller dumped itself.
        TelemetryApiEvent call = Assert.Single(run.Events, static ev => ev.ApiName == "MiniDumpWriteDump");
        uint shownTarget = target == 0u && argument != (uint)run.ProcessId ? argument : target;
        Assert.Equal(shownTarget, ReadUIntArgument(call, "targetPid="));

        const uint DumpType = 0x20u;
        TelemetrySecuritySignal signal = Assert.Single(run.Signals, static signal => signal.SignalCode == "CredentialDump");
        string aux = string.Create(CultureInfo.InvariantCulture, $"aux=0x{((ulong)target << 32) | DumpType:X})");
        Assert.EndsWith(aux, signal.Detail, StringComparison.Ordinal);

        // The text of the signal says when the claim was not confirmed, and repeats it.
        string claim = $"named process {argument} but";
        if (scenario == "dump-honest")
        {
            Assert.Equal(1u, run.Report["dumped"]);
            Assert.DoesNotContain("named process", signal.Summary, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains(claim, signal.Summary, StringComparison.Ordinal);
            Assert.EndsWith(target == 0u ? "is unknown" : $"process {target}", signal.Summary, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("x64", "dump-own-snapshot")]
    [InlineData("x64", "dump-own-snapshot-strict")]
    [InlineData("x86", "dump-own-snapshot")]
    [InlineData("x86", "dump-own-snapshot-strict")]
    public async Task HookIgnoresProgramThatDumpsASnapshotOfItself(string arch, string scenario)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, scenario, TestContext.Current.CancellationToken);
        Assert.Equal(1u, run.Report["dumped"]);
        TelemetryApiEvent call = Assert.Single(run.Events, static ev => ev.ApiName == "MiniDumpWriteDump");
        Assert.Equal((uint)run.ProcessId, ReadUIntArgument(call, "targetPid="));
        Assert.DoesNotContain("CredentialDump", run.SignalCodes);
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task HookReportsWhatAProgramWritesIntoItsNewChildButNotWhatCreateProcessWrites(string arch)
    {
        HandleProbeRun run = await RunHandleProbeAsync(arch, "create-early", TestContext.Current.CancellationToken);
        uint child = run.Report["child"];
        List<TelemetryApiEvent> onChild =
            [.. run.Events.Where(ev => ReadUIntArgument(ev, "target=pid=") == child)];

        // CreateProcess was the first thing the program did, and the hooks saw it from the start.
        Assert.Contains(run.Events, static ev => ev.ApiName == "NtCreateUserProcess");
        Assert.Contains(run.Events, static ev => ev.ApiName == "CreateProcessInternalW");

        // The compatibility data that Windows writes is left out; the 64 bytes of the program are not.
        TelemetryApiEvent write = Assert.Single(onChild, static ev => ev.ApiName == "NtWriteVirtualMemory");
        Assert.Equal(64u, ReadUIntArgument(write, "size="));
        Assert.Contains(onChild, static ev => ev.ApiName == "NtSetContextThread");

        TelemetrySecuritySignal signal =
            Assert.Single(run.Signals, static signal => signal.SignalCode == "ProcessHollowing");
        Assert.EndsWith(": executable view mapped, thread context set", signal.Summary, StringComparison.Ordinal);
        Assert.Contains($"aux=0x{child:X}", signal.Detail, StringComparison.Ordinal);
    }

    /// <summary>One <c>NtDuplicateObject</c> record as the consumer received it.</summary>
    private sealed record HandleCopy(
        long Sequence,
        uint SourcePid,
        string SourceHandle,
        uint Access,
        uint Options,
        uint Repeat,
        uint Status,
        uint TrustTier,
        bool Raises);

    /// <summary>What the consumer received about a program that ran under live injection.</summary>
    private sealed record HookedProgramRun(
        int ProcessId,
        IReadOnlyList<TelemetryApiEvent> Events,
        IReadOnlyList<TelemetrySecuritySignal> Signals);

    /// <summary>What a run of <c>sv_test_handles_tokens</c> did, and what the consumer received.</summary>
    private sealed record HandleProbeRun(
        int ProcessId,
        IReadOnlyDictionary<string, uint> Report,
        IReadOnlyList<TelemetryApiEvent> Events,
        IReadOnlyList<TelemetrySecuritySignal> Signals)
    {
        private const uint MarkerAccess = 0x0010_0000u;

        public IReadOnlyList<HandleCopy> Copies { get; } =
        [
            .. Events
                .Where(static ev => ev.ApiName == "NtDuplicateObject")
                .Select(static ev => new HandleCopy(
                    ev.Sequence,
                    ReadUIntArgument(ev, "src=pid=") ?? 0u,
                    Regex.Match(ev.ArgumentsSummary!, "0x[0-9A-F]+").Value, // The first argument is the source.
                    ReadUIntArgument(ev, "access=") ?? 0u,
                    ReadUIntArgument(ev, "options=") ?? 0u,
                    ReadUIntArgument(ev, "repeat=") ?? 1u,
                    uint.Parse(ev.ReturnStatus![2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture),
                    ev.CallerTrustTier,
                    ReadUIntArgument(ev, "raises=") == 1u)),
        ];

        public IEnumerable<string> SignalCodes => Signals.Select(static signal => signal.SignalCode);

        /// <summary>The copies made between the marker of <paramref name="phase"/> and the next one.</summary>
        public List<HandleCopy> CopiesInPhase(uint phase)
        {
            long start = MarkerSequence(phase);
            long end = Copies.FirstOrDefault(copy => copy.Access == (MarkerAccess | (phase + 1u)))?.Sequence ?? long.MaxValue;
            return [.. Copies.Where(copy =>
                copy.Sequence > start && copy.Sequence < end && (copy.Access & MarkerAccess) == 0u)];
        }

        public long MarkerSequence(uint phase) =>
            Copies.First(copy => copy.Access == (MarkerAccess | phase)).Sequence;
    }

    private static uint SumCalls(IEnumerable<HandleCopy> copies) =>
        (uint)copies.Sum(static copy => (long)copy.Repeat);

    /// <summary>Reads a decimal or <c>0x</c> number that follows <paramref name="label"/>.</summary>
    private static uint? ReadUIntArgument(TelemetryApiEvent apiEvent, string label)
    {
        string arguments = apiEvent.ArgumentsSummary ?? string.Empty;
        int start = arguments.IndexOf(label, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        string text = arguments[(start + label.Length)..].Split(',', ' ')[0];
        return text.StartsWith("0x", StringComparison.Ordinal)
            ? uint.Parse(text.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            : uint.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Runs one scenario of the native handle and token probe under live injection and returns its
    /// own account of the calls together with every record of that process that was delivered.
    /// </summary>
    private async Task<HandleProbeRun> RunHandleProbeAsync(string arch, string scenario, CancellationToken ct)
    {
        string workspace = CreateTempWorkspace("SandvisorHandleProbe");
        string targetExe = CopyInto(
            Path.Combine(LocateHookReleaseDirectory(), $"sv_test_handles_tokens_{arch}.exe"), workspace);
        string reportPath = Path.Combine(workspace, "report.txt");
        HookedProgramRun run = await RunHookedProgramAsync(targetExe, $"{scenario} \"{reportPath}\"", workspace, ct);

        Dictionary<string, uint> report = new(StringComparer.Ordinal);
        foreach (string line in await File.ReadAllLinesAsync(reportPath, ct))
        {
            string[] pair = line.Split('=');
            report[pair[0]] = uint.Parse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture);
        }

        return new HandleProbeRun(run.ProcessId, report, run.Events, run.Signals);
    }

    /// <summary>
    /// Runs a program under live injection until it ends, and returns every record of that process that was delivered.
    /// No record may be dropped. <paramref name="onEnded"/> can add what the kernel events say about the program.
    /// </summary>
    private async Task<HookedProgramRun> RunHookedProgramAsync(
        string targetExe,
        string arguments,
        string workspace,
        CancellationToken ct,
        Action<KernelTelemetryCollector, IReadOnlyList<TelemetryApiEvent>>? onEnded = null)
    {
        string hookReleaseDir = LocateHookReleaseDirectory();
        using var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorHookedProgram_{Guid.NewGuid():N}",
            enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        using var hookManager = new GuestApiHookManager(
            collector,
            logger: null,
            hookStagingDirectory: Path.Combine(workspace, "staging"),
            localFallbackDirectory: null,
            memoryCaptureDirectory: Path.Combine(workspace, "memcap"));
        foreach ((string hookArch, string fileName) in new[]
        {
            ("x64", SandvisorConstants.HookX64DllFileName),
            ("x86", SandvisorConstants.HookX86DllFileName),
        })
        {
            byte[] hookBytes = await File.ReadAllBytesAsync(Path.Combine(hookReleaseDir, fileName), ct);
            _ = StageIn128KiBChunks(hookManager, hookArch, hookBytes, Convert.ToHexStringLower(SHA256.HashData(hookBytes)));
        }

        hookManager.SetEnabled(true);
        long ringDropsBefore = collector.HookRingDroppedCount;

        string commandLine = $"\"{targetExe}\" {arguments}";
        StartupInfoW startupInfo = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
        bool created = CreateProcessW(
            applicationName: targetExe,
            commandLine: commandLine,
            processAttributes: nint.Zero,
            threadAttributes: nint.Zero,
            inheritHandles: false,
            creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
            environment: nint.Zero,
            currentDirectory: workspace,
            startupInfo: ref startupInfo,
            out ProcessInformation processInfo);
        Assert.True(created, $"CreateProcessW({commandLine}) failed: {Marshal.GetLastPInvokeError()}");

        using var processHandle = new SafeKernelHandle(processInfo.ProcessHandle, ownsHandle: true);
        using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle, ownsHandle: true);
        int processId = unchecked((int)processInfo.ProcessId);
        collector.RegisterTrackedRootProcess(processId, targetExe, commandLine);

        List<GuestTelemetryBatch> batches = [];
        List<TelemetryMemoryArtifactChunk> chunks = [];
        long drainCursor = 0;
        long? drainProcRev = null;
        void Drain() => DrainCollectorBatchesAndArtifactChunks(
            collector, "hooked-program", batches, chunks, ref drainCursor, ref drainProcRev);

        bool exited = false;
        try
        {
            HookInjectionResult injection = hookManager.TryInjectSuspendedProcess(
                processId, processInfo.ProcessHandle, processInfo.ThreadHandle);
            Assert.Equal(HookInjectionStatus.Injected, injection.Status);
            Assert.NotEqual(0xFFFF_FFFFu, ResumeThread(processInfo.ThreadHandle));

            DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(45);
            while (!exited && DateTimeOffset.UtcNow < exitDeadline)
            {
                ct.ThrowIfCancellationRequested();
                Drain();
                exited = WaitForSingleObject(processInfo.ProcessHandle, 20u) == WaitObject0;
            }

            Assert.True(exited, $"{commandLine} did not exit within 45 s.");
            Assert.True(GetExitCodeProcess(processInfo.ProcessHandle, out uint exitCode));
            Assert.True(exitCode == 0u, $"{commandLine} failed with {exitCode}.");
        }
        finally
        {
            if (!exited)
            {
                _ = TerminateProcess(processInfo.ProcessHandle, 1u);
            }
        }

        DateTimeOffset drainDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < drainDeadline)
        {
            Drain();
            await Task.Delay(25, ct);
        }

        Drain();
        Assert.Equal(0, hookManager.ActiveSessionCount);
        Assert.False(hookManager.IsCircuitBreakerTripped);
        Assert.Equal(ringDropsBefore, collector.HookRingDroppedCount);

        TelemetryApiEvent[] events =
        [
            .. batches
                .SelectMany(static batch => batch.ApiEvents ?? [])
                .Where(ev => ev.ProcessId == processId)
                .OrderBy(static ev => ev.Sequence),
        ];
        if (onEnded is not null)
        {
            onEnded(collector, events);
            Drain();
        }

        return new HookedProgramRun(
            processId,
            events,
            [
                // The collector can send a signal again with the next batch; its sequence number stays the same.
                .. batches
                    .SelectMany(static batch => batch.SecuritySignals ?? [])
                    .Where(signal => signal.ProcessId == processId)
                    .DistinctBy(static signal => signal.Sequence),
            ]);
    }

    [Fact]
    public async Task HostUnmappedPeReasonGatingAndEtwSessionTamperFilterEliminateBenignFalsePositives()
    {
        string workspace = CreateTempWorkspace("SandvisorHostPeAndEtwFilter");

        // 1. HostUnmappedPeDetected MUST fire ONLY on anomalous PE capture reasons and exclude
        //    DotNetAssembly, AmsiFullScript, and managed .NET RwToRxUnpack captures.
        using (var configStore = new SandvisorConfigStore(workspace))
        {
            configStore.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            var guestClient = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, guestClient, NullLogger.Instance);
            using var coordinator = new SandboxTelemetryCoordinator(configStore, guestClient, runtime);

            byte[] nativePe = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: true, isDotNet: false, totalImageSize: 0x3000, wipeDos: 0);
            byte[] dotNetPe = HookTestPayloads.BuildSyntheticVirtualPe(is64Bit: true, isDotNet: true, totalImageSize: 0x3000, wipeDos: 0);

            (string SandboxId, byte[] PeBytes, SvMemoryPayloadReason Reason, bool ExpectSignal)[] cases =
            [
                ("sbx-pe-dotnet-asm", dotNetPe, SvMemoryPayloadReason.DotNetAssembly, false),
                ("sbx-pe-amsi", nativePe, SvMemoryPayloadReason.AmsiFullScript, false),
                ("sbx-pe-managed-rwrx", dotNetPe, SvMemoryPayloadReason.RwToRxUnpack, false),
                ("sbx-pe-native-rwrx", nativePe, SvMemoryPayloadReason.RwToRxUnpack, true),
                ("sbx-pe-remote-write", nativePe, SvMemoryPayloadReason.RemotePeWrite, true),
                ("sbx-pe-hollow-diff", nativePe, SvMemoryPayloadReason.HollowResumeDiff, true),
                ("sbx-pe-ghosting", nativePe, SvMemoryPayloadReason.GhostingImage, true),
                ("sbx-pe-early-cascade", nativePe, SvMemoryPayloadReason.EarlyCascade, true),
            ];

            foreach ((string sbId, byte[] peBytes, SvMemoryPayloadReason reason, bool expectSignal) in cases)
            {
                string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sbId);
                _tempDbPaths.Add(dbPath);
                SandboxTelemetryCoordinator.MemoryArtifactIngestResult? res = coordinator.IngestMemoryArtifactChunk(
                    sbId,
                    sbId,
                    new TelemetryMemoryArtifactChunk(
                        ArtifactId: Guid.NewGuid().ToString("N"),
                        ProcessId: 4242,
                        ProcessStartKey: 1ul,
                        BaseAddress: 0x100000ul,
                        Reason: (uint)reason,
                        Sha256Hex: Convert.ToHexStringLower(SHA256.HashData(peBytes)),
                        TotalLength: peBytes.Length,
                        ChunkOffset: 0,
                        ChunkBytes: peBytes,
                        ProcessName: "probe.exe"));
                Assert.NotNull(res);
                Assert.True(res.IsPe);
            }

            // Wait for the 100 ms host signal coalescer (including first-time rule-pack cold load)
            // to flush into SQLite cleanly without brittle fixed-delay races.
            await Task.Delay(350, TestContext.Current.CancellationToken);
            DateTimeOffset flushDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
            foreach ((string sbId, _, SvMemoryPayloadReason reason, bool expectSignal) in cases)
            {
                string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sbId);
                HashSet<string> signals = ReadAllSignalCodesFromSqlite(dbPath);
                if (expectSignal)
                {
                    while (!signals.Contains("HostUnmappedPeDetected") && DateTimeOffset.UtcNow < flushDeadline)
                    {
                        await Task.Delay(50, TestContext.Current.CancellationToken);
                        signals = ReadAllSignalCodesFromSqlite(dbPath);
                    }

                    Assert.True(
                        signals.Contains("HostUnmappedPeDetected"),
                        $"Expected HostUnmappedPeDetected for reason={reason} ({sbId}).");
                }
                else
                {
                    Assert.False(
                        signals.Contains("HostUnmappedPeDetected"),
                        $"Did NOT expect HostUnmappedPeDetected for reason={reason} ({sbId}).");
                }
            }
        }

        // 2. The ETW session tamper filter matches owned sessions + OS security sessions
        //    and suppresses arbitrary private application sessions.
        string ownedSession = $"SandvisorOwnedEtw_{Guid.NewGuid():N}";
        using var collector = new KernelTelemetryCollector(sessionName: ownedSession, enableEtwSession: false);

        Assert.True(collector.IsProtectedEtwSessionName(ownedSession));
        Assert.True(collector.IsProtectedEtwSessionName("EventLog-Security"));
        Assert.True(collector.IsProtectedEtwSessionName("DefenderApiLogger"));
        Assert.True(collector.IsProtectedEtwSessionName("NT Kernel Logger"));
        Assert.True(collector.IsProtectedEtwSessionName("Microsoft-Windows-Threat-Intelligence"));
        Assert.True(collector.IsProtectedEtwSessionName("EventLog-System"));
        Assert.True(collector.IsProtectedEtwSessionName("EventLog-Application"));
        Assert.True(collector.IsProtectedEtwSessionName("DiagLog"));

        Assert.False(collector.IsProtectedEtwSessionName(null));
        Assert.False(collector.IsProtectedEtwSessionName(string.Empty));
        Assert.False(collector.IsProtectedEtwSessionName("MyAppPrivateDiagnosticSession"));
        Assert.False(collector.IsProtectedEtwSessionName("ElectronPerfTrace"));
    }

    [Fact]
    public async Task DotNetInMemoryAssemblyLoadExtractsPeAndDetectsEtwTamper()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HookAbiMetadata.VerifyStructLayouts();

        string hookReleaseDir = LocateHookReleaseDirectory();
        string hookX64Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        Assert.True(File.Exists(hookX64Src), $"Required Sandvisor.Hook.x64.dll not found: '{hookX64Src}'.");

        string dotnetExePath = ResolveDotNetHostExecutablePath();
        Assert.True(File.Exists(dotnetExePath), $"dotnet.exe host not found: '{dotnetExePath}'.");

        string workspace = CreateTempWorkspace("SandvisorDotNetHookE2E");
        string stagingDir = Path.Combine(workspace, "hook-staging");
        string runnerDir = Path.Combine(workspace, "dotnet-runner");
        Directory.CreateDirectory(runnerDir);

        // 1. Emit a real minimal ECMA-335 .NET PE payload assembly + runner executable using .NET 10 BCL.
        const string PayloadMarker = "SANDVISOR_DOTNET_INMEM_ASSEMBLY_MARKER";
        const string PayloadTypeName = "SandvisorInMemPayloadType";
        int expectedReturnValue = PayloadMarker.Length + 0x5A00;

        byte[] payloadPeBytes = HookTestPayloads.BuildMinimalDotNetPayloadAssembly(PayloadTypeName, PayloadMarker);
        string payloadFilePath = Path.Combine(runnerDir, "inmem_payload.bin");
        await File.WriteAllBytesAsync(payloadFilePath, payloadPeBytes, ct);

        string runnerDllPath = Path.Combine(runnerDir, "SvDotNetProbeRunner.dll");
        byte[] runnerBytes = HookTestPayloads.BuildDotNetProbeRunnerAssembly(PayloadTypeName, expectedReturnValue);
        await File.WriteAllBytesAsync(runnerDllPath, runnerBytes, ct);

        string runtimeVersion = ResolveCurrentCoreClrVersion();
        string runtimeConfigJson = string.Create(
            CultureInfo.InvariantCulture,
            $$"""
            {
              "runtimeOptions": {
                "tfm": "net10.0",
                "framework": {
                  "name": "Microsoft.NETCore.App",
                  "version": "{{runtimeVersion}}"
                }
              }
            }
            """);
        await File.WriteAllTextAsync(
            Path.Combine(runnerDir, "SvDotNetProbeRunner.runtimeconfig.json"),
            runtimeConfigJson,
            Encoding.UTF8,
            ct);

        string sandboxId = "sbx-dotnet-inmem";
        string sandboxName = "DotNet InMemory PE & ETW Tamper";
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sandboxId);
        _tempDbPaths.Add(dbPath);

        var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorDotNetHook_{Guid.NewGuid():N}",
            enableEtwSession: false);
        _disposables.Add(collector);
        collector.SetTelemetryEnabled(true);

        var hookManager = new GuestApiHookManager(
            collector,
            logger: null,
            hookStagingDirectory: stagingDir,
            localFallbackDirectory: null,
            memoryCaptureDirectory: null);
        _disposables.Add(hookManager);

        byte[] hookX64Bytes = await File.ReadAllBytesAsync(hookX64Src, ct);
        _ = StageIn128KiBChunks(hookManager, "x64", hookX64Bytes, Convert.ToHexStringLower(SHA256.HashData(hookX64Bytes)));
        hookManager.SetEnabled(true);

        // 2. Launch real child dotnet.exe CREATE_SUSPENDED, inject Sandvisor.Hook.x64.dll, and resume.
        long drainCursor = 0;
        long? drainProcRev = null;
        List<GuestTelemetryBatch> capturedBatches = [];
        List<TelemetryMemoryArtifactChunk> capturedChunks = [];

        StartupInfoW si = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
        string commandLine = $"\"{dotnetExePath}\" \"{runnerDllPath}\" \"{payloadFilePath}\"";
        bool created = CreateProcessW(
            applicationName: dotnetExePath,
            commandLine: commandLine,
            processAttributes: nint.Zero,
            threadAttributes: nint.Zero,
            inheritHandles: false,
            creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
            environment: nint.Zero,
            currentDirectory: runnerDir,
            startupInfo: ref si,
            out ProcessInformation pi);
        int createErr = Marshal.GetLastPInvokeError();
        Assert.True(created, $"CreateProcessW(dotnet.exe) failed with Win32 error {createErr}.");

        using var procHandle = new SafeKernelHandle(pi.ProcessHandle, ownsHandle: true);
        using var threadHandle = new SafeKernelHandle(pi.ThreadHandle, ownsHandle: true);
        int childPid = unchecked((int)pi.ProcessId);

        collector.RegisterTrackedRootProcess(childPid, dotnetExePath, commandLine);

        bool resumed = false;
        try
        {
            HookInjectionResult injection = hookManager.TryInjectSuspendedProcess(
                childPid,
                pi.ProcessHandle,
                pi.ThreadHandle);
            Assert.True(
                injection.Status == HookInjectionStatus.Injected,
                $"[dotnet] Expected HookInjectionStatus.Injected, got {injection.Status} (reason={injection.Reason}).");

            uint prevSuspend = ResumeThread(pi.ThreadHandle);
            Assert.NotEqual(0xFFFF_FFFFu, prevSuspend);
            resumed = true;

            DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(45);
            bool exited = false;
            while (DateTimeOffset.UtcNow < exitDeadline)
            {
                ct.ThrowIfCancellationRequested();
                DrainCollectorBatchesAndArtifactChunks(
                    collector,
                    "dotnet-hook-e2e",
                    capturedBatches,
                    capturedChunks,
                    ref drainCursor,
                    ref drainProcRev);

                if (WaitForSingleObject(pi.ProcessHandle, 50u) == WaitObject0)
                {
                    exited = true;
                    break;
                }
            }

            Assert.True(exited, $"[dotnet] Child dotnet.exe PID {childPid} did not exit within 45s.");
            Assert.True(GetExitCodeProcess(pi.ProcessHandle, out uint exitCode));
            Assert.Equal(0u, exitCode);
        }
        finally
        {
            if (!resumed)
            {
                _ = TerminateProcess(pi.ProcessHandle, 1u);
            }
        }

        DateTimeOffset drainDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < drainDeadline)
        {
            DrainCollectorBatchesAndArtifactChunks(
                collector,
                "dotnet-hook-e2e",
                capturedBatches,
                capturedChunks,
                ref drainCursor,
                ref drainProcRev);
            await Task.Delay(30, ct);
        }

        Assert.Equal(0, hookManager.ActiveSessionCount);
        Assert.False(hookManager.IsCircuitBreakerTripped);
        Assert.Equal(0L, collector.HookRingDroppedCount);

        // Exercise .NET ETW env/cmdline/registry tamper detection paths in KernelTelemetryCollector.
        Assert.True(
            KernelTelemetryCollector.TryFindDotNetEtwTamperInEnvironmentBlock(
                "PATH=C:\\Windows\\System32\0COMPlus_ETWEnabled=0\0\0",
                out string? matchedEnv));
        Assert.Equal("COMPlus_ETWEnabled=0", matchedEnv);
        collector.InspectDotNetEtwTamperCommandLine(
            childPid,
            processStartKey: 0ul,
            imageName: "dotnet.exe",
            commandLine: "cmd.exe /c set DOTNET_EnableDiagnostics=0 && dotnet.exe payload.dll",
            timestampUtc: DateTimeOffset.UtcNow);

        DrainCollectorBatchesAndArtifactChunks(
            collector,
            "dotnet-hook-e2e",
            capturedBatches,
            capturedChunks,
            ref drainCursor,
            ref drainProcRev);

        // 3. Persist batches + streamed memory artifact chunks into Host SandboxTelemetryCoordinator.
        List<SandboxTelemetryCoordinator.MemoryArtifactIngestResult> hostIngested = [];
        using (var db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance))
        {
            MergeBatchesThroughWireProtocol(db, sandboxName, capturedBatches);
        }

        using (var configStore = new SandvisorConfigStore(workspace))
        {
            configStore.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            var guestClient = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, guestClient, NullLogger.Instance);
            using var coordinator = new SandboxTelemetryCoordinator(configStore, guestClient, runtime);

            foreach (TelemetryMemoryArtifactChunk chunk in capturedChunks)
            {
                byte[] wire = TelemetryStreamProtocol.EncodePayload(
                    new TelemetryStreamFrame(TelemetryStreamFrameKind.MemoryArtifactChunk, MemoryArtifactChunk: chunk));
                TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(
                    TelemetryStreamFrameKind.MemoryArtifactChunk,
                    wire);
                Assert.NotNull(decoded.MemoryArtifactChunk);

                SandboxTelemetryCoordinator.MemoryArtifactIngestResult? res =
                    coordinator.IngestMemoryArtifactChunk(sandboxId, sandboxName, decoded.MemoryArtifactChunk);
                if (res is not null)
                {
                    hostIngested.Add(res);
                }
            }
        }

        // 4. Verify signals AND recovered .NET PE artifact!
        HashSet<string> allSignals = ReadAllSignalCodesFromSqlite(dbPath);
        Assert.Contains("DotNetInMemoryAssembly", allSignals);
        Assert.Contains("EtwEventWritePatched", allSignals);
        Assert.Contains("DotNetEtwTampered", allSignals);

        using var verifyDb = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance);
        TelemetryPageResponse clrJitPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Api,
            Page: 1,
            PageSize: 50,
            FilterGroup: new TelemetryFilterGroup(
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, "compileMethod")])));
        Assert.True(clrJitPage.TotalCount > 0, "[dotnet] Missing clrjit!compileMethod API event.");

        TelemetryPageResponse etwPatchPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Api,
            Page: 1,
            PageSize: 20,
            FilterGroup: new TelemetryFilterGroup(
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, "EtwEventWrite")])));
        Assert.True(etwPatchPage.TotalCount > 0, "[dotnet] Missing ntdll!EtwEventWrite tamper API event.");
        Assert.Contains(
            etwPatchPage.ApiEvents!,
            e => !string.IsNullOrWhiteSpace(e.ArgumentsSummary)
                && e.ArgumentsSummary.Contains("EtwEventWriteFull", StringComparison.OrdinalIgnoreCase));

        // Locate recovered .NET PE artifact (either inline in memCapDir or via MemorySnapshotWorker on Host).
        TelemetryPageResponse filesPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Files,
            Page: 1,
            PageSize: 50,
            FilterGroup: new TelemetryFilterGroup(
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "MemoryCapture")])));
        Assert.NotNull(filesPage.Files);

        List<string> candidatePePaths = filesPage.Files
            .Where(f => f.Path.Contains("dotnet_assembly", StringComparison.OrdinalIgnoreCase)
                || f.Path.EndsWith(".pe.bin", StringComparison.OrdinalIgnoreCase))
            .Select(f => f.Path)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        foreach (SandboxTelemetryCoordinator.MemoryArtifactIngestResult ing in hostIngested)
        {
            if (ing.IsDotNet && !candidatePePaths.Contains(ing.HostFilePath, StringComparer.OrdinalIgnoreCase))
            {
                candidatePePaths.Add(ing.HostFilePath);
            }
        }

        Assert.True(candidatePePaths.Count > 0, "[dotnet] Expected at least one dumped .NET PE artifact file.");

        byte[] utf16Marker = Encoding.Unicode.GetBytes(PayloadMarker);
        byte[] asciiTypeMarker = Encoding.ASCII.GetBytes(PayloadTypeName);
        bool verifiedRecoveredDotNetPe = false;
        string? verifiedArtifactPath = null;
        int verifiedArtifactBytes = 0;

        foreach (string candidatePath in candidatePePaths)
        {
            if (!File.Exists(candidatePath))
            {
                continue;
            }

            byte[] dumpedBytes = hostIngested.Exists(ing => string.Equals(ing.HostFilePath, candidatePath, StringComparison.OrdinalIgnoreCase))
                ? MemoryCaptureFile.Read(candidatePath, SandboxTelemetryCoordinator.MaxHostMemoryArtifactTotalBytesPerSandbox)
                : await File.ReadAllBytesAsync(candidatePath, ct);
            PeUnmapResult unmapped = PeMemoryUnmapper.TryUnmap(dumpedBytes);
            if (unmapped.IsPe
                && unmapped.IsDotNet
                && dumpedBytes.AsSpan().IndexOf(utf16Marker) >= 0
                && dumpedBytes.AsSpan().IndexOf(asciiTypeMarker) >= 0)
            {
                Assert.Equal("SvInMemPayload", unmapped.DotNetAssemblyName);
                Assert.Equal("SvInMemPayload", unmapped.DotNetModuleName);
                Assert.False(string.IsNullOrWhiteSpace(unmapped.DotNetRuntimeVersion));
                Assert.True(
                    dumpedBytes.Length <= payloadPeBytes.Length + 0x200,
                    $"[dotnet] Expected flat-file capture near {payloadPeBytes.Length} B (not inflated SizeOfImage), got {dumpedBytes.Length} B.");
                verifiedRecoveredDotNetPe = true;
                verifiedArtifactPath = candidatePath;
                verifiedArtifactBytes = dumpedBytes.Length;
                break;
            }
        }

        Assert.True(
            verifiedRecoveredDotNetPe,
            $"[dotnet] None of {candidatePePaths.Count} captured artifact(s) contained a valid .NET PE with marker '{PayloadMarker}'.");
        Assert.Contains(
            hostIngested,
            ing => string.Equals(ing.DotNetAssemblyName, "SvInMemPayload", StringComparison.Ordinal)
                && Path.GetFileName(ing.HostFilePath).Contains("_SvInMemPayload_", StringComparison.Ordinal));

        TestContext.Current.TestOutputHelper?.WriteLine(
            $"[DOTNET E2E] signals=[{string.Join(", ", allSignals.OrderBy(s => s, StringComparer.Ordinal))}], ClrJitEvents={clrJitPage.TotalCount}, RecoveredDotNetPe='{Path.GetFileName(verifiedArtifactPath)}' ({verifiedArtifactBytes} B)");
    }

    [Fact]
    public void DotNetEtwTamperAndRuntimeModuleLoadDetectionCoversLiveFormsAndFiltersBenignNoise()
    {
        using var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorDotNetRules_{Guid.NewGuid():N}",
            enableEtwSession: false);
        collector.SetTelemetryEnabled(true);

        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        long nowFileTime = nowUtc.ToFileTime();

        // Register distinct tracked PIDs so per-process signal deduplication isolates each case.
        const int PidRegDword = 41001;
        const int PidRegHex00 = 41002;
        const int PidPsSetEnv = 41003;
        const int PidSetxQuoted = 41004;
        const int PidNegPrefix = 41005;
        const int PidDotNetEtwBenign = 41006;
        const int PidDotNetEtwReal = 41007;

        collector.RegisterTrackedRootProcess(PidRegDword, @"C:\Windows\System32\reg.exe", "reg.exe");
        collector.RegisterTrackedRootProcess(PidRegHex00, @"C:\Windows\System32\reg.exe", "reg.exe");
        collector.RegisterTrackedRootProcess(PidPsSetEnv, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe");
        collector.RegisterTrackedRootProcess(PidSetxQuoted, @"C:\Windows\System32\setx.exe", "setx.exe");
        collector.RegisterTrackedRootProcess(PidNegPrefix, @"C:\Windows\System32\cmd.exe", "cmd.exe");
        collector.RegisterTrackedRootProcess(PidDotNetEtwBenign, @"C:\Program Files\dotnet\dotnet.exe", "dotnet.exe");
        collector.RegisterTrackedRootProcess(PidDotNetEtwReal, @"C:\Program Files\dotnet\dotnet.exe", "dotnet.exe");

        // 1. Live REG_DWORD = 0 formatted as "0x00000000 (0)" and hex zero "0x00".
        collector.RecordRegistryEvent(
            action: "SetValue",
            rawKeyPath: @"HKCU\Software\Microsoft\.NETFramework",
            valueName: "ETWEnabled",
            valueData: "0x00000000 (0)",
            processId: PidRegDword,
            timestampUtc: nowUtc);

        collector.RecordRegistryEvent(
            action: "SetValue",
            rawKeyPath: @"HKCU\Environment",
            valueName: "COMPlus_ETWEnabled",
            valueData: "0x00",
            processId: PidRegHex00,
            timestampUtc: nowUtc);

        Assert.True(
            KernelTelemetryCollector.TryFindDotNetEtwTamperInEnvironmentBlock(
                "DOTNET_EnableDiagnostics=0x00\0\0",
                out string? hexEnvMatch));
        Assert.Equal("DOTNET_EnableDiagnostics=0x00", hexEnvMatch);

        Assert.True(
            KernelTelemetryCollector.TryFindDotNetEtwTamperInEnvironmentBlock(
                "PATH=C:\\Windows\0DOTNET_ETWEnabled=0\0\0",
                out string? dotNetEtwEnvMatch));
        Assert.Equal("DOTNET_ETWEnabled=0", dotNetEtwEnvMatch);

        // 2. PowerShell [Environment]::SetEnvironmentVariable and quoted setx wired via InspectTierACommandLine.
        collector.InspectTierACommandLine(
            PidPsSetEnv,
            processStartKey: 0x1001ul,
            imageName: "powershell.exe",
            commandLine: """powershell.exe -NoP -Command [Environment]::SetEnvironmentVariable("COMPlus_ETWEnabled", "0")""",
            timestampUtc: nowUtc);

        collector.InspectTierACommandLine(
            PidSetxQuoted,
            processStartKey: 0x1002ul,
            imageName: "setx.exe",
            commandLine: """setx "COMPlus_ETWEnabled" "0" """,
            timestampUtc: nowUtc);

        // 3. Negative boundary check: MY_COMPlus_ETWEnabled=0 must NOT match.
        collector.InspectTierACommandLine(
            PidNegPrefix,
            processStartKey: 0x1003ul,
            imageName: "cmd.exe",
            commandLine: "cmd.exe /c set MY_COMPlus_ETWEnabled=0 && echo ok",
            timestampUtc: nowUtc);

        // 4. DotNETRuntime ETW: ignore ModuleUnload (153) and benign RefEmit_InMemoryManifestModule (flags 0x4),
        //    while still detecting real ModuleLoad (152) with an empty ModuleILPath.
        static byte[] BuildDotNetModulePayload(ulong moduleId, ulong assemblyId, uint moduleFlags, string ilPath)
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(ilPath + "\0");
            byte[] payload = new byte[24 + pathBytes.Length];
            BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(0, 8), moduleId);
            BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(8, 8), assemblyId);
            BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(16, 4), moduleFlags);
            BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(20, 4), 0u);
            pathBytes.CopyTo(payload.AsSpan(24));
            return payload;
        }

        collector.HandleDotNetRuntimeEvent(
            eventId: 152,
            headerPid: PidDotNetEtwBenign,
            processStartKey: 0x2001ul,
            payload: BuildDotNetModulePayload(0x1111ul, 0x2222ul, 0x4u, "RefEmit_InMemoryManifestModule"),
            rawTimestamp: nowFileTime);

        collector.HandleDotNetRuntimeEvent(
            eventId: 153,
            headerPid: PidDotNetEtwBenign,
            processStartKey: 0x2001ul,
            payload: BuildDotNetModulePayload(0x3333ul, 0x4444ul, 0x0u, string.Empty),
            rawTimestamp: nowFileTime);

        collector.HandleDotNetRuntimeEvent(
            eventId: 152,
            headerPid: PidDotNetEtwReal,
            processStartKey: 0x2002ul,
            payload: BuildDotNetModulePayload(0x5555ul, 0x6666ul, 0x0u, string.Empty),
            rawTimestamp: nowFileTime);

        GuestTelemetryBatch batch = collector.DrainOrGetSince(0, "dotnet-rules-test");
        Assert.NotNull(batch.SecuritySignals);

        HashSet<int> tamperedPids = batch.SecuritySignals
            .Where(s => string.Equals(s.SignalCode, "DotNetEtwTampered", StringComparison.Ordinal))
            .Select(s => s.ProcessId)
            .ToHashSet();

        Assert.Contains(PidRegDword, tamperedPids);
        Assert.Contains(PidRegHex00, tamperedPids);
        Assert.Contains(PidPsSetEnv, tamperedPids);
        Assert.Contains(PidSetxQuoted, tamperedPids);
        Assert.DoesNotContain(PidNegPrefix, tamperedPids);

        Assert.DoesNotContain(
            batch.SecuritySignals,
            s => s.ProcessId == PidDotNetEtwBenign
                && string.Equals(s.SignalCode, "DotNetInMemoryAssembly", StringComparison.Ordinal));
        Assert.Contains(
            batch.SecuritySignals,
            s => s.ProcessId == PidDotNetEtwReal
                && string.Equals(s.SignalCode, "DotNetInMemoryAssembly", StringComparison.Ordinal));

        Assert.NotNull(batch.ApiEvents);
        Assert.DoesNotContain(
            batch.ApiEvents,
            e => e.ProcessId == PidDotNetEtwBenign
                && string.Equals(e.ApiName, "DotNetModuleLoad", StringComparison.Ordinal));
        Assert.Contains(
            batch.ApiEvents,
            e => e.ProcessId == PidDotNetEtwReal
                && string.Equals(e.ApiName, "DotNetModuleLoad", StringComparison.Ordinal));
    }

    private async Task RunOptionATargetAndVerifyEndToEndAsync(
        string architecture,
        string targetExePath,
        string workingDirectory,
        string workspace,
        byte[] hookX64Bytes,
        string hookX64Sha,
        byte[] hookX86Bytes,
        string hookX86Sha,
        CancellationToken ct)
    {
        string sandboxId = $"sbx-option-a-{architecture}";
        string sandboxName = $"Option A Full Surface ({architecture})";
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sandboxId);
        _tempDbPaths.Add(dbPath);

        string stagingDir = Path.Combine(workspace, $"hook-staging-{architecture}");
        string memCapDir = Path.Combine(workspace, $"inline-memcaptures-{architecture}");

        using var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorOptionA_{architecture}_{Guid.NewGuid():N}",
            enableEtwSession: false);
        collector.SetTelemetryEnabled(true);

        using var hookManager = new GuestApiHookManager(
            collector,
            logger: null,
            hookStagingDirectory: stagingDir,
            localFallbackDirectory: null,
            memoryCaptureDirectory: memCapDir);
        _ = StageIn128KiBChunks(hookManager, "x64", hookX64Bytes, hookX64Sha);
        _ = StageIn128KiBChunks(hookManager, "x86", hookX86Bytes, hookX86Sha);
        hookManager.SetEnabled(true);
        Assert.True(hookManager.CanInjectNewProcesses);

        long ringDropsBefore = collector.HookRingDroppedCount;
        long drainCursor = 0;
        long? drainProcRev = null;

        List<GuestTelemetryBatch> capturedBatches = [];
        List<TelemetryMemoryArtifactChunk> capturedChunks = [];

        StartupInfoW si = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
        bool created = CreateProcessW(
            applicationName: targetExePath,
            commandLine: $"\"{targetExePath}\"",
            processAttributes: nint.Zero,
            threadAttributes: nint.Zero,
            inheritHandles: false,
            creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
            environment: nint.Zero,
            currentDirectory: workingDirectory,
            startupInfo: ref si,
            out ProcessInformation pi);
        int createErr = Marshal.GetLastPInvokeError();
        Assert.True(created, $"CreateProcessW(Option A {architecture}) failed with Win32 error {createErr}.");

        using var procHandle = new SafeKernelHandle(pi.ProcessHandle, ownsHandle: true);
        using var threadHandle = new SafeKernelHandle(pi.ThreadHandle, ownsHandle: true);
        int rootPid = unchecked((int)pi.ProcessId);

        collector.RegisterTrackedRootProcess(rootPid, targetExePath, $"\"{targetExePath}\"");

        bool resumed = false;
        try
        {
            HookInjectionResult injection = hookManager.TryInjectSuspendedProcess(
                rootPid,
                pi.ProcessHandle,
                pi.ThreadHandle);
            Assert.True(
                injection.Status == HookInjectionStatus.Injected,
                $"[{architecture}] Expected HookInjectionStatus.Injected, got {injection.Status} (reason={injection.Reason}).");

            uint prevSuspend = ResumeThread(pi.ThreadHandle);
            Assert.NotEqual(0xFFFF_FFFFu, prevSuspend);
            resumed = true;

            DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(45);
            bool exited = false;
            while (DateTimeOffset.UtcNow < exitDeadline)
            {
                ct.ThrowIfCancellationRequested();
                DrainCollectorBatchesAndArtifactChunks(
                    collector,
                    $"option-a-{architecture}",
                    capturedBatches,
                    capturedChunks,
                    ref drainCursor,
                    ref drainProcRev);

                if (WaitForSingleObject(pi.ProcessHandle, 40u) == WaitObject0)
                {
                    exited = true;
                    break;
                }
            }

            Assert.True(exited, $"[{architecture}] Option A target PID {rootPid} did not exit within 45s.");
            Assert.True(GetExitCodeProcess(pi.ProcessHandle, out uint exitCode));
            Assert.Equal(0u, exitCode);
        }
        finally
        {
            if (!resumed)
            {
                _ = TerminateProcess(pi.ProcessHandle, 1u);
            }
        }

        DateTimeOffset sessionDrainDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < sessionDrainDeadline)
        {
            DrainCollectorBatchesAndArtifactChunks(
                collector,
                $"option-a-{architecture}",
                capturedBatches,
                capturedChunks,
                ref drainCursor,
                ref drainProcRev);
            await Task.Delay(30, ct);
        }

        Assert.Equal(0, hookManager.ActiveSessionCount);
        DrainCollectorBatchesAndArtifactChunks(
            collector,
            $"option-a-{architecture}",
            capturedBatches,
            capturedChunks,
            ref drainCursor,
            ref drainProcRev);

        Assert.False(hookManager.IsCircuitBreakerTripped);
        Assert.Equal(ringDropsBefore, collector.HookRingDroppedCount);

        // Persist batches into SQLite WAL DB through real TelemetryStreamProtocol wire framing.
        using (var db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance))
        {
            MergeBatchesThroughWireProtocol(db, sandboxName, capturedBatches);
        }

        // Stream all MemorySnapshotWorker 256 KiB chunks through TelemetryStreamProtocol -> Host
        // SandboxTelemetryCoordinator + PeMemoryUnmapper!
        List<SandboxTelemetryCoordinator.MemoryArtifactIngestResult> hostIngested = [];
        string expectedCapturesDir;
        using (var configStore = new SandvisorConfigStore(workspace))
        {
            configStore.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            var guestClient = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, guestClient, NullLogger.Instance);
            using var coordinator = new SandboxTelemetryCoordinator(configStore, guestClient, runtime);
            expectedCapturesDir = coordinator.GetSandboxMemoryCapturesDirectoryPath(sandboxId);

            foreach (TelemetryMemoryArtifactChunk chunk in capturedChunks)
            {
                byte[] wire = TelemetryStreamProtocol.EncodePayload(
                    new TelemetryStreamFrame(TelemetryStreamFrameKind.MemoryArtifactChunk, MemoryArtifactChunk: chunk));
                TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(
                    TelemetryStreamFrameKind.MemoryArtifactChunk,
                    wire);
                Assert.NotNull(decoded.MemoryArtifactChunk);

                SandboxTelemetryCoordinator.MemoryArtifactIngestResult? res =
                    coordinator.IngestMemoryArtifactChunk(sandboxId, sandboxName, decoded.MemoryArtifactChunk);
                if (res is not null)
                {
                    hostIngested.Add(res);
                }
            }
        }

        // Query persisted SQLite DB and verify EVERY Option A API, TLV v2 ArgumentsSummary,
        // security signal, and Host-persisted AMSI + 128 KiB PE artifact!
        using var verifyDb = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance);
        TelemetrySummaryResponse summary = verifyDb.GetSummary(
            sandboxNameOverride: sandboxName,
            isRunning: false,
            isMonitoringEnabled: true,
            canOfflineScan: false);

        HashSet<string> allSignals = ReadAllSignalCodesFromSqlite(dbPath);
        Assert.DoesNotContain("HookRingTampered", allSignals);
        Assert.DoesNotContain("ApiHookCircuitBreakerTripped", allSignals);

        // 1. Assert ALL required Option A + Phase 4 + Phase 5 APIs fired with NON-EMPTY TLV v2 ArgumentsSummary!
        string[] requiredApisWithNonEmptyArgs =
        [
            "HookInitialized",
            // PoolParty primitives
            "NtCreateJobObject",
            "NtSetInformationJobObject",
            "NtCreateWaitCompletionPacket",
            "NtAssociateWaitCompletionPacket",
            "NtCreateTimer2",
            "NtSetTimer2",
            "NtSetIoCompletion",
            "TpAllocWork",
            "TpPostWork",
            "TpAllocIoCompletion",
            // Fibers & Callbacks & GDI
            "ConvertThreadToFiber",
            "CreateFiber",
            "SwitchToFiber",
            "EnumWindows",
            "CertEnumSystemStore",
            "CopyFile2",
            "BitBlt",
            // Ransomware precursors & FSCTL
            "RmStartSession",
            "RmRegisterResources",
            "RmGetList",
            "RmEndSession",
            "CreateVssBackupComponentsInternal",
            "NtFsControlFile",
            "NtCreateTransaction",
            "NtRollbackTransaction",
            // Credentials, Schannel & WinHTTP
            "MiniDumpWriteDump",
            "VaultEnumerateVaults",
            "CredReadW",
            "NCryptProtectSecret",
            "NCryptUnprotectSecret",
            "WinHttpConnect",
            "WinHttpOpenRequest",
            "WinHttpSetOption",
            "InitializeSecurityContextW",
            // Safe COM, WMI & Script/AMSI
            "CoCreateInstance",
            "CoCreateInstanceEx",
            "CoGetObject",
            "WbemExecQuery",
            "AmsiScanBuffer",
            // Modern Anti-VM / Anti-Debug
            "NtQueryLicenseValue",
            "NtQueryObject",
            "SetupDiGetClassDevsW",
            "SetupDiEnumDeviceInfo",
            "CallNtPowerInformation",
            "GetPwrCapabilities",
            "CreateDXGIFactory1",
            "GetPhysicallyInstalledSystemMemory",
            "RtlGetVersion",
        ];

        List<string> missingApis = [];
        List<string> emptyArgsApis = [];
        foreach (string apiName in requiredApisWithNonEmptyArgs)
        {
            TelemetryPageResponse page = verifyDb.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Api,
                Page: 1,
                PageSize: 20,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, apiName)])));
            if (page.TotalCount == 0 || page.ApiEvents is null or { Count: 0 })
            {
                missingApis.Add(apiName);
                continue;
            }

            bool hasNonEmptyArgs = page.ApiEvents.Any(e => !string.IsNullOrWhiteSpace(e.ArgumentsSummary));
            if (!hasNonEmptyArgs)
            {
                emptyArgsApis.Add(apiName);
            }
        }

        Assert.True(
            missingApis.Count == 0,
            $"[{architecture}] Missing Option A API event(s): [{string.Join(", ", missingApis)}]");
        Assert.True(
            emptyArgsApis.Count == 0,
            $"[{architecture}] Option A API(s) had empty ArgumentsSummary (args=()): [{string.Join(", ", emptyArgsApis)}]");

        // Spot-check key TLV v2 decoded content values across subsystems.
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "HookInitialized", string.Equals(architecture, "x64", StringComparison.Ordinal) ? "arch=64" : "arch=32");
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "CredReadW", "SandvisorTestDummyCred_000");
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "WinHttpConnect", "127.0.0.1");
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "InitializeSecurityContextW", "schannel.sandvisor.local");
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "CoGetObject", "winmgmts:");
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "WbemExecQuery", "Win32_OperatingSystem");
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "AmsiScanBuffer", "SANDVISOR_AMSI_FULL_48K_TEST");
        AssertApiContainsArgs(verifyDb, sandboxId, architecture, "NtQueryLicenseValue", "Kernel-VMDetection-Private");

        // 2. Assert ALL required security signals fired, and double-buffered window BitBlt did NOT FP!
        Assert.DoesNotContain("ScreenCapture", allSignals);
        string[] requiredSignals =
        [
            "PoolPartyInjection",
            "RansomwareRestartManager",
            "ChromiumAbeAttempt",
            "ComTaskScheduler",
            "ComWmiLateralOrExec",
            "CredentialDump",
            "AntiVmRootDevice",
            "AntiDebugQuery",
            "RwToRxUnpack",
        ];
        foreach (string sig in requiredSignals)
        {
            Assert.Contains(sig, allSignals);
        }

        // 3. On x64: assert DirectSyscall (EXACTLY 1 -> 0 FPs from 3 real SEH AVs!) + IndirectSyscall
        //    (>= 2 -> BOTH Layer-1 hooked NtQueryObject AND Layer-2 unbacked MEM_PRIVATE!) + signals!
        int directSyscallCount = 0;
        int indirectSyscallCount = 0;
        if (string.Equals(architecture, "x64", StringComparison.Ordinal))
        {
            Assert.Contains("DirectSyscallDetected", allSignals);
            Assert.Contains("IndirectSyscallBypass", allSignals);

            TelemetryPageResponse directPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Api,
                Page: 1,
                PageSize: 20,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, "DirectSyscall")])));
            directSyscallCount = directPage.TotalCount;
            Assert.Equal(1, directSyscallCount);
            Assert.False(string.IsNullOrWhiteSpace(directPage.ApiEvents![0].ArgumentsSummary));

            TelemetryPageResponse indirectPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Api,
                Page: 1,
                PageSize: 20,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, "IndirectSyscall")])));
            indirectSyscallCount = indirectPage.TotalCount;
            Assert.True(
                indirectSyscallCount >= 2,
                $"[x64] Expected >= 2 IndirectSyscall events (Layer-1 hooked + Layer-2 unbacked), got {indirectSyscallCount}.");
            Assert.All(indirectPage.ApiEvents!, e => Assert.False(string.IsNullOrWhiteSpace(e.ArgumentsSummary)));
        }

        // 4. Assert MemorySnapshotWorker captured BOTH the 48 KiB AMSI full script AND the 128 KiB PE
        //    unpack, streamed them through TelemetryStreamProtocol, and Host SandboxTelemetryCoordinator
        //    + PeMemoryUnmapper persisted verified Host artifacts!
        Assert.True(
            hostIngested.Count >= 2,
            $"[{architecture}] Expected >= 2 Host-persisted memory artifacts (48 KiB AMSI + 128 KiB PE), got {hostIngested.Count}.");

        SandboxTelemetryCoordinator.MemoryArtifactIngestResult? amsiArtifact = null;
        SandboxTelemetryCoordinator.MemoryArtifactIngestResult? pe128kArtifact = null;

        byte[] amsiHeadMarker = Encoding.Unicode.GetBytes("SANDVISOR_AMSI_FULL_48K_TEST");
        byte[] amsiTailMarker = Encoding.Unicode.GetBytes("SANDVISOR_AMSI_48K_TAIL_END");
        byte[] peHeadMarker = Encoding.ASCII.GetBytes("SANDVISOR_OPTION_A_128K_PE_UNPACK_MARKER");
        byte[] peTailMarker = Encoding.ASCII.GetBytes("SANDVISOR_OPTION_A_128K_PE_TAIL");

        foreach (SandboxTelemetryCoordinator.MemoryArtifactIngestResult item in hostIngested)
        {
            Assert.StartsWith(expectedCapturesDir, item.HostFilePath, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(item.HostFilePath), $"[{architecture}] Missing Host artifact: {item.HostFilePath}");

            byte[] content = MemoryCaptureFile.Read(item.HostFilePath, SandboxTelemetryCoordinator.MaxHostMemoryArtifactTotalBytesPerSandbox);
            if (!item.IsPe
                && content.Length >= 48 * 1024
                && content.AsSpan().IndexOf(amsiHeadMarker) >= 0
                && content.AsSpan().IndexOf(amsiTailMarker) >= 0)
            {
                amsiArtifact = item;
            }
            else if (item.IsPe
                && content.Length == 128 * 1024
                && content.AsSpan().IndexOf(peHeadMarker) >= 0
                && content.AsSpan().IndexOf(peTailMarker) >= 0)
            {
                pe128kArtifact = item;
            }
        }

        Assert.True(
            amsiArtifact is not null,
            $"[{architecture}] Missing 48 KiB AMSI artifact. hostIngested=[{string.Join("; ", hostIngested.Select(h => $"{Path.GetFileName(h.HostFilePath)}({h.WrittenBytes}B,isPe={h.IsPe},is64={h.Is64Bit},unmapped={h.WasUnmapped})"))}]");
        Assert.True(
            pe128kArtifact is not null,
            $"[{architecture}] Missing 128 KiB PE artifact. hostIngested=[{string.Join("; ", hostIngested.Select(h => $"{Path.GetFileName(h.HostFilePath)}({h.WrittenBytes}B,isPe={h.IsPe},is64={h.Is64Bit},unmapped={h.WasUnmapped})"))}]");
        Assert.Equal(string.Equals(architecture, "x64", StringComparison.Ordinal), pe128kArtifact.Is64Bit);
        Assert.True(pe128kArtifact.WasUnmapped);
        Assert.Equal(2, pe128kArtifact.SectionCount);
        Assert.EndsWith(".pe.bin", pe128kArtifact.HostFilePath, StringComparison.OrdinalIgnoreCase);

        byte[] persistedPeBytes = MemoryCaptureFile.Read(pe128kArtifact.HostFilePath, SandboxTelemetryCoordinator.MaxHostMemoryArtifactTotalBytesPerSandbox);
        HookTestPayloads.AssertSectionRawOffsetsMatchVirtual(
            persistedPeBytes,
            lfaNew: 0x80,
            is64Bit: string.Equals(architecture, "x64", StringComparison.Ordinal),
            expectedVas: [0x1000u, 0x2000u]);

        TelemetryPageResponse artifactsPage = verifyDb.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Artifacts,
            Page: 1,
            PageSize: 50));
        Assert.Contains(
            artifactsPage.Artifacts!,
            a => string.Equals(a.NormalizedPath, amsiArtifact.HostFilePath, StringComparison.OrdinalIgnoreCase)
                && a.CanExtract);
        Assert.Contains(
            artifactsPage.Artifacts!,
            a => string.Equals(a.NormalizedPath, pe128kArtifact.HostFilePath, StringComparison.OrdinalIgnoreCase)
                && a.CanExtract);

        TestContext.Current.TestOutputHelper?.WriteLine(
            $"[{architecture} OPTION-A E2E] apiEvents={summary.ApiCount}, signals={allSignals.Count} [{string.Join(", ", allSignals.OrderBy(s => s, StringComparer.Ordinal))}], hostArtifacts={hostIngested.Count} (AMSI={amsiArtifact.WrittenBytes}B, PE={pe128kArtifact.WrittenBytes}B unmapped={pe128kArtifact.WasUnmapped}), directSyscall={directSyscallCount}, indirectSyscall={indirectSyscallCount}");
    }

    private static void AssertApiContainsArgs(
        SandboxTelemetryDatabase db,
        string sandboxId,
        string architecture,
        string apiName,
        string expectedSubstring)
    {
        TelemetryPageResponse page = db.QueryPage(new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: TelemetryPageTab.Api,
            Page: 1,
            PageSize: 20,
            SearchText: expectedSubstring,
            FilterGroup: new TelemetryFilterGroup(
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Api", TelemetryFilterOperator.Equals, apiName)])));
        Assert.True(
            page.TotalCount > 0,
            $"[{architecture}] Expected {apiName} ArgumentsSummary to contain '{expectedSubstring}'.");
    }

    private static void DrainCollectorBatchesAndArtifactChunks(
        KernelTelemetryCollector collector,
        string agentInstanceId,
        List<GuestTelemetryBatch> batchDest,
        List<TelemetryMemoryArtifactChunk> chunkDest,
        ref long afterSeq,
        ref long? afterProcRev)
    {
        for (int page = 0; page < 32; page++)
        {
            GuestTelemetryBatch batch = collector.DrainOrGetSince(afterSeq, agentInstanceId, afterProcRev);
            afterProcRev = batch.ProcessRevision;

            bool hasContent = batch.Processes.Count > 0
                || batch.Files.Count > 0
                || batch.Registry.Count > 0
                || batch.Network.Count > 0
                || (batch.ApiEvents is { Count: > 0 })
                || (batch.SecuritySignals is { Count: > 0 })
                || (batch.HealthMetrics is { Count: > 0 });

            if (!hasContent && batch.LastSequence <= afterSeq)
            {
                break;
            }

            batchDest.Add(batch);
            if (batch.LastSequence > afterSeq)
            {
                afterSeq = batch.LastSequence;
            }
            else if (!hasContent)
            {
                break;
            }
        }

        while (collector.TryDequeueMemoryArtifactChunk(out TelemetryMemoryArtifactChunk? chunk)
            && chunk is not null)
        {
            chunkDest.Add(chunk);
        }
    }

    private static void MergeBatchesThroughWireProtocol(
        SandboxTelemetryDatabase db,
        string sandboxName,
        List<GuestTelemetryBatch> batches)
    {
        for (int i = 0; i < batches.Count; i++)
        {
            byte[] wire = TelemetryStreamProtocol.EncodePayload(
                new TelemetryStreamFrame(TelemetryStreamFrameKind.Batch, Batch: batches[i]));
            TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, wire);
            Assert.NotNull(decoded.Batch);
            db.MergeGuestBatch(sandboxName, decoded.Batch);
        }
    }

    private static HashSet<string> ReadAllSignalCodesFromSqlite(string dbPath)
    {
        HashSet<string> signalCodes = new(StringComparer.Ordinal);
        var connBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        };
        using var conn = new SqliteConnection(connBuilder.ToString());
        conn.Open();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT DISTINCT signal_code FROM security_signals;";
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            _ = signalCodes.Add(reader.GetString(0));
        }

        return signalCodes;
    }

    private static string ResolveDotNetHostExecutablePath()
    {
        string? coreLibDir = Path.GetDirectoryName(typeof(object).Assembly.Location);
        if (!string.IsNullOrEmpty(coreLibDir))
        {
            string candidate = Path.GetFullPath(Path.Combine(coreLibDir, "..", "..", "..", "dotnet.exe"));
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        string? dotnetRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        if (!string.IsNullOrWhiteSpace(dotnetRoot))
        {
            string rootCandidate = Path.Combine(dotnetRoot.Trim(), "dotnet.exe");
            if (File.Exists(rootCandidate))
            {
                return rootCandidate;
            }
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
    }

    private static string ResolveCurrentCoreClrVersion()
    {
        string? coreLibDir = Path.GetDirectoryName(typeof(object).Assembly.Location);
        if (!string.IsNullOrEmpty(coreLibDir))
        {
            string folder = Path.GetFileName(coreLibDir);
            if (!string.IsNullOrWhiteSpace(folder) && char.IsDigit(folder[0]))
            {
                return folder;
            }
        }

        return Environment.Version.ToString(3);
    }

    private static void DrainCollectorThroughWireProtocolIntoDb(
        KernelTelemetryCollector collector,
        SandboxTelemetryDatabase db,
        string sandboxName,
        string agentInstanceId,
        ref long afterSeq,
        ref long? afterProcRev)
    {
        for (int page = 0; page < 32; page++)
        {
            GuestTelemetryBatch batch = collector.DrainOrGetSince(afterSeq, agentInstanceId, afterProcRev);
            afterProcRev = batch.ProcessRevision;

            bool hasContent = batch.Processes.Count > 0
                || batch.Files.Count > 0
                || batch.Registry.Count > 0
                || batch.Network.Count > 0
                || (batch.ApiEvents is { Count: > 0 })
                || (batch.SecuritySignals is { Count: > 0 })
                || (batch.HealthMetrics is { Count: > 0 });

            if (!hasContent && batch.LastSequence <= afterSeq)
            {
                break;
            }

            byte[] wire = TelemetryStreamProtocol.EncodePayload(
                new TelemetryStreamFrame(TelemetryStreamFrameKind.Batch, Batch: batch));
            TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, wire);
            Assert.NotNull(decoded.Batch);
            db.MergeGuestBatch(sandboxName, decoded.Batch);

            if (batch.LastSequence > afterSeq)
            {
                afterSeq = batch.LastSequence;
            }
            else if (!hasContent)
            {
                break;
            }
        }
    }

    private static StagedHookBinaryInfo StageIn128KiBChunks(
        GuestApiHookManager hookManager,
        string architecture,
        byte[] binaryBytes,
        string expectedSha256)
    {
        const int ChunkSize = 128 * 1024;
        StagedHookBinaryInfo? result = null;
        for (int offset = 0; offset < binaryBytes.Length; offset += ChunkSize)
        {
            int length = Math.Min(ChunkSize, binaryBytes.Length - offset);
            bool isFinal = (offset + length) >= binaryBytes.Length;
            byte[] chunk = new byte[length];
            Buffer.BlockCopy(binaryBytes, offset, chunk, 0, length);

            result = hookManager.StageHookBinaryChunk(
                architecture,
                chunk,
                offset,
                isFinal,
                isFinal ? expectedSha256 : null);

            if (!isFinal)
            {
                Assert.Null(result);
            }
        }

        Assert.NotNull(result);
        return result;
    }

    private static string LocateHookReleaseDirectory()
    {
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "Sandvisor.slnx")))
            {
                return Path.Combine(dir, "src", "Sandvisor.Hook", "out", "Release");
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new DirectoryNotFoundException("Could not locate Sandvisor.slnx repository root.");
    }

    private static string CopyInto(string sourceFilePath, string targetDirectory)
    {
        string dest = Path.Combine(targetDirectory, Path.GetFileName(sourceFilePath));
        File.Copy(sourceFilePath, dest, overwrite: true);
        return dest;
    }

    private string CreateTempWorkspace(string prefix)
    {
        string path = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        _tempDirectories.Add(path);
        return path;
    }

    [Fact]
    public void TelemetryDatabaseCanonicalApiCategoriesFlaggedAndMemoryArtifactSourceFiltersMatchExpectedRows()
    {
        string dbPath = Path.Combine(Path.GetTempPath(), $"sandvisor-canonical-filter-{Guid.NewGuid():N}.db");
        _tempDbPaths.Add(dbPath);
        using var db = new SandboxTelemetryDatabase("sb-filter-canonical", "Canonical Filter Lab", dbPath, NullLogger.Instance);

        DateTimeOffset t0 = DateTimeOffset.UtcNow;
        var batch = new GuestTelemetryBatch(
            LastSequence: 10,
            Processes:
            [
                new(4100, 1000, "probe.exe", @"C:\probe.exe", "probe.exe", t0, IsAlive: true, ProcessStartKey: 9001ul),
                new(4200, 1000, "benign.exe", @"C:\benign.exe", "benign.exe", t0.AddSeconds(1), IsAlive: true, ProcessStartKey: 9002ul),
            ],
            Files:
            [
                new(1, t0, "Created", @"C:\Users\test\dropped.txt", "probe.exe", 4100, 128, "aa", CanExtract: true, Source: TelemetrySource.LiveKernel),
                new(2, t0.AddSeconds(1), "Created", @"C:\ProgramData\Sandvisor\Telemetry\sb\memcaptures\unpacked.pe.bin", "probe.exe", 4100, 4096, "bb", CanExtract: true, Source: TelemetrySource.UserApiHook),
            ],
            Registry: [],
            Network: [],
            ApiEvents:
            [
                new(10, t0, 0x0501u, "Crypto/TLS", "EncryptMessage", "sspicli.dll", "len=128", "0x00000000", "probe.exe", 4100, 1, 9001ul, 1u, "probe.exe", 0u, null, TelemetrySource.UserApiHook),
                new(11, t0.AddSeconds(1), 0x0D01u, "GoRuntime", "GoTlsConnWrite", "go:crypto/tls", "len=64", "0x00000040", "probe.exe", 4100, 1, 9001ul, 1u, "go:net/http", 0u, null, TelemetrySource.UserApiHook),
                new(12, t0.AddSeconds(2), 0x0D05u, "GoRuntime", "GoNetDial", "go:net", "address=1.1.1.1:443", "0x00000000", "probe.exe", 4100, 1, 9001ul, 1u, "go:net", 0u, null, TelemetrySource.UserApiHook),
                new(13, t0.AddSeconds(3), 0x0D04u, "GoRuntime", "GoExecCmdStart", "go:os/exec", "path=cmd.exe", "0x00000000", "probe.exe", 4100, 1, 9001ul, 1u, "go:os/exec", 0u, null, TelemetrySource.UserApiHook),
                new(14, t0.AddSeconds(4), 0x0E01u, "Syscall_Monitor", "DirectSyscall", "syscall", "ssn=0x18", "0x00000000", "probe.exe", 4100, 1, 9001ul, 2u, "<unbacked>", 0u, null, TelemetrySource.UserApiHook),
                new(15, t0.AddSeconds(5), 0x0902u, "Anti-Evasion", "EtwEventWrite", "ntdll.dll", "target=EtwEventWrite", "TAMPERED", "probe.exe", 4100, 1, 9001ul, 1u, "probe.exe", 0u, null, TelemetrySource.UserApiHook),
                new(16, t0.AddSeconds(6), 0x0401u, "Memory", "NtAllocateVirtualMemory", "ntdll.dll", "size=4096", "0x00000000", "probe.exe", 4100, 1, 9001ul, 1u, "probe.exe", 0u, null, TelemetrySource.UserApiHook),
                new(17, t0.AddSeconds(7), 0x0999u, "FutureCustomCat", "CustomProbeApi", "custom.dll", "arg=1", "0x00000000", "probe.exe", 4100, 1, 9001ul, 0u, "custom.dll", 0u, null, TelemetrySource.UserApiHook),
            ],
            SecuritySignals:
            [
                new(1, t0.AddSeconds(4), "DirectSyscallDetected", "SyscallMonitor", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 98, "Direct syscall", null, "probe.exe", 4100, 9001ul, TelemetrySource.UserApiHook),
                new(2, t0.AddSeconds(5), "GoTlsCaptured", "GoRuntime", TelemetrySignalSeverity.Medium, TelemetryTrustLevel.GuestReported, 55, "Go TLS", null, "benign.exe", 4200, 9002ul, TelemetrySource.UserApiHook),
            ]);

        db.MergeGuestBatch("Canonical Filter Lab", batch);
        db.UpsertProcessSignalRollups(
        [
            new ProcessSignalRollupRecord("k:9001", TelemetrySignalSeverity.Critical, 1, ["DirectSyscall"]),
        ]);

        // 1. Canonical "Crypto" groups separator-normalized "Crypto/TLS" + GoRuntime(go:crypto/tls)
        TelemetryPageResponse cryptoPage = db.QueryPage(new TelemetryPageQueryRequest("sb-filter-canonical", TelemetryPageTab.Api, FilterKey: "Crypto"));
        Assert.Equal(2, cryptoPage.TotalCount);
        Assert.Contains(cryptoPage.ApiEvents!, e => e.ApiName == "EncryptMessage");
        Assert.Contains(cryptoPage.ApiEvents!, e => e.ApiName == "GoTlsConnWrite");

        // 2. Canonical "Network" includes GoRuntime(go:net)
        TelemetryPageResponse netPage = db.QueryPage(new TelemetryPageQueryRequest("sb-filter-canonical", TelemetryPageTab.Api, FilterKey: "Network"));
        Assert.Single(netPage.ApiEvents!);
        Assert.Equal("GoNetDial", netPage.ApiEvents![0].ApiName);

        // 3. Canonical "Process" includes GoRuntime(go:os/exec)
        TelemetryPageResponse procPage = db.QueryPage(new TelemetryPageQueryRequest("sb-filter-canonical", TelemetryPageTab.Api, FilterKey: "Process"));
        Assert.Single(procPage.ApiEvents!);
        Assert.Equal("GoExecCmdStart", procPage.ApiEvents![0].ApiName);

        // 4. Canonical "System" is the exact complement of the other 7 categories (includes FutureCustomCat + Syscall_Monitor + Anti-Evasion)
        TelemetryPageResponse sysPage = db.QueryPage(new TelemetryPageQueryRequest("sb-filter-canonical", TelemetryPageTab.Api, FilterKey: "System"));
        Assert.Equal(3, sysPage.TotalCount);
        Assert.Contains(sysPage.ApiEvents!, e => e.ApiName == "CustomProbeApi");

        // 5. Combined "Flagged:System" matches separator-normalized Syscall_Monitor + Anti-Evasion without touching CustomProbeApi or Memory/Crypto rows
        TelemetryPageResponse flaggedSys = db.QueryPage(new TelemetryPageQueryRequest("sb-filter-canonical", TelemetryPageTab.Api, FilterKey: "Flagged:System"));
        Assert.Equal(2, flaggedSys.TotalCount);
        Assert.Contains(flaggedSys.ApiEvents!, e => e.ApiName == "DirectSyscall");
        Assert.Contains(flaggedSys.ApiEvents!, e => e.ApiName == "EtwEventWrite");

        // 6. Server-side ProcessTree "WithSignals" filter matches probe.exe and excludes benign.exe (GoTlsCaptured is observational)
        TelemetryPageResponse sigProcPage = db.QueryPage(new TelemetryPageQueryRequest("sb-filter-canonical", TelemetryPageTab.ProcessTree, FilterKey: "WithSignals"));
        TelemetryProcessRecord sigProc = Assert.Single(sigProcPage.Processes!);
        Assert.Equal(4100, sigProc.ProcessId);
        Assert.Equal(1, sigProcPage.TotalCount);

        // 7. Artifacts Source=UserApiHook matches Host memory capture strictly
        TelemetryPageResponse memArtPage = db.QueryPage(new TelemetryPageQueryRequest(
            "sb-filter-canonical",
            TelemetryPageTab.Artifacts,
            FilterGroup: new TelemetryFilterGroup(
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Source", TelemetryFilterOperator.Equals, "UserApiHook")])));
        TelemetryArtifactRecord memArt = Assert.Single(memArtPage.Artifacts!);
        Assert.Equal("unpacked.pe.bin", memArt.FileName);
        Assert.Equal(TelemetrySource.UserApiHook, memArt.Source);

        // 8. SandvisorConfigStore clamps EnableApiHooking=false when EnableBehaviorMonitoring=false
        var rawSettings = new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot)
        {
            EnableBehaviorMonitoring = false,
            EnableApiHooking = true,
        };
        Assert.True(SandvisorStateNormalizer.TryValidateSettings(rawSettings, out SandvisorGlobalSettings validatedSettings, out _));
        Assert.False(validatedSettings.EnableApiHooking);
    }

    [Fact]
    public async Task PeAuthenticodeStripperPatchesExportNameOnRealX64AndX86HookDllsAndRejectsInvalidInputs()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hookReleaseDir = LocateHookReleaseDirectory();
        string hookX64Path = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Path = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);

        Assert.True(File.Exists(hookX64Path), $"Missing {hookX64Path}");
        Assert.True(File.Exists(hookX86Path), $"Missing {hookX86Path}");

        string randomizedStagingDir = GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory();
        Assert.True(GuestEnvironmentLayoutGenerator.IsValidHookStagingDirectory(randomizedStagingDir));
        Assert.False(GuestEnvironmentLayoutGenerator.IsValidHookStagingDirectory(@"C:\Windows\System32\DispCache_12345678"));
        Assert.False(GuestEnvironmentLayoutGenerator.IsValidHookStagingDirectory(@"C:\ProgramData\Microsoft\Windows\..\Temp\DispCache_12345678"));
        Assert.False(GuestEnvironmentLayoutGenerator.IsValidHookStagingDirectory(@"\\server\share\DispCache_12345678"));

        (string derivedX64Name, string derivedX86Name) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(randomizedStagingDir);
        (string derivedX64Again, string derivedX86Again) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(randomizedStagingDir);
        Assert.Equal(derivedX64Name, derivedX64Again);
        Assert.Equal(derivedX86Name, derivedX86Again);

        (string Path, string ReplacementName, bool ExpectPe32Plus)[] targets =
        [
            (hookX64Path, derivedX64Name, true),
            (hookX86Path, derivedX86Name, false),
        ];

        foreach ((string dllPath, string replacementName, bool expectPe32Plus) in targets)
        {
            byte[] rawPe = await File.ReadAllBytesAsync(dllPath, ct);

            // 1. Raw built hook DLL must expose neutral ordinal-only @1 export ("msdisp_runtime_core.dll", 0 names, 1 func).
            (string rawExportName, uint rawNumFuncs, uint rawNumNames, uint rawCheckSum, int checkSumOffset, bool isPe32Plus) =
                InspectPeExportAndHeader(rawPe);
            Assert.Equal(expectPe32Plus, isPe32Plus);
            Assert.Equal("msdisp_runtime_core.dll", rawExportName);
            Assert.Equal(1u, rawNumFuncs);
            Assert.Equal(0u, rawNumNames);
            Assert.DoesNotContain("Sandvisor.Hook", Encoding.ASCII.GetString(rawPe), StringComparison.OrdinalIgnoreCase);

            // 2. Patch unsigned PE in memory: export name updates cleanly, old bytes NUL-padded, checksum recomputed.
            byte[] patchedUnsigned = PeAuthenticodeStripper.StripAndPatchExportNameToBytes(rawPe, replacementName);
            Assert.Equal(rawPe.Length, patchedUnsigned.Length);
            (string patchedName, uint patchedFuncs, uint patchedNames, uint patchedCheckSum, _, _) =
                InspectPeExportAndHeader(patchedUnsigned);
            Assert.Equal(replacementName, patchedName);
            Assert.Equal(1u, patchedFuncs);
            Assert.Equal(0u, patchedNames);
            Assert.Equal(PeAuthenticodeStripper.ComputePeCheckSum(patchedUnsigned, checkSumOffset), patchedCheckSum);
            Assert.DoesNotContain("msdisp_runtime_core", Encoding.ASCII.GetString(patchedUnsigned), StringComparison.OrdinalIgnoreCase);

            // 3. Patch synthetic-signed PE (appended fake WIN_CERTIFICATE + DataDirectory[4]): strips cert AND patches name.
            byte[] syntheticSigned = AppendSyntheticAuthenticodeTable(rawPe, isPe32Plus);
            byte[] strippedAndPatched = PeAuthenticodeStripper.StripAndPatchExportNameToBytes(syntheticSigned, replacementName);
            Assert.Equal(rawPe.Length, strippedAndPatched.Length);
            Assert.Equal(patchedUnsigned, strippedAndPatched);

            // 4. Reject oversized or unsafe replacement names.
            _ = Assert.Throws<ArgumentException>(() =>
                PeAuthenticodeStripper.StripAndPatchExportNameToBytes(rawPe, "this_replacement_export_name_is_far_too_long.dll"));
            _ = Assert.Throws<ArgumentException>(() =>
                PeAuthenticodeStripper.StripAndPatchExportNameToBytes(rawPe, @"..\evil.dll"));
            _ = Assert.Throws<ArgumentException>(() =>
                PeAuthenticodeStripper.StripAndPatchExportNameToBytes(rawPe, "no_dll_suffix.exe"));
        }
    }

    [Fact]
    public async Task HookStealthRandomizationSelfDefenseAndReverseMonitoringWorkEndToEndOnX64AndWow64()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hookReleaseDir = LocateHookReleaseDirectory();
        string hookX64Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);
        string targetX64Src = Path.Combine(hookReleaseDir, "sv_poc_target_x64.exe");
        string targetX86Src = Path.Combine(hookReleaseDir, "sv_poc_target_x86.exe");

        Assert.True(File.Exists(hookX64Src));
        Assert.True(File.Exists(hookX86Src));
        Assert.True(File.Exists(targetX64Src));
        Assert.True(File.Exists(targetX86Src));

        string workspace = CreateTempWorkspace("SandvisorStealthHardeningE2E");
        string stagingRoot = Path.Combine(workspace, "staging-root");
        string randomizedLeaf = Path.GetFileName(GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory());
        string randomizedSubdir = Path.Combine(stagingRoot, randomizedLeaf);
        (string neutralX64Name, string neutralX86Name) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(randomizedSubdir);

        byte[] rawX64 = await File.ReadAllBytesAsync(hookX64Src, ct);
        byte[] rawX86 = await File.ReadAllBytesAsync(hookX86Src, ct);
        byte[] patchedX64 = PeAuthenticodeStripper.StripAndPatchExportNameToBytes(rawX64, neutralX64Name);
        byte[] patchedX86 = PeAuthenticodeStripper.StripAndPatchExportNameToBytes(rawX86, neutralX86Name);

        var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorStealthE2E_{Guid.NewGuid():N}",
            enableEtwSession: false);
        _disposables.Add(collector);
        collector.SetTelemetryEnabled(true);

        // Pass memoryCaptureDirectory: null (matching production GuestControlServer) to verify inline streaming!
        var hookManager = new GuestApiHookManager(
            collector,
            logger: null,
            hookStagingDirectory: stagingRoot,
            localFallbackDirectory: null,
            memoryCaptureDirectory: null);
        _disposables.Add(hookManager);

        StagedHookBinaryInfo stagedX64 = hookManager.StageHookBinary(
            "x64",
            patchedX64,
            Convert.ToHexStringLower(SHA256.HashData(patchedX64)),
            stagingDirectory: randomizedSubdir,
            stagedFileName: neutralX64Name);
        StagedHookBinaryInfo stagedX86 = hookManager.StageHookBinary(
            "x86",
            patchedX86,
            Convert.ToHexStringLower(SHA256.HashData(patchedX86)),
            stagingDirectory: randomizedSubdir,
            stagedFileName: neutralX86Name);

        Assert.Equal(Path.Combine(randomizedSubdir, neutralX64Name), stagedX64.StagedPath);
        Assert.Equal(Path.Combine(randomizedSubdir, neutralX86Name), stagedX86.StagedPath);
        Assert.Equal(neutralX64Name, hookManager.StagedX64FileName);
        Assert.Equal(neutralX86Name, hookManager.StagedX86FileName);

        hookManager.SetEnabled(true);

        (string Arch, string TargetExe, string NeutralHookName)[] runs =
        [
            ("x64", targetX64Src, neutralX64Name),
            ("x86", targetX86Src, neutralX86Name),
        ];

        foreach ((string arch, string targetExe, string neutralHookName) in runs)
        {
            string sandboxId = $"sbx-stealth-{arch}";
            string sandboxName = $"Stealth Hardening ({arch})";
            string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, sandboxId);
            _tempDbPaths.Add(dbPath);
            using var db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, NullLogger.Instance);

            long cursor = 0;
            long? procRev = null;
            DrainCollectorThroughWireProtocolIntoDb(collector, db, sandboxName, $"stealth-{arch}", ref cursor, ref procRev);
            while (collector.TryDequeueMemoryArtifactChunk(out _))
            {
            }

            // Windows ignores the last two bits of the ID, so this opens the agent as well.
            int agentPid = Environment.ProcessId + (arch == "x64" ? 1 : 3);
            string cmdLine = $"\"{targetExe}\" --stealth-probe {neutralHookName} --target-pid {agentPid}";
            StartupInfoW si = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
            bool created = CreateProcessW(
                applicationName: targetExe,
                commandLine: cmdLine,
                processAttributes: nint.Zero,
                threadAttributes: nint.Zero,
                inheritHandles: false,
                creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
                environment: nint.Zero,
                currentDirectory: workspace,
                startupInfo: ref si,
                out ProcessInformation pi);
            Assert.True(created, $"[{arch}] CreateProcessW failed: {Marshal.GetLastPInvokeError()}");

            using var procHandle = new SafeKernelHandle(pi.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeKernelHandle(pi.ThreadHandle, ownsHandle: true);
            int targetPid = unchecked((int)pi.ProcessId);
            collector.RegisterTrackedRootProcess(targetPid, targetExe, cmdLine);

            bool resumed = false;
            bool exited = false;
            try
            {
                HookInjectionResult inj = hookManager.TryInjectSuspendedProcess(targetPid, pi.ProcessHandle, pi.ThreadHandle);
                Assert.True(inj.Status == HookInjectionStatus.Injected, $"[{arch}] Injection failed: {inj.Status} ({inj.Reason})");

                Assert.NotEqual(0xFFFF_FFFFu, ResumeThread(pi.ThreadHandle));
                resumed = true;

                DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(20);
                while (DateTimeOffset.UtcNow < deadline)
                {
                    DrainCollectorThroughWireProtocolIntoDb(collector, db, sandboxName, $"stealth-{arch}", ref cursor, ref procRev);
                    if (WaitForSingleObject(pi.ProcessHandle, 50u) == WaitObject0)
                    {
                        exited = true;
                        break;
                    }
                }

                Assert.True(exited, $"[{arch}] Stealth probe process did not exit within 20s.");
                Assert.True(GetExitCodeProcess(pi.ProcessHandle, out uint exitCode));
                // Exit code 0 proves: GetModuleHandleW found randomized DLL, 3x FreeLibrary stayed pinned,
                // VirtualProtect(hook_mod, RWX) + VirtualProtectEx(PROCESS_VM_OPERATION, .text, PAGE_READONLY)
                // failed with ERROR_ACCESS_DENIED, and NtUnmapViewOfSection + NtUnmapViewOfSectionEx(vmop)
                // returned STATUS_ACCESS_DENIED.
                Assert.Equal(0u, exitCode);
            }
            finally
            {
                if (!resumed || !exited)
                {
                    _ = TerminateProcess(pi.ProcessHandle, 1u);
                }
            }

            DateTimeOffset drainDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < drainDeadline)
            {
                DrainCollectorThroughWireProtocolIntoDb(collector, db, sandboxName, $"stealth-{arch}", ref cursor, ref procRev);
                await Task.Delay(25, ct);
            }

            DrainCollectorThroughWireProtocolIntoDb(collector, db, sandboxName, $"stealth-{arch}", ref cursor, ref procRev);

            HashSet<string> signals = ReadAllSignalCodesFromSqlite(dbPath);
            Assert.Contains("HookTamperedOrUnhooked", signals);
            Assert.Contains("AgentPipeOrPathProbed", signals);
            Assert.Contains("AntiVmFirmware", signals);
            Assert.Contains("AgentOpenProcessTamperAttempt", signals);

            // Verify inline memory payload streaming queued at least one MZ chunk (zero guest-disk drop).
            List<TelemetryMemoryArtifactChunk> inlineChunks = [];
            while (collector.TryDequeueMemoryArtifactChunk(out TelemetryMemoryArtifactChunk? chunk) && chunk is not null)
            {
                inlineChunks.Add(chunk);
            }

            Assert.Contains(
                inlineChunks,
                c => c.ProcessId == targetPid
                    && c.ChunkBytes.Length >= 2
                    && c.ChunkBytes[0] == (byte)'M'
                    && c.ChunkBytes[1] == (byte)'Z');
        }
    }

    [Fact]
    public void TelemetryCorrelatorReverseMonitorsVpnWinFspHyperVAndProtectedInfraPids()
    {
        using var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorRevMon_{Guid.NewGuid():N}",
            enableEtwSession: false);
        collector.SetTelemetryEnabled(true);

        const string agentDir = @"C:\ProgramData\Microsoft\Windows\DiagCore_112233";
        const string vpnDir = @"C:\ProgramData\NetRuntime\NetMux_445566";
        const string winFspDir = @"C:\Program Files (x86)\FsRuntime_778899";

        collector.ConfigureReverseMonitoringIdentity(
            serviceName: "SysDispBroker112233",
            railTrackerPipeName: "nt.broker.1122334455",
            agentDirectory: agentDir,
            guestVpnDirectory: vpnDir,
            winFspInstallDirectory: winFspDir);

        const int attackerPid = 7777;
        const int vpnPid = 8888;
        collector.RegisterTrackedRootProcess(attackerPid, @"C:\Users\admin\probe.exe", "probe.exe");
        collector.SetProtectedInfraPid(vpnPid);
        Assert.True(collector.IsProtectedInfraPid(vpnPid));
        Assert.True(collector.IsProtectedInfraPid(vpnPid));

        long nowFt = DateTimeOffset.UtcNow.ToFileTime();
        collector.InspectTierAFileProbe(attackerPid, 9001ul, $@"{vpnDir}\netmux445566.exe", nowFt);
        collector.InspectTierAFileProbe(attackerPid, 9002ul, $@"{winFspDir}\bin\winfsp-x64.dll", nowFt);
        collector.InspectTierARegistryProbe(
            attackerPid,
            9001ul,
            @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters",
            ntStatus: 0u,
            nowFt);
        collector.InspectTierARegistryProbe(
            attackerPid,
            9001ul,
            @"\REGISTRY\MACHINE\SOFTWARE\WinFsp",
            ntStatus: 0u,
            nowFt);
        // Noisy PnP VMBUS enumeration MUST NOT trigger a Hyper-V registry signal.
        collector.InspectTierARegistryProbe(
            attackerPid,
            9001ul,
            @"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Enum\VMBUS\{00000000-0000-0000-0000-000000000000}",
            ntStatus: 0u,
            nowFt);

        GuestTelemetryBatch batch = collector.DrainOrGetSince(0, "revmon-test", null);
        Assert.NotNull(batch.SecuritySignals);
        HashSet<string> codes = batch.SecuritySignals.Select(s => s.SignalCode).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("AgentPipeOrPathProbed", codes);
        Assert.Contains(
            batch.SecuritySignals,
            s => s.SignalCode == "AgentPipeOrPathProbed"
                && s.Detail is not null
                && s.Detail.Contains("netmux445566.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(
            batch.SecuritySignals,
            s => s.SignalCode == "AgentPipeOrPathProbed"
                && s.Detail is not null
                && s.Detail.Contains("winfsp-x64.dll", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("HyperVGuestParametersProbed", codes);
        Assert.Contains("WinFspRegistryProbed", codes);
        Assert.DoesNotContain(
            batch.SecuritySignals,
            s => s.Detail is not null && s.Detail.Contains("VMBUS", StringComparison.OrdinalIgnoreCase));

        collector.ClearProtectedInfraPid(vpnPid);
        Assert.False(collector.IsProtectedInfraPid(vpnPid));
    }

    private const int AgentVisitorPid = 900_404;
    private const int ExplorerPid = 900_004;
    private const int UacServicePid = 900_008;
    private const uint DupHandleAndQueryAccess = 0x0440u;
    private const uint DupHandleOnlyAccess = 0x0040u;

    /// <summary>
    /// A process that lists other processes, and any others the test adds, seen by the kernel events and by a
    /// simulated API hook.
    /// </summary>
    private sealed class AgentVisitor : IDisposable
    {
        private readonly HookRingConsumer _consumer;
        private readonly List<HookedProcessSimulator> _hooks = [];
        private readonly Dictionary<int, ulong> _startKeys = [];
        private ulong _lastStartKey = 0x0001_0000_0000_0100ul;

        public AgentVisitor(string stagingDirectory, bool isHooked = true, bool isWow64 = false)
        {
            Collector.SetTelemetryEnabled(true);
            _consumer = HookedProcessSimulator.CreateConsumer(Collector, stagingDirectory);
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            StartProcess(ExplorerPid, parentPid: 0, Path.Combine(windows, "explorer.exe"));
            StartProcess(UacServicePid, parentPid: 0, Path.Combine(windows, @"System32\svchost.exe"));
            StartProgram(AgentVisitorPid, @"C:\Tools\lister.exe");
            if (isHooked)
            {
                _ = AttachHook(isWow64: isWow64);
            }
        }

        private const string SessionName = "AgentVisitorSession";

        public KernelTelemetryCollector Collector { get; } = new(sessionName: SessionName, enableEtwSession: false);

        public HookedProcessSimulator? Hook => _hooks.FindLast(static hook => hook.Pid == AgentVisitorPid);

        public HookedProcessSimulator HookOf(int pid) => _hooks.Last(hook => hook.Pid == pid);

        // Starts in the past, so that everything that happens during the test comes after the opens it simulates.
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow.AddMinutes(-10);

        public ulong StartKey => StartKeyOf(AgentVisitorPid);

        public ulong StartKeyOf(int pid) => _startKeys[pid];

        public List<TelemetrySecuritySignal> Signals => SignalsOf(AgentVisitorPid);

        public IEnumerable<string> Codes => CodesOf(AgentVisitorPid);

        public List<TelemetrySecuritySignal> SignalsOf(int pid) =>
            [.. (Collector.DrainOrGetSince(0).SecuritySignals ?? []).Where(s => s.ProcessId == pid)];

        public IEnumerable<string> CodesOf(int pid) => SignalsOf(pid).Select(static s => s.SignalCode);

        public DateTimeOffset Tick() => Now = Now.AddMilliseconds(30);

        /// <summary>Opens a process the way both sources report it.</summary>
        public void Open(int targetPid, uint access, uint status = 0u, int callerPid = AgentVisitorPid)
        {
            DateTimeOffset at = Tick();
            _hooks.FindLast(hook => hook.Pid == callerPid)?.OpenProcess(at, targetPid, access, status);
            Collector.HandleAuditApiCallsEvent(
                eventId: 5,
                version: 0,
                pointerSize: 8,
                callerPid,
                _startKeys[callerPid],
                EtwTestPayloads.OpenProcess(targetPid, access, status),
                at.ToFileTime());
        }

        public void OpenThread(
            int targetPid, uint access, uint status = 0u, int callerPid = AgentVisitorPid, int targetThreadId = 4244) =>
            Collector.HandleAuditApiCallsEvent(
                eventId: 6,
                version: 0,
                pointerSize: 8,
                callerPid,
                _startKeys[callerPid],
                EtwTestPayloads.OpenThread(targetPid, targetThreadId, access, status),
                Tick().ToFileTime());

        public void ListProcesses(
            uint access,
            int agentPosition,
            int count = 24,
            int callerPid = AgentVisitorPid,
            uint? agentAccess = null,
            uint agentStatus = 0u,
            uint otherStatus = 0u)
        {
            for (int position = 1; position <= count; position++)
            {
                if (position == agentPosition)
                {
                    Open(Environment.ProcessId, agentAccess ?? access, agentStatus, callerPid);
                }
                else
                {
                    Open(910_000 + (position * 4), access, otherStatus, callerPid);
                }
            }
        }

        public void Settle()
        {
            WaitUntilRead();
            Collector.FlushHeldAgentOpens();
        }

        public void WaitUntilRead() => _hooks.ForEach(static hook => hook.WaitUntilRead());

        /// <summary>Starts a tracked program the way a user does, from Explorer.</summary>
        public void StartProgram(int pid, string imagePath = @"C:\Tools\helper.exe", int creatorPid = ExplorerPid)
        {
            Collector.RegisterTrackedRootProcess(pid, imagePath, Path.GetFileName(imagePath));
            StartProcess(pid, creatorPid, imagePath);
        }

        /// <summary><paramref name="creatorPid"/> is the process that really started it, by default the parent.</summary>
        public void StartProcess(
            int pid, int parentPid, string imagePath = @"C:\Tools\helper.exe", int? creatorPid = null)
        {
            _startKeys[pid] = ++_lastStartKey;
            Collector.RecordProcessStart(
                pid,
                parentPid,
                imagePath,
                commandLine: null,
                processStartKey: _startKeys[pid],
                parentProcessStartKey: _startKeys.GetValueOrDefault(parentPid),
                creatorProcessId: creatorPid ?? parentPid);
        }

        public HookedProcessSimulator AttachHook(
            int pid = AgentVisitorPid,
            bool isWow64 = false,
            SafeKernelHandle? process = null)
        {
            var hook = new HookedProcessSimulator(_consumer, pid, isWow64, _startKeys[pid], process);
            _hooks.Add(hook);
            hook.Initialized(Tick());
            hook.WaitUntilRead();
            return hook;
        }

        public HookedProcessSimulator StartHookedChild(
            int childPid,
            string imagePath = @"C:\Tools\helper.exe",
            int parentPid = AgentVisitorPid,
            bool isWow64 = false)
        {
            StartProcess(childPid, parentPid, imagePath);
            return AttachHook(childPid, isWow64);
        }

        /// <summary>Ends a process for the hook and for the kernel events alike.</summary>
        public async Task EndAsync(int pid, StandInProcess process)
        {
            await EndHookAsync(pid, process);
            Collector.RecordProcessStop(pid, exitCode: 0, processStartKey: _startKeys[pid]);
        }

        /// <summary>Ends a process whose last kernel events are still to come.</summary>
        public async Task EndHookAsync(int pid, StandInProcess process)
        {
            await process.EndAsync();
            Assert.True(
                SpinWait.SpinUntil(() => !_consumer.HasActiveSession(pid), TimeSpan.FromSeconds(10)),
                "The ring consumer kept the hook session of an ended process.");
            foreach (HookedProcessSimulator hook in _hooks.Where(hook => hook.Pid == pid).ToArray())
            {
                _ = _hooks.Remove(hook);
                hook.Dispose();
            }
        }

        public void LoseKernelEvents(string sessionSuffix = "") =>
            Collector.RecordHealthMetric(new TelemetryHealthMetric(
                Now, SessionName + sessionSuffix, EventsLost: 1, RealTimeBuffersLost: 0, RingDropped: 0));

        public void TurnHookingOff() => _consumer.SetAllSessionsKillSwitch(active: true);

        public void StopConsumer() => _consumer.Dispose();

        public void Dispose()
        {
            _consumer.Dispose();
            _hooks.ForEach(static hook => hook.Dispose());
            Collector.Dispose();
        }
    }

    /// <summary>A real process that runs until the test ends it, for a hook session that has to end.</summary>
    private sealed class StandInProcess : IDisposable
    {
        private readonly Process _process = Process.Start(new ProcessStartInfo("cmd.exe", "/d /c set /p line=")
        {
            CreateNoWindow = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
        })!;

        public SafeKernelHandle Duplicate(
            uint access = HookNative.ProcessQueryLimitedInformation | HookNative.Synchronize) =>
            HookedProcessSimulator.DuplicateProcess(_process.Handle, access);

        public Task EndAsync()
        {
            _process.StandardInput.Close();
            return _process.WaitForExitAsync(TestContext.Current.CancellationToken);
        }

        public void Dispose()
        {
            if (!_process.HasExited)
            {
                _process.Kill();
            }

            _process.Dispose();
        }
    }

    private AgentVisitor CreateAgentVisitor(bool isHooked = true, bool isWow64 = false)
    {
        var visitor = new AgentVisitor(CreateTempWorkspace("SandvisorAgentVisitor"), isHooked, isWow64);
        _disposables.Add(visitor);
        return visitor;
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(5, true)]
    [InlineData(20, true)]
    [InlineData(5, false)]
    public void ScanningAllProcessesGivesOneLightFindingWhereverTheAgentComesInTheList(
        int agentPosition,
        bool canQueryProcesses)
    {
        // A disk tool asks every process for this to find out who keeps a drive busy. The hook can name the source of a
        // copy only if the process handle allows queries.
        uint openAccess = canQueryProcesses ? DupHandleAndQueryAccess : DupHandleOnlyAccess;
        int sourcePid = canQueryProcesses ? Environment.ProcessId : 0;
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.ListProcesses(openAccess, agentPosition);
        for (int i = 0; i < 200; i++)
        {
            visitor.Hook!.DuplicateHandle(
                visitor.Now, sourcePid, (ulong)(4 + (i * 4)), AgentVisitorPid, access: 0u, options: 0u, repeat: 50u);
        }

        visitor.Settle();
        visitor.Hook!.DuplicateHandle(visitor.Tick(), sourcePid, 0x44ul, AgentVisitorPid, access: 0u, options: 0u);
        visitor.ListProcesses(openAccess, agentPosition);
        visitor.Settle();

        // Neither the second scan nor the copies without rights add anything.
        TelemetrySecuritySignal scan = Assert.Single(visitor.Signals);
        Assert.Equal("AgentOpenedDuringProcessScan", scan.SignalCode);
        Assert.Equal("AgentTamper", scan.Category);
        Assert.Equal(TelemetrySignalSeverity.Medium, scan.Severity);
        Assert.Equal(10, scan.Score);

        // Without the right to copy handles, or without success, there is nothing to watch, hooked or not.
        const uint Denied = 0xC0000022u;
        foreach ((uint access, uint status) in new[] { (0x0410u, 0u), (DupHandleAndQueryAccess, Denied) })
        {
            AgentVisitor reader = CreateAgentVisitor(isHooked: false);
            reader.ListProcesses(access, agentPosition, agentStatus: status);
            reader.Settle();
            TelemetrySecuritySignal observed = Assert.Single(reader.Signals);
            Assert.Equal("AgentProcessAccessObserved", observed.SignalCode);
            Assert.Equal("AgentAccess", observed.Category);
        }
    }

    [Theory]
    [InlineData("OwnProcessHandle")]
    [InlineData("OwnThreadHandle")]
    [InlineData("SameAccess")]
    [InlineData("NamedAccess")]
    [InlineData("CloseSource")]
    [InlineData("SystemCaller")]
    [InlineData("UnidentifiedSource")]
    [InlineData("RaisedEmptyCopy")]
    [InlineData("RaisedToRead")]
    [InlineData("RaisedHandle")]
    [InlineData("RaisedAgentHandle")]
    [InlineData("RaisedOwnProcessGivenAway")]
    [InlineData("HandleGivenAway")]
    [InlineData("EmptyHandleGivenAway")]
    [InlineData("HandleTakenFromOther")]
    [InlineData("HandlePlacedInAgent")]
    [InlineData("OpenForWriting")]
    [InlineData("OpenForTerminate")]
    [InlineData("OpenAgain")]
    [InlineData("ThreadSuspend")]
    [InlineData("ThreadContext")]
    [InlineData("LostRecord")]
    [InlineData("Unhooked")]
    [InlineData("DirectSyscall")]
    [InlineData("HookingTurnedOff")]
    [InlineData("StartedChild")]
    [InlineData("StartedChildAsOther")]
    [InlineData("StartedChildThroughWindows")]
    [InlineData("OpenedByOther")]
    [InlineData("OpenedByHookedOther")]
    [InlineData("ThreadOpenedByOther")]
    [InlineData("HandleTakenByOther")]
    [InlineData("HandleTakenFromUnknownByOther")]
    [InlineData("EmptyHandlePassedOnByOther")]
    [InlineData("KernelEventsLost")]
    public void WhateverSpeaksAgainstAScanLaterMakesItTampering(string act)
    {
        AgentVisitor visitor = CreateAgentVisitor();
        int agent = Environment.ProcessId;
        const int OtherPid = 900_500;
        if (act.EndsWith("Other", StringComparison.Ordinal))
        {
            visitor.StartProgram(OtherPid);
            if (act is not ("OpenedByOther" or "ThreadOpenedByOther"))
            {
                _ = visitor.AttachHook(OtherPid);
            }
        }

        visitor.ListProcesses(DupHandleAndQueryAccess, agentPosition: 5);
        visitor.Hook!.DuplicateHandle(visitor.Tick(), agent, 0x44ul, AgentVisitorPid, access: 0u, options: 0u);
        visitor.Settle();
        Assert.Equal(["AgentOpenedDuringProcessScan"], visitor.Codes);

        // Much later, because the handle does not get old. The light finding must not have used up the place of the other.
        visitor.Now = visitor.Now.AddMinutes(5);
        string expected = "AgentOpenProcessTamperAttempt";
        DateTimeOffset at = visitor.Tick();
        const uint SameAccess = HookedProcessSimulator.SameAccess;
        switch (act)
        {
            case "OwnProcessHandle":
                visitor.Hook.DuplicateHandle(at, agent, ulong.MaxValue, AgentVisitorPid, 0u, SameAccess);
                break;
            case "OwnThreadHandle":
                visitor.Hook.DuplicateHandle(at, agent, ulong.MaxValue - 1ul, AgentVisitorPid, 0u, 0u);
                break;
            case "SameAccess":
                visitor.Hook.DuplicateHandle(at, agent, 0x44ul, AgentVisitorPid, 0u, SameAccess);
                break;
            case "NamedAccess":
                visitor.Hook.DuplicateHandle(at, agent, 0x44ul, AgentVisitorPid, 0x001F_0003u, 0u);
                break;
            case "CloseSource":
                visitor.Hook.DuplicateHandle(at, agent, 0x44ul, 0, 0u, HookedProcessSimulator.CloseSource);
                break;
            case "SystemCaller":
                visitor.Hook.DuplicateHandle(at, agent, 0x44ul, AgentVisitorPid, 0u, SameAccess, SvCallerTrustTier.SystemUi);
                break;
            case "UnidentifiedSource":
                visitor.Hook.DuplicateHandle(at, 0, 0x44ul, AgentVisitorPid, 0u, SameAccess);
                break;
            case "RaisedEmptyCopy":
                visitor.Hook.DuplicateHandle(
                    at, AgentVisitorPid, 0x2C8ul, AgentVisitorPid, 0x001F_0003u, 0u, raisesOwnHandle: true);
                break;
            case "RaisedToRead":
                visitor.Hook.DuplicateHandle(
                    at, AgentVisitorPid, 0x2C8ul, AgentVisitorPid, 0x0410u, 0u, raisesOwnHandle: true);
                break;
            case "RaisedHandle":
                // The hook did not notice the raise, but the copy asks for control by name.
                visitor.Hook.DuplicateHandle(at, AgentVisitorPid, 0x1A4ul, AgentVisitorPid, 0x001F_FFFFu, 0u);
                break;
            case "RaisedAgentHandle":
                visitor.Hook.DuplicateHandle(
                    at, AgentVisitorPid, 0x1A4ul, AgentVisitorPid, 0x0400u, 0u, raisesOwnHandle: true, raisedPid: agent);
                break;
            case "RaisedOwnProcessGivenAway":
                // Whoever gets this one can use every handle of the caller.
                visitor.Hook.DuplicateHandle(
                    at,
                    AgentVisitorPid,
                    0x1A4ul,
                    920_000,
                    0x001F_FFFFu,
                    0u,
                    raisesOwnHandle: true,
                    raisedPid: AgentVisitorPid);
                break;
            case "HandleGivenAway":
                visitor.Hook.DuplicateHandle(at, AgentVisitorPid, 0x1A4ul, 920_000, 0u, SameAccess);
                break;
            case "EmptyHandleGivenAway":
                visitor.Hook.DuplicateHandle(at, AgentVisitorPid, 0x1A4ul, 920_000, 0u, 0u);
                break;
            case "HandleTakenFromOther":
                visitor.Hook.DuplicateHandle(at, OtherPid, 0x1A4ul, AgentVisitorPid, 0u, SameAccess);
                break;
            case "HandlePlacedInAgent":
                visitor.Hook.DuplicateHandle(at, AgentVisitorPid, 0x1A4ul, agent, 0u, SameAccess);
                break;
            case "OpenForWriting":
                visitor.Open(agent, access: 0x0028u);
                break;
            case "OpenForTerminate":
                visitor.Open(agent, access: 0x0001u);
                break;
            case "OpenAgain":
                visitor.Open(agent, DupHandleAndQueryAccess);
                visitor.Settle();
                break;
            case "ThreadSuspend":
                visitor.OpenThread(agent, access: 0x0002u);
                expected = "AgentOpenThreadTamperAttempt";
                break;
            case "ThreadContext":
                visitor.OpenThread(agent, access: 0x0008u);
                expected = "AgentOpenThreadTamperAttempt";
                break;
            case "LostRecord":
                visitor.Hook.DropRecord();
                break;
            case "Unhooked":
                visitor.Hook.Signal(SvSignalCode.HookTamperedOrUnhooked, at);
                break;
            case "DirectSyscall":
                visitor.Hook.Signal(SvSignalCode.DirectSyscallDetected, at);
                break;
            case "HookingTurnedOff":
                visitor.TurnHookingOff();
                break;

            // The rest is only seen by the kernel. No hook has to report the child or the other program.
            case "StartedChild":
                visitor.StartProcess(OtherPid, parentPid: AgentVisitorPid);
                break;
            case "StartedChildAsOther":
                visitor.StartProcess(910_500, parentPid: ExplorerPid, creatorPid: AgentVisitorPid);
                break;
            case "StartedChildThroughWindows":
                visitor.StartProcess(OtherPid, parentPid: AgentVisitorPid, creatorPid: UacServicePid);
                break;
            case "OpenedByOther":
            case "OpenedByHookedOther":
                // It can add any rights to this handle later.
                visitor.Open(AgentVisitorPid, access: 0x1000u, callerPid: OtherPid);
                break;
            case "ThreadOpenedByOther":
                visitor.OpenThread(AgentVisitorPid, access: 0x0800u, callerPid: OtherPid);
                break;
            case "HandleTakenByOther":
                // With a handle it got from Windows, so the kernel never saw it open this process.
                visitor.HookOf(OtherPid).DuplicateHandle(at, AgentVisitorPid, 0x1A4ul, OtherPid, 0u, SameAccess);
                break;
            case "HandleTakenFromUnknownByOther":
                visitor.HookOf(OtherPid).DuplicateHandle(at, 0, 0x1A4ul, OtherPid, 0u, SameAccess);
                break;
            case "EmptyHandlePassedOnByOther":
                visitor.HookOf(OtherPid).DuplicateHandle(at, AgentVisitorPid, 0x1A4ul, 920_000, 0u, 0u);
                break;
            case "KernelEventsLost":
                visitor.LoseKernelEvents();
                break;
        }

        // Nothing here may wait for a list to complete, so held opens are deliberately not settled.
        visitor.WaitUntilRead();
        TelemetrySecuritySignal tamper = Assert.Single(visitor.Signals, s => s.SignalCode == expected);
        Assert.Equal("AgentTamper", tamper.Category);
        Assert.Equal(TelemetrySignalSeverity.Critical, tamper.Severity);
    }

    [Theory]
    [InlineData(true, 0u, true)]
    [InlineData(true, 0xC0000022u, false)]
    [InlineData(false, 0u, false)]
    public void AddingRightsToAHandleIsTamperingWhenItIsForTheAgent(bool isAgent, uint status, bool isTampering)
    {
        // Asking who the agent is gives a harmless handle. SYSTEM may add every right to it.
        const int OtherPid = 900_500;
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.StartProgram(OtherPid);
        int target = isAgent ? Environment.ProcessId : OtherPid;
        visitor.Open(target, access: 0x1000u);
        visitor.Hook!.DuplicateHandle(
            visitor.Tick(),
            AgentVisitorPid,
            0x1A4ul,
            AgentVisitorPid,
            access: 0x001F_FFFFu,
            options: 0u,
            status: status,
            raisesOwnHandle: true,
            raisedPid: target);
        visitor.Settle();
        Assert.Equal(isTampering ? ["AgentOpenProcessTamperAttempt"] : [], visitor.Codes);
    }

    [Fact]
    public void CopyingHandlesWithRightsFromEveryProcessIsReportedForTheCopy()
    {
        // The hook cannot name the source of a handle that has PROCESS_DUP_HANDLE and nothing else.
        AgentVisitor visitor = CreateAgentVisitor();
        for (int position = 1; position <= 24; position++)
        {
            visitor.Open(position == 5 ? Environment.ProcessId : 910_000 + (position * 4), DupHandleOnlyAccess);
            for (ulong handle = 4; handle <= 32; handle += 4)
            {
                visitor.Hook!.DuplicateHandle(
                    visitor.Tick(), 0, handle, AgentVisitorPid, 0u, HookedProcessSimulator.SameAccess);
            }
        }

        visitor.Settle();

        TelemetrySecuritySignal tamper = Assert.Single(visitor.Signals);
        Assert.Equal("AgentOpenProcessTamperAttempt", tamper.SignalCode);
        Assert.Contains("Api=NtDuplicateObject", tamper.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0x0040u, 0u, false, "AgentOpenProcessTamperAttempt")] // Handle copying right alone.
    [InlineData(0x0040u, 0xC0000022u, false, "AgentOpenProcessTamperAttempt")]
    [InlineData(0x0410u, 0u, false, "AgentOpenProcessTamperAttempt")] // Memory reading that was granted.
    [InlineData(0x0410u, 0xC0000022u, false, "AgentProcessAccessObserved")] // The crash handler looking at the parent.
    [InlineData(0x0478u, 0xC0000022u, false, "AgentOpenProcessTamperAttempt")] // Refused, but asked to change it.
    [InlineData(0x0008u, 0u, true, "AgentOpenThreadTamperAttempt")]
    [InlineData(0x0040u, 0xC0000022u, true, "AgentProcessAccessObserved")]
    [InlineData(0x0010u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")]
    [InlineData(0x0080u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")] // THREAD_SET_THREAD_TOKEN
    [InlineData(0x0200u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")] // THREAD_DIRECT_IMPERSONATION
    [InlineData(0x0004_0000u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")] // WRITE_DAC
    [InlineData(0x0008_0000u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")] // WRITE_OWNER
    [InlineData(0x0200_0000u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")] // MAXIMUM_ALLOWED
    [InlineData(0x1000_0000u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")] // GENERIC_ALL
    [InlineData(0x4000_0000u, 0xC0000022u, true, "AgentOpenThreadTamperAttempt")] // GENERIC_WRITE
    [InlineData(0x1000u, 0u, false, null)]
    public void OpeningOnlyTheAgentIsJudgedByWhatItGave(uint access, uint status, bool isThread, string? expected)
    {
        AgentVisitor visitor = CreateAgentVisitor();
        if (isThread)
        {
            visitor.OpenThread(Environment.ProcessId, access, status);
        }
        else
        {
            visitor.Open(Environment.ProcessId, access, status);
        }

        visitor.Settle();
        Assert.Equal(expected is null ? [] : [expected], visitor.Codes);
    }

    [Theory]
    [InlineData("NotHooked", "NotHooked")]
    [InlineData("HookedAfterwards", "HookedAfterOpen")]
    [InlineData("Wow64", "DirectSyscallsNotVisible")]
    [InlineData("LostRecordBefore", "RecordsDropped")]
    [InlineData("HandleCopiedBeforeKernelEvent", "HandleGotNewRights")]
    [InlineData("OnlyHookSawOpen", "OpenNotSeenByKernel")]
    [InlineData("NineOthers", "NotPartOfScan")]
    [InlineData("OthersForLess", "NotPartOfScan")]
    [InlineData("OthersFailed", "NotPartOfScan")]
    [InlineData("ThreeOthersByEveryId", "NotPartOfScan")]
    [InlineData("CreatorUnknown", "StartNotSeen")]
    [InlineData("KernelEventsLostBefore", "StartNotSeen")]
    [InlineData("TelemetryRestarted", "StartNotSeen")]
    [InlineData("StartedByProgram", "StartedByOtherProgram")]
    [InlineData("StartedByFakeExplorer", "StartedByOtherProgram")]
    [InlineData("StartedByTrackedExplorer", "StartedByOtherProgram")]
    [InlineData("StartedThroughWindowsByProgram", "StartedByOtherProgram")]
    [InlineData("StartedChildBefore", "StartedOtherProgram")]
    [InlineData("OpenedBefore", "OpenedByOtherProgram:helper.exe")]
    [InlineData("OpenedBeforeStartWasSeen", "OpenedByOtherProgram:helper.exe")]
    [InlineData("StartedChildBeforeStartWasSeen", "StartedOtherProgram")]
    [InlineData("HandleTakenAfterOpen", "HandleTakenByOtherProgram:helper.exe")]
    [InlineData("HandleTakenFromUnknownAfterOpen", "HandleTakenByOtherProgram:helper.exe")]
    [InlineData("UserUnknown", "RunsAsSystem")]
    public void AScanIsTamperingIfAnythingAboutTheCallerIsNotKnownToBeHarmless(string missing, string reason)
    {
        const int OtherPid = 900_500;
        const int ListerPid = 900_600;
        const string Lister = @"C:\Tools\disktool.exe";
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.StartProgram(OtherPid);
        switch (missing)
        {
            case "CreatorUnknown":
                visitor.StartProgram(ListerPid, Lister, creatorPid: 0);
                break;
            case "StartedByProgram":
                visitor.StartProgram(ListerPid, Lister, creatorPid: OtherPid);
                break;
            case "StartedByFakeExplorer":
                visitor.StartProcess(920_000, parentPid: 0, @"C:\Tools\explorer.exe");
                visitor.StartProgram(ListerPid, Lister, creatorPid: 920_000);
                break;
            case "StartedByTrackedExplorer":
                visitor.Collector.RegisterTrackedRootProcess(ExplorerPid, "explorer.exe", "explorer.exe");
                visitor.StartProgram(ListerPid, Lister);
                break;
            case "StartedThroughWindowsByProgram":
                visitor.StartProgram(ListerPid, Lister);
                visitor.StartProcess(ListerPid, parentPid: OtherPid, Lister, creatorPid: UacServicePid);
                break;
            case "OpenedBeforeStartWasSeen":
                // Kernel events from different processors are not strictly in order.
                visitor.Open(ListerPid, access: 0x001F_FFFFu, callerPid: OtherPid);
                visitor.StartProgram(ListerPid, Lister);
                break;
            case "StartedChildBeforeStartWasSeen":
                visitor.StartProcess(920_004, parentPid: ListerPid);
                visitor.StartProgram(ListerPid, Lister);
                break;
            default:
                visitor.StartProgram(ListerPid, Lister);
                break;
        }

        // A handle that does not allow a look at the user.
        using StandInProcess? unknownUser = missing == "UserUnknown" ? new StandInProcess() : null;
        HookedProcessSimulator? hook = missing is "NotHooked" or "HookedAfterwards"
            ? null
            : visitor.AttachHook(
                ListerPid, isWow64: missing == "Wow64", unknownUser?.Duplicate(HookNative.Synchronize));
        switch (missing)
        {
            case "LostRecordBefore":
                hook!.DropRecord();
                break;
            case "KernelEventsLostBefore":
                visitor.LoseKernelEvents();
                break;
            case "TelemetryRestarted":
                visitor.Collector.SetTelemetryEnabled(false);
                visitor.Collector.SetTelemetryEnabled(true);
                break;
            case "StartedChildBefore":
                visitor.StartProcess(920_004, parentPid: ListerPid);
                break;
            case "OpenedBefore":
                visitor.Open(ListerPid, access: 0x1000u, callerPid: OtherPid);
                break;
            case "HandleCopiedBeforeKernelEvent":
                // The hook ring and the kernel events are read independently.
                hook!.DuplicateHandle(
                    visitor.Now.AddSeconds(1), ListerPid, 0x1A4ul, ListerPid, 0x001F_FFFFu, 0u);
                hook.WaitUntilRead();
                break;
            case "HandleTakenAfterOpen":
            case "HandleTakenFromUnknownAfterOpen":
                // Read before the kernel event of the open, but it happened later.
                HookedProcessSimulator other = visitor.AttachHook(OtherPid);
                other.DuplicateHandle(
                    visitor.Now.AddSeconds(1),
                    missing == "HandleTakenAfterOpen" ? ListerPid : 0,
                    0x1A4ul,
                    OtherPid,
                    0u,
                    HookedProcessSimulator.SameAccess);
                other.WaitUntilRead();
                break;
        }

        if (missing == "OnlyHookSawOpen")
        {
            visitor.ListProcesses(DupHandleAndQueryAccess, agentPosition: 0, callerPid: ListerPid);
            hook!.OpenProcess(visitor.Now, Environment.ProcessId, DupHandleAndQueryAccess);
        }
        else if (missing == "ThreeOthersByEveryId")
        {
            for (int id = 920_000; id < 920_012; id++)
            {
                visitor.Open(id, DupHandleAndQueryAccess, callerPid: ListerPid);
            }

            visitor.Open(Environment.ProcessId, DupHandleAndQueryAccess, callerPid: ListerPid);
        }
        else
        {
            visitor.ListProcesses(
                missing == "OthersForLess" ? 0x0400u : DupHandleAndQueryAccess,
                agentPosition: 1,
                count: missing == "NineOthers" ? 10 : 24,
                callerPid: ListerPid,
                agentAccess: DupHandleAndQueryAccess,
                otherStatus: missing == "OthersFailed" ? 0xC000000Bu : 0u);
        }

        if (missing == "HookedAfterwards")
        {
            _ = visitor.AttachHook(ListerPid);
        }

        visitor.Settle();
        TelemetrySecuritySignal tamper = Assert.Single(visitor.SignalsOf(ListerPid));
        Assert.Equal("AgentOpenProcessTamperAttempt", tamper.SignalCode);
        Assert.Equal(TelemetrySignalSeverity.Critical, tamper.Severity);
        Assert.EndsWith($", Reason={reason}", tamper.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("StartedWithUac")]
    [InlineData("OthersRefused")]
    [InlineData("WindowsOpensCaller")]
    [InlineData("AgentOpensCaller")]
    [InlineData("OtherIsRefused")]
    [InlineData("OtherProgramStartsChild")]
    [InlineData("OtherProgramLosesRecords")]
    [InlineData("OrdinaryHandleCopies")]
    [InlineData("HandleRaisedBefore")]
    [InlineData("HandleToOtherRaised")]
    [InlineData("OtherTakesHandleBefore")]
    [InlineData("OtherTakesEmptyHandle")]
    [InlineData("OtherTakesHandleElsewhere")]
    [InlineData("OtherOpenedEarlierProcess")]
    [InlineData("AgentFolderTouchedBefore")]
    [InlineData("BulkEventsLost")]
    public void AScanKeepsItsLightFindingWhileNothingSpeaksAgainstTheCaller(string act)
    {
        const int OtherPid = 900_500;
        const int ListerPid = 900_600;
        const uint AllAccess = 0x001F_FFFFu;
        const uint Denied = 0xC0000022u;
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.StartProgram(OtherPid);
        if (act == "OtherOpenedEarlierProcess")
        {
            // It had the same ID, and was running before collection began.
            visitor.Open(ListerPid, AllAccess, callerPid: OtherPid);
            visitor.Collector.RecordProcessStop(ListerPid, exitCode: 0);
        }

        visitor.StartProgram(
            ListerPid, @"C:\Tools\disktool.exe", creatorPid: act == "StartedWithUac" ? UacServicePid : ExplorerPid);
        HookedProcessSimulator hook = visitor.AttachHook(ListerPid);
        switch (act)
        {
            case "HandleRaisedBefore":
                hook.DuplicateHandle(visitor.Tick(), ListerPid, 0x1A4ul, ListerPid, AllAccess, 0u, raisesOwnHandle: true);
                break;
            case "OtherTakesHandleBefore":
                visitor.AttachHook(OtherPid).DuplicateHandle(
                    visitor.Tick(), 0, 0x1A4ul, OtherPid, 0u, HookedProcessSimulator.SameAccess);
                break;
            case "AgentFolderTouchedBefore":
                // Three findings of this kind use up the points that lesser ones can give together.
                const string WinFsp = @"C:\Program Files (x86)\FsRuntime_778899";
                visitor.Collector.ConfigureReverseMonitoringIdentity(
                    serviceName: "SysDispBroker112233",
                    railTrackerPipeName: "nt.broker.1122334455",
                    agentDirectory: @"C:\ProgramData\Contoso\Agent",
                    guestVpnDirectory: null,
                    winFspInstallDirectory: WinFsp);
                visitor.Collector.InspectTierAFileProbe(
                    ListerPid, visitor.StartKeyOf(ListerPid), WinFsp + @"\bin\winfsp-x64.dll", visitor.Tick().ToFileTime());
                break;
        }

        visitor.ListProcesses(
            DupHandleAndQueryAccess,
            agentPosition: 5,
            callerPid: ListerPid,
            otherStatus: act == "OthersRefused" ? Denied : 0u);
        visitor.Settle();
        switch (act)
        {
            case "WindowsOpensCaller":
                visitor.Open(ListerPid, AllAccess, callerPid: UacServicePid);
                break;
            case "AgentOpensCaller":
                visitor.Collector.HandleAuditApiCallsEvent(
                    eventId: 5,
                    version: 0,
                    pointerSize: 8,
                    Environment.ProcessId,
                    callerStartKey: 0ul,
                    EtwTestPayloads.OpenProcess(ListerPid, AllAccess, returnCode: 0u),
                    visitor.Tick().ToFileTime());
                break;
            case "OtherIsRefused":
                visitor.Open(ListerPid, AllAccess, Denied, callerPid: OtherPid);
                break;
            case "OtherProgramStartsChild":
                visitor.StartProcess(920_000, parentPid: OtherPid);
                break;
            case "OtherProgramLosesRecords":
                visitor.AttachHook(OtherPid).DropRecord();
                break;
            case "OrdinaryHandleCopies":
                // A pseudo handle made real, an unchanged copy, the right to wait, and a look at another process.
                const uint SameAccess = HookedProcessSimulator.SameAccess;
                hook.DuplicateHandle(visitor.Tick(), ListerPid, ulong.MaxValue - 1ul, ListerPid, 0u, SameAccess);
                hook.DuplicateHandle(visitor.Now, ListerPid, 0x1A4ul, ListerPid, 0u, SameAccess);
                hook.DuplicateHandle(visitor.Now, ListerPid, 0x1A4ul, ListerPid, 0x0010_0000u, 0u);
                hook.DuplicateHandle(visitor.Now, OtherPid, 0x44ul, ListerPid, 0u, 0u);
                break;
            case "HandleToOtherRaised":
                hook.DuplicateHandle(
                    visitor.Tick(), ListerPid, 0x1A4ul, ListerPid, AllAccess, 0u, raisesOwnHandle: true, raisedPid: OtherPid);
                break;
            case "OtherTakesEmptyHandle":
                visitor.AttachHook(OtherPid).DuplicateHandle(visitor.Tick(), ListerPid, 0x1A4ul, OtherPid, 0u, 0u);
                break;
            case "OtherTakesHandleElsewhere":
                visitor.AttachHook(OtherPid).DuplicateHandle(
                    visitor.Tick(), 920_000, 0x1A4ul, OtherPid, 0u, HookedProcessSimulator.SameAccess);
                break;
            case "BulkEventsLost":
                visitor.LoseKernelEvents(sessionSuffix: "_Bulk");
                break;
        }

        visitor.WaitUntilRead();
        Assert.Equal(
            ["AgentOpenedDuringProcessScan"],
            visitor.CodesOf(ListerPid).Where(static code => code != "AgentPipeOrPathProbed"));
    }

    [Fact]
    public void OnlyALimitedNumberOfScanningProgramsIsWatchedAndTheRestIsTampering()
    {
        const int MaxWatched = 64;
        const int FirstPid = 940_000;
        AgentVisitor visitor = CreateAgentVisitor();
        int[] pids = [.. Enumerable.Range(0, MaxWatched + 1).Select(static i => FirstPid + (i * 4))];
        foreach (int pid in pids)
        {
            visitor.StartProgram(pid);
            _ = visitor.AttachHook(pid);
            visitor.ListProcesses(DupHandleAndQueryAccess, agentPosition: 1, count: 11, callerPid: pid);
            visitor.Settle();
        }

        Assert.All(pids[..^1], pid => Assert.Equal(["AgentOpenedDuringProcessScan"], visitor.CodesOf(pid)));
        Assert.EndsWith("Reason=TooManyScans", Assert.Single(visitor.SignalsOf(pids[^1])).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AScanIsJudgedForTheProcessThatMadeItAndNotForTheNextOneWithItsId()
    {
        const int ListerPid = 900_500;
        AgentVisitor visitor = CreateAgentVisitor();
        using var process = new StandInProcess();
        visitor.StartProgram(ListerPid);
        _ = visitor.AttachHook(ListerPid, process: process.Duplicate());
        visitor.ListProcesses(DupHandleAndQueryAccess, agentPosition: 5, callerPid: ListerPid);

        // It ends before its open is judged, and the hook session is gone by then.
        visitor.WaitUntilRead();
        await visitor.EndAsync(ListerPid, process);
        Assert.Equal(["AgentOpenedDuringProcessScan"], visitor.CodesOf(ListerPid));

        // Another program gets the same ID. What happens to that one is not held against the first.
        visitor.StartProgram(ListerPid, @"C:\Other\other.exe");
        visitor.AttachHook(ListerPid).DropRecord();
        visitor.StartProcess(920_000, parentPid: ListerPid);
        visitor.WaitUntilRead();
        Assert.Equal(["AgentOpenedDuringProcessScan"], visitor.CodesOf(ListerPid));

        // Its own scan is, and nothing the first one had in its favor counts for it.
        visitor.ListProcesses(DupHandleAndQueryAccess, agentPosition: 5, callerPid: ListerPid);
        visitor.Settle();
        Assert.Equal(["AgentOpenedDuringProcessScan", "AgentOpenProcessTamperAttempt"], visitor.CodesOf(ListerPid));
    }

    [Theory]
    [InlineData("StartedChild")]
    [InlineData("OpenedByOther")]
    public void WhatACallerDidBeforeItEndedCountsWhenItIsReportedLater(string act)
    {
        const int OtherPid = 900_500;
        const int ListerPid = 900_600;
        foreach (bool isJudgedFirst in new[] { true, false })
        {
            AgentVisitor visitor = CreateAgentVisitor();
            visitor.StartProgram(OtherPid);
            visitor.StartProgram(ListerPid);
            _ = visitor.AttachHook(ListerPid);
            visitor.ListProcesses(DupHandleAndQueryAccess, agentPosition: 5, callerPid: ListerPid);
            visitor.WaitUntilRead();
            if (isJudgedFirst)
            {
                visitor.Settle();
            }

            // The agent waits for the programs it runs itself, so it knows of their end before the kernel events do.
            visitor.Collector.MarkHeadlessExecProcessExited(ListerPid, exitCode: 0);
            if (act == "StartedChild")
            {
                visitor.StartProcess(920_004, parentPid: ListerPid);
            }
            else
            {
                visitor.Open(ListerPid, access: 0x1000u, callerPid: OtherPid);
            }

            visitor.Collector.RecordProcessStop(ListerPid, exitCode: 0, processStartKey: visitor.StartKeyOf(ListerPid));
            Assert.Equal(["AgentOpenedDuringProcessScan", "AgentOpenProcessTamperAttempt"], visitor.CodesOf(ListerPid));
        }
    }

    [Fact]
    public void AScanOfAProgramThatEndedAtOnceKeepsItsLightFinding()
    {
        // The agent knows of the end at once, the kernel events about the last opens take up to a second more.
        const int ListerPid = 900_600;
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.StartProgram(ListerPid);
        _ = visitor.AttachHook(ListerPid);
        visitor.Collector.MarkHeadlessExecProcessExited(ListerPid, exitCode: 0);
        visitor.ListProcesses(DupHandleAndQueryAccess, agentPosition: 5, callerPid: ListerPid);
        visitor.WaitUntilRead();
        visitor.Collector.RecordProcessStop(ListerPid, exitCode: 0, processStartKey: visitor.StartKeyOf(ListerPid));
        Assert.Equal(["AgentOpenedDuringProcessScan"], visitor.CodesOf(ListerPid));
    }

    [Theory]
    [InlineData("S-1-5-18", true)]
    [InlineData("S-1-5-19", true)]
    [InlineData("S-1-5-20", true)]
    [InlineData(null, true)]
    [InlineData("S-1-5-21-1-2-3-1001", false)]
    [InlineData("S-1-5-180", false)]
    public void OnlyTheAccountsOfWindowsAndUnknownOnesCountAsSystem(string? sid, bool expected) =>
        Assert.Equal(expected, GuestTokenHelpers.IsWindowsAccount(sid));

    [Fact]
    public async Task HeldAgentOpensAreReportedOnTimeAndNeverLost()
    {
        // By the timer.
        AgentVisitor waiting = CreateAgentVisitor();
        waiting.Open(Environment.ProcessId, DupHandleAndQueryAccess);
        waiting.Hook!.WaitUntilRead();
        Assert.Empty(waiting.Signals);
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (waiting.Signals.Count == 0 && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        Assert.Equal(["AgentOpenProcessTamperAttempt"], waiting.Codes);

        // By whatever ends the wait early. The list seen so far still counts, also while everything shuts down.
        foreach (Action<AgentVisitor> end in new Action<AgentVisitor>[]
        {
            static v => v.Collector.RecordProcessStop(AgentVisitorPid, exitCode: 0),
            static v => v.Collector.RequestOsShutdownDyingGasp(),
            static v => v.Collector.SetTelemetryEnabled(false),
            static v => v.StopConsumer(),
        })
        {
            AgentVisitor alone = CreateAgentVisitor();
            alone.Open(Environment.ProcessId, DupHandleAndQueryAccess);
            alone.Hook!.WaitUntilRead();
            end(alone);
            Assert.Equal(["AgentOpenProcessTamperAttempt"], alone.Codes);

            AgentVisitor lister = CreateAgentVisitor();
            lister.ListProcesses(DupHandleAndQueryAccess, agentPosition: 1);
            lister.Hook!.WaitUntilRead();
            end(lister);
            Assert.Equal(["AgentOpenedDuringProcessScan"], lister.Codes);
        }
    }

    [Fact]
    public void ReadingMonitorRegistryKeysIsRecordedAndChangingThemIsTampering()
    {
        const string AgentService = "SysDispBroker112233";
        const string Services = @"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\";
        const string AgentKey = Services + AgentService;
        const string AgentName = @"SYSTEM\CurrentControlSet\Services\" + AgentService;
        const string AutologgerInControlSet = @"\Control\WMI\Autologger";
        string activeControlSet = string.Create(
            CultureInfo.InvariantCulture,
            $"ControlSet{Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\Select", "Current", 1):D3}");
        string autologger = @"\REGISTRY\MACHINE\SYSTEM\" + activeControlSet + AutologgerInControlSet;
        string autologgerKey = autologger + @"\EventLog-System";
        const uint NotFound = 0xC0000034u;
        const uint Denied = 0xC0000022u;
        const uint KeyRead = 0x2_0019u;
        const ushort CreateKey = 1;
        const ushort OpenKey = 2;
        const ushort DeleteKey = 3;
        const ushort SetValue = 5;
        const ushort SetSecurity = 15;
        const string Tamper = "AgentOrEtwRegistryTamperProbe/AgentTamper";
        const string AgentRead = "AgentRegistryObserved/AgentAccess";
        const string AutologgerRead = "AgentRegistryObserved/AutologgerRead";
        const string PerfCounter = "AgentRegistryObserved/PerfCounter";
        const string Enumeration = "AgentRegistryObserved/Enumeration";

        // The hook shows the name as the caller gave it, which is relative to a key that is open already.
        (string Key, uint Status, string Name, uint Access, string Expected)[] opens =
        [
            (AgentKey, 0u, AgentName, KeyRead, AgentRead),
            (AgentKey, 0u, AgentService + @"\", 0x8000_0000u, AgentRead),
            (AgentKey + @"\Linkage", NotFound, "Linkage", 0xF003Fu, AgentRead),
            (AgentKey + @"\Performance", NotFound, AgentName + @"\Performance", KeyRead, PerfCounter),
            (AgentKey + @"\Performance", Denied, AgentName + @"\Performance", KeyRead, PerfCounter),
            (autologger, 0u, @"SYSTEM\CurrentControlSet\Control\WMI\Autologger", KeyRead, AutologgerRead),
            (autologgerKey, 0u, "EventLog-System", KeyRead, AutologgerRead),

            (AgentKey + @"\RuntimeState", Denied, "RuntimeState", KeyRead, AgentRead),
            (autologgerKey, Denied, "EventLog-System", KeyRead, AutologgerRead),
            (autologgerKey + @"\{9a7d7195} ", 0u, "{9a7d7195} ", KeyRead, AutologgerRead),

            (AgentKey, Denied, AgentName, 0x2_001Fu, Tamper),
            (autologgerKey, Denied, "EventLog-System", 0xF003Fu, Tamper),
            (AgentKey + @"\PerformanceTamper", Denied, "PerformanceTamper", 0xF003Fu, Tamper),
            (AgentKey + @"\RuntimeState", Denied, "Linkage", KeyRead, Tamper),
            (AgentKey, 0u, AgentName, 0x2_001Fu, Tamper),
            (AgentKey, 0u, string.Empty, 0x2_001Fu, Tamper),
            (AgentKey, 0u, "Linkage", KeyRead, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x0002u, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x0004u, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x0001_0000u, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x0004_0000u, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x0008_0000u, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x0200_0000u, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x1000_0000u, Tamper),
            (autologgerKey, 0u, "EventLog-System", 0x4000_0000u, Tamper),
        ];
        foreach ((string key, uint status, string name, uint access, string expected) in opens)
        {
            // The kernel event and the hook record can be read in either order.
            foreach (bool isHookFirst in new[] { true, false })
            {
                AgentVisitor reader = CreateVisitor();
                DateTimeOffset at = reader.Tick();
                if (!isHookFirst)
                {
                    Kernel(reader, OpenKey, EtwTestPayloads.OpenKey(key, status), at);
                }

                reader.Hook!.OpenKey(at, name, access, status);
                reader.WaitUntilRead();
                if (isHookFirst)
                {
                    Kernel(reader, OpenKey, EtwTestPayloads.OpenKey(key, status), at);
                }

                Assert.Equal([$"{key} 0x{access:X}: {expected}"], Read(reader).Select(code => $"{key} 0x{access:X}: {code}"));
            }
        }

        (string Key, ushort EventId, byte[] Payload)[] changes =
        [
            (AgentKey, CreateKey, EtwTestPayloads.OpenKey(AgentKey + @"\Performance")),
            (autologgerKey, CreateKey, EtwTestPayloads.OpenKey(autologgerKey, disposition: 2u)),
            (autologger, SetSecurity, EtwTestPayloads.ChangeKey(autologger)),
            (AgentKey, SetValue, EtwTestPayloads.SetValueKey(AgentKey, "Start")),
            (autologgerKey, SetValue, EtwTestPayloads.SetValueKey(autologgerKey, "Start")),
            (AgentKey, DeleteKey, EtwTestPayloads.ChangeKey(AgentKey, Denied)),
            (AgentKey, SetSecurity, EtwTestPayloads.ChangeKey(AgentKey)),
            (autologgerKey, SetSecurity, EtwTestPayloads.ChangeKey(autologgerKey)),
            (AgentKey, SetSecurity, EtwTestPayloads.ChangeKey(AgentKey, Denied)),
        ];
        foreach ((string key, ushort eventId, byte[] payload) in changes)
        {
            AgentVisitor writer = CreateVisitor();
            Kernel(writer, eventId, payload, writer.Tick());
            Assert.Equal([$"{key} {eventId}: {Tamper}"], Read(writer).Select(code => $"{key} {eventId}: {code}"));
        }

        // Setup programs add event sources of their own to the list, and take them out again.
        string addedKey = autologgerKey + @"\{5c2a1f0e}";
        AgentVisitor registrar = CreateVisitor();
        registrar.Hook!.OpenKey(registrar.Tick(), @"SYSTEM\CurrentControlSet\Control\WMI\Autologger", 0xF003Fu);
        registrar.WaitUntilRead();
        Kernel(registrar, OpenKey, EtwTestPayloads.OpenKey(autologger), registrar.Now);
        Kernel(registrar, CreateKey, EtwTestPayloads.OpenKey(addedKey), registrar.Now);
        Kernel(registrar, SetValue, EtwTestPayloads.SetValueKey(addedKey, "Enabled"), registrar.Now);
        Kernel(registrar, OpenKey, EtwTestPayloads.OpenKey(addedKey), registrar.Now);
        Kernel(registrar, DeleteKey, EtwTestPayloads.ChangeKey(addedKey), registrar.Now);
        Assert.Equal([AutologgerRead], Read(registrar));
        Kernel(registrar, SetValue, EtwTestPayloads.SetValueKey(autologgerKey, "Start"), registrar.Now);
        Assert.Equal([AutologgerRead, Tamper], Read(registrar));

        // A new key of the same name elsewhere, or one that changes how a listed source works, adds nothing to the
        // list. If it counted as added, the real key could be changed unnoticed after it.
        string[] decoys =
        [
            @"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\WMI\Autologger\EventLog-Application",
            @"\REGISTRY\MACHINE\SYSTEM\ControlSet099" + AutologgerInControlSet + @"\EventLog-Application",
            autologger + @"\EventLog-Application\{7d1f0a22}\Filters",
        ];
        foreach (string decoy in decoys)
        {
            AgentVisitor attacker = CreateVisitor();
            Kernel(attacker, CreateKey, EtwTestPayloads.OpenKey(decoy), attacker.Tick());
            Assert.Equal([$"{decoy}: {Tamper}"], Read(attacker).Select(code => $"{decoy}: {code}"));
        }

        // Other keys may be secured and opened at will.
        AgentVisitor installer = CreateVisitor();
        Kernel(installer, SetSecurity, EtwTestPayloads.ChangeKey(Services + "Contoso"), installer.Tick());
        installer.Hook!.OpenKey(installer.Tick(), @"SYSTEM\CurrentControlSet\Services\Contoso", 0xF003Fu);
        Assert.Empty(Read(installer));

        // One record answers for one open, and the hook must not have been tampered with.
        AgentVisitor hider = CreateVisitor();
        hider.Hook!.OpenKey(hider.Tick(), AgentName, KeyRead);
        hider.WaitUntilRead();
        Kernel(hider, OpenKey, EtwTestPayloads.OpenKey(AgentKey), hider.Now);
        Kernel(hider, OpenKey, EtwTestPayloads.OpenKey(AgentKey), hider.Now);
        Assert.Equal([AgentRead, Tamper], Read(hider));

        // The harmless open of a key with the same last part explains itself and no other one.
        const string OwnKey = @"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\Contoso\" + AgentService;
        foreach (uint status in new[] { 0u, Denied })
        {
            foreach (bool isAgentKeyRecorded in new[] { false, true })
            {
                AgentVisitor decoy = CreateVisitor();
                decoy.Hook!.OpenKey(decoy.Tick(), @"Software\Contoso\" + AgentService, KeyRead, status);
                if (isAgentKeyRecorded)
                {
                    decoy.Hook.OpenKey(decoy.Now, AgentName, KeyRead, status);
                }

                decoy.WaitUntilRead();
                Kernel(decoy, OpenKey, EtwTestPayloads.OpenKey(AgentKey, status), decoy.Now);
                Kernel(decoy, OpenKey, EtwTestPayloads.OpenKey(OwnKey, status), decoy.Now);
                Assert.Equal([isAgentKeyRecorded ? AgentRead : Tamper], Read(decoy));
            }
        }

        // The end of a long name is missing in the record, so it does not show which key it is about.
        foreach (string target in new[] { AgentKey, autologgerKey })
        {
            string last = target[(target.LastIndexOf('\\') + 1)..];
            string cutOff = $@"{new string('p', 180 - last.Length - 1)}\{last}";
            AgentVisitor cutter = CreateVisitor();
            cutter.Hook!.OpenKey(cutter.Tick(), cutOff, KeyRead, isCutOff: true);
            cutter.Hook.OpenKey(cutter.Now, last, 0xF003Fu);
            cutter.WaitUntilRead();
            Kernel(cutter, OpenKey, EtwTestPayloads.OpenKey($@"\REGISTRY\USER\S-1-5-21-1-2-3-1001\{cutOff}X\z"), cutter.Now);
            Kernel(cutter, OpenKey, EtwTestPayloads.OpenKey(target), cutter.Now);
            Assert.Equal([Tamper], Read(cutter));
        }

        // A search through the registry opens many other keys before the kernel events of the first ones arrive.
        AgentVisitor searcher = CreateVisitor();
        string[] found = [AgentKey, .. Enumerable.Range(0, 300).Select(i => $@"{autologger}\Session{i}")];
        for (int i = 0; i < found.Length; i++)
        {
            searcher.Hook!.OpenKey(
                searcher.Now.AddMilliseconds(5 * i), found[i][(found[i].LastIndexOf('\\') + 1)..], KeyRead);
        }

        searcher.WaitUntilRead();
        for (int i = 0; i < found.Length; i++)
        {
            Kernel(searcher, OpenKey, EtwTestPayloads.OpenKey(found[i]), searcher.Now.AddMilliseconds(5 * i));
        }

        Assert.Equal([AgentRead, AutologgerRead], Read(searcher).Order());

        AgentVisitor bypasser = CreateVisitor();
        bypasser.Hook!.OpenKey(bypasser.Tick(), AgentName, KeyRead);
        Kernel(bypasser, OpenKey, EtwTestPayloads.OpenKey(AgentKey), bypasser.Now);
        bypasser.Hook!.Signal(SvSignalCode.HookTamperedOrUnhooked, bypasser.Tick());
        Assert.Contains(Tamper, Read(bypasser));

        // A list of all services needs no hook. Asking for more than reading still shows when there is one.
        foreach (bool isHooked in new[] { false, true })
        {
            AgentVisitor lister = CreateVisitor(isHooked);
            for (int i = 0; i < 20; i++)
            {
                Kernel(lister, OpenKey, EtwTestPayloads.OpenKey($"{Services}Contoso{i}"), lister.Now);
            }

            Kernel(lister, OpenKey, EtwTestPayloads.OpenKey(AgentKey), lister.Now);
            lister.Hook?.OpenKey(lister.Tick(), AgentName, 0x0004_0000u);
            Assert.Equal(isHooked ? [Enumeration, Tamper] : [Enumeration], Read(lister));
        }

        foreach (uint status in new[] { 0u, Denied })
        {
            AgentVisitor unhooked = CreateVisitor(isHooked: false);
            Kernel(unhooked, OpenKey, EtwTestPayloads.OpenKey(AgentKey, status), unhooked.Tick());
            Assert.Equal([Tamper], Read(unhooked));
        }

        AgentVisitor CreateVisitor(bool isHooked = true)
        {
            AgentVisitor visitor = CreateAgentVisitor(isHooked);
            visitor.Collector.ConfigureReverseMonitoringIdentity(
                serviceName: AgentService,
                railTrackerPipeName: "nt.broker.1122334455",
                agentDirectory: @"C:\ProgramData\Contoso\Agent",
                guestVpnDirectory: null,
                winFspInstallDirectory: null);
            return visitor;
        }

        static void Kernel(AgentVisitor visitor, ushort eventId, byte[] payload, DateTimeOffset at) =>
            visitor.Collector.HandleKernelRegistryEvent(
                eventId, AgentVisitorPid, visitor.StartKey, pointerSize: 8, payload, at.ToFileTime());

        static IEnumerable<string> Read(AgentVisitor visitor)
        {
            visitor.Settle();
            return visitor.Signals
                .Where(static s => s.SignalCode.Contains("Registry", StringComparison.Ordinal))
                .Select(static s => $"{s.SignalCode}/{s.Category}");
        }
    }

    [Fact]
    public void KeyReadsAreFoundAmongThoseOfALongRegistrySearch()
    {
        const string AgentKey = @"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Broker\Parameters";
        DateTimeOffset start = DateTimeOffset.UtcNow;

        // 100,000 other keys in two seconds.
        var searcher = new HookEvidence(isWow64: false, mayBeSystem: false);
        var other = new HookEvidence(isWow64: false, mayBeSystem: false);
        var reads = new HookedKeyReads();
        reads.Add(searcher, @"Broker\Parameters", start);
        for (int i = 0; i < 100_000; i++)
        {
            reads.Add(searcher, $"Key{i}", start.AddMicroseconds(20 * i));
        }

        // A record explains only what the same process did.
        Assert.False(reads.TryTake(searcher, AgentKey, start.AddSeconds(1)));
        Assert.False(reads.TryTake(other, AgentKey, start));
        Assert.True(reads.TryTake(searcher, AgentKey, start));
        Assert.False(reads.TryTake(searcher, AgentKey, start));

        // The limit is one for all processes together, whatever times they claim.
        const int MaxReads = 262_144;
        reads.Add(searcher, "Oldest", start);
        reads.Add(searcher, "Second", start);
        for (int i = 0; i < MaxReads - 1; i++)
        {
            reads.Add(other, "Key", start.AddHours(1));
        }

        Assert.False(reads.TryTake(searcher, "Oldest", start));
        Assert.True(reads.TryTake(searcher, "Second", start));

        // Many services have a key with this name. The clock of the records only moves every 16 ms, and the other opens
        // take their records first, but none may take the one that is left for the agent's key.
        var sameName = new HookedKeyReads();
        for (int i = 0; i < 3_000; i++)
        {
            sameName.Add(searcher, "Parameters", start.AddMilliseconds(i / 16 * 16));
        }

        for (int i = 1; i < 3_000; i++)
        {
            Assert.True(sameName.TryTake(searcher, @"Services\Other\Parameters", start.AddMilliseconds(i)));
        }

        Assert.True(sameName.TryTake(searcher, AgentKey, start));
        Assert.False(sameName.TryTake(searcher, AgentKey, start));
    }

    [Fact]
    public async Task KeyReadsOfAnEndedProcessCountForItsLastKernelEventsAndNoLonger()
    {
        const int ReaderPid = 900_500;
        const string AutologgerKey = @"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\WMI\Autologger\EventLog-System";
        AgentVisitor visitor = CreateAgentVisitor();
        using var process = new StandInProcess();
        visitor.StartProgram(ReaderPid);
        HookedProcessSimulator hook = visitor.AttachHook(ReaderPid, process: process.Duplicate());
        DateTimeOffset at = visitor.Tick();
        hook.OpenKey(at, "EventLog-System", 0x2_0019u);
        hook.OpenKey(at, "EventLog-System", 0x2_0019u);
        hook.WaitUntilRead();
        await visitor.EndHookAsync(ReaderPid, process);

        ReportOpen();
        visitor.Settle();

        // Its second record is dropped after a few seconds, without any other program that opens a key.
        await Task.Delay(TimeSpan.FromSeconds(8), TestContext.Current.CancellationToken);
        ReportOpen();
        visitor.Settle();
        Assert.Equal(["AgentRegistryObserved", "AgentOrEtwRegistryTamperProbe"], visitor.CodesOf(ReaderPid));

        void ReportOpen() => visitor.Collector.HandleKernelRegistryEvent(
            eventId: 2,
            ReaderPid,
            visitor.StartKeyOf(ReaderPid),
            pointerSize: 8,
            EtwTestPayloads.OpenKey(AutologgerKey),
            at.ToFileTime());
    }

    [Fact]
    public void RefusedOpenOfLsassStillNamesItsTarget()
    {
        const int LsassPid = 900_812;
        const uint Denied = 0xC0000022u;
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.Collector.RecordProcessStart(
            LsassPid, parentProcessId: 0, Path.Combine(Environment.SystemDirectory, "lsass.exe"), commandLine: null);

        visitor.Open(LsassPid, access: 0x1410u, Denied);
        visitor.Settle();

        GuestTelemetryBatch batch = visitor.Collector.DrainOrGetSince(0);
        TelemetryApiEvent api = Assert.Single(batch.ApiEvents ?? [], static e => e.ApiName == "NtOpenProcess");
        Assert.Equal(LsassPid, api.TargetProcessId);
        Assert.Equal("0xC0000022", api.ReturnStatus);
        Assert.Contains("target=lsass.exe", api.Detail, StringComparison.Ordinal);

        TelemetryStructuredEtwEvent kernel = Assert.Single(
            batch.StructuredEtwEvents ?? [], static e => e.Kind == TelemetryStructuredEtwKind.ProcessAccess);
        Assert.Equal(LsassPid, kernel.TargetProcessId);
        Assert.Equal("lsass.exe", kernel.Target);
        Assert.Equal("lsass", kernel.Extra);
        Assert.Contains("DesiredAccess=0x00001410, ReturnCode=0xC0000022", kernel.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void OrdinaryHookSignalsOfABrowserDoNotHideAHostileOneThatComesLater()
    {
        const int BrowserPid = 900_500;
        const int OtherPid = 900_600;
        const int SameImagePid = 900_700;
        const int FirstChildPid = 940_000;
        const string Browser = @"C:\Program Files\Browser\browser.exe";
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.StartProgram(BrowserPid, Browser);
        HookedProcessSimulator browser = visitor.AttachHook(BrowserPid);

        // It changes system code in its own process at startup, and prepares each of the many processes it starts.
        for (int i = 0; i < 60; i++)
        {
            Unhook(rva: 0x1000u);
            visitor.StartProcess(FirstChildPid + (i * 4), BrowserPid, Browser);
            Hollow(FirstChildPid + (i * 4));
        }

        // A library in it unhooks and hollows a further copy of the browser. Code outside of any library unhooks.
        Unhook(rva: 0x7000u);
        Hollow(FirstChildPid + 4, rva: 0x7000u);
        Unhook(rva: 0x1000u, SvCallerTrustTier.UnbackedExec);

        // Another program is hollowed, then one with the same file that the browser did not start.
        visitor.StartProcess(OtherPid, BrowserPid);
        visitor.StartProcess(SameImagePid, ExplorerPid, Browser);
        Hollow(OtherPid);
        Hollow(SameImagePid);
        Hollow(OtherPid);

        // A flood ends at the limit, and does not make the agent forget what it reported about another process.
        visitor.Hook!.Signal(SvSignalCode.UnhookProtectText, visitor.Tick(), tier: SvCallerTrustTier.App, rva: 0x1000u);
        for (uint i = 0u; i < 100u; i++)
        {
            Unhook(rva: 0x8000u + i);
            Unhook(rva: 0x8000u + i, (SvCallerTrustTier)(10u + i));
            Hollow(950_000 + (int)(i * 4u));
            Hollow(FirstChildPid, rva: 0x8000u + i);
        }

        visitor.Hook!.Signal(SvSignalCode.UnhookProtectText, visitor.Tick(), tier: SvCallerTrustTier.App, rva: 0x1000u);

        // Every other signal is still reported once.
        browser.Signal(SvSignalCode.RemotePeInjection, visitor.Tick(), (ulong)OtherPid << 32, SvCallerTrustTier.App);
        browser.Signal(SvSignalCode.RemotePeInjection, visitor.Tick(), (ulong)SameImagePid << 32, SvCallerTrustTier.App, rva: 1u);

        visitor.WaitUntilRead();
        browser.WaitUntilRead();
        Assert.Equal(["UnhookProtectText"], visitor.Codes);
        Assert.Equal(
            [
                "UnhookProtectText trustTier=1, rva=0x1000, aux=0x40)",
                Hollowing(FirstChildPid, 0x2000u),
                "UnhookProtectText trustTier=1, rva=0x7000, aux=0x40)",
                Hollowing(FirstChildPid + 4, 0x7000u),
                "UnhookProtectText trustTier=2, rva=0x1000, aux=0x40)",
                Hollowing(OtherPid, 0x2000u),
                Hollowing(SameImagePid, 0x2000u),
                "UnhookProtectText trustTier=1, rva=0x8000, aux=0x40)",
                "UnhookProtectText trustTier=10, rva=0x8000, aux=0x40)",
                Hollowing(950_000, 0x2000u),
                Hollowing(FirstChildPid, 0x8000u),
                "UnhookProtectText trustTier=1, rva=0x8001, aux=0x40)",
                "UnhookProtectText trustTier=11, rva=0x8001, aux=0x40)",
                Hollowing(950_004, 0x2000u),
                Hollowing(FirstChildPid, 0x8001u),
                "UnhookProtectText trustTier=12, rva=0x8002, aux=0x40)",
                $"RemotePeInjection trustTier=1, rva=0x0, aux=0x{(ulong)OtherPid << 32:X})",
            ],
            visitor.SignalsOf(BrowserPid).Select(static s =>
                $"{s.SignalCode} {s.Detail![s.Detail!.IndexOf("trustTier=", StringComparison.Ordinal)..]}"));

        static string Hollowing(int targetPid, uint rva) =>
            $"ProcessHollowing trustTier=1, rva=0x{rva:X}, aux=0x{(ulong)targetPid << 32:X})";

        void Unhook(uint rva, SvCallerTrustTier tier = SvCallerTrustTier.App) =>
            browser.Signal(SvSignalCode.UnhookProtectText, visitor.Tick(), aux: 0x40ul, tier, "ntdll.dll", rva);

        void Hollow(int targetPid, uint rva = 0x2000u) =>
            browser.Signal(SvSignalCode.ProcessHollowing, visitor.Tick(), (ulong)targetPid << 32, SvCallerTrustTier.App, rva: rva);
    }

    [Fact]
    public void ACopyThatTheCallerStartedIsKnownBeforeItsStartEventArrives()
    {
        // The hook reports a new process at once. Its start event can take a second.
        string shell = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using Process caller = Process.Start(new ProcessStartInfo(shell, $"/c \"{shell}\" /c pause")
        {
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        })!;
        try
        {
            int childPid = 0;
            Assert.True(
                SpinWait.SpinUntil(() => (childPid = FindChild(shell, caller.Id)) != 0, TimeSpan.FromSeconds(10)),
                "The shell did not start its child.");
            AgentVisitor visitor = CreateAgentVisitor();
            visitor.StartProcess(caller.Id, ExplorerPid, shell);
            HookedProcessSimulator hook = visitor.AttachHook(caller.Id);

            // The first four use up the places for processes that are not such a copy.
            int[] targets = [940_000, 940_004, 940_008, Environment.ProcessId, childPid, 940_012];
            foreach (int targetPid in targets)
            {
                hook.Signal(SvSignalCode.ProcessHollowing, visitor.Tick(), (ulong)targetPid << 32, SvCallerTrustTier.App);
            }

            hook.WaitUntilRead();
            Assert.Equal(
                targets[..^1].Select(static pid => $"aux=0x{(ulong)pid << 32:X})"),
                visitor.SignalsOf(caller.Id).Select(static s => s.Detail![s.Detail!.IndexOf("aux=", StringComparison.Ordinal)..]));
        }
        finally
        {
            caller.Kill(entireProcessTree: true);
        }

        static unsafe int FindChild(string imagePath, int parentPid)
        {
            foreach (Process process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(imagePath)))
            {
                using (process)
                {
                    HookNative.ProcessBasicInformation info = default;
                    using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
                        GuestSystemNative.ProcessQueryLimitedInformation, inheritHandle: false, (uint)process.Id);
                    if (!handle.IsInvalid
                        && HookNative.NtQueryInformationProcess(
                            handle.DangerousGetHandle(),
                            HookNative.ProcessBasicInformationClass,
                            &info,
                            (uint)sizeof(HookNative.ProcessBasicInformation),
                            out _) >= 0
                        && info.InheritedFromUniqueProcessId == (nuint)(uint)parentPid)
                    {
                        return process.Id;
                    }
                }
            }

            return 0;
        }
    }

    [Fact]
    public void AnIdThatWindowsRoundsGivesTheSameFindingsAndRecordsAsTheRealOne()
    {
        // Windows ignores the last two bits of an ID, so ID + 1 to ID + 3 open the same process or thread.
        const uint LsassPid = 900_812u;
        const uint ThreadId = 900_816u;
        List<string> plain = Report(passedAs: 0u);
        Assert.Equal(2, plain.Count(static line => line.Contains("target=lsass.exe", StringComparison.Ordinal)));
        Assert.Contains(plain, static line => line.StartsWith("AgentOpenProcessTamperAttempt", StringComparison.Ordinal));
        Assert.Contains(plain, static line => line.StartsWith("AgentOpenThreadTamperAttempt", StringComparison.Ordinal));
        Assert.Contains($"OpenProcess {LsassPid} lsass.exe lsass DesiredAccess=0x00001410, ReturnCode=0x00000000", plain);
        for (uint passedAs = 1u; passedAs <= 3u; passedAs++)
        {
            Assert.Equal(plain, Report(passedAs));
        }

        List<string> Report(uint passedAs)
        {
            AgentVisitor visitor = CreateAgentVisitor();
            visitor.Collector.RecordProcessStart(
                (int)LsassPid, parentProcessId: 0, Path.Combine(Environment.SystemDirectory, "lsass.exe"), commandLine: null);
            HookedProcessSimulator hook = visitor.Hook!;

            visitor.Open((int)(LsassPid + passedAs), access: 0x1410u);
            visitor.Open((int)((uint)Environment.ProcessId + passedAs), access: 0x001F_FFFFu);
            visitor.OpenThread((int)(LsassPid + passedAs), access: 0x0002u, targetThreadId: (int)(ThreadId + passedAs));
            visitor.OpenThread(
                (int)((uint)Environment.ProcessId + passedAs), access: 0x0002u, targetThreadId: (int)(ThreadId + passedAs));

            // The other calls that take an ID. The values next to the ID stay as they are.
            hook.WriteMiniDump(visitor.Tick(), handlePid: 0, claimedPid: (int)(LsassPid + passedAs));
            Call(SvApiId.NtOpenThread, w =>
            {
                HookTestPayloads.WriteU32(w, 0, LsassPid + passedAs);
                HookTestPayloads.WriteU32(w, 1, ThreadId + passedAs);
                HookTestPayloads.WriteU32(w, 2, 0x0003u);
            });
            Call(SvApiId.CreateToolhelp32Snapshot, w =>
            {
                HookTestPayloads.WriteU32(w, 0, 0x001Fu);
                HookTestPayloads.WriteU32(w, 1, LsassPid + passedAs);
            });
            foreach (SvApiId api in new[] { SvApiId.SetWindowsHookExW, SvApiId.SetWindowsHookExA })
            {
                Call(api, w =>
                {
                    w.AddRange([0, (byte)SvTlvWireType.I32, 7, 0, 0, 0]);
                    HookTestPayloads.WriteU32(w, 1, ThreadId + passedAs);
                    HookTestPayloads.WritePtr(w, 2, 0x1003ul);
                });
            }

            visitor.Settle();
            GuestTelemetryBatch batch = visitor.Collector.DrainOrGetSince(0);
            return
            [
                .. batch.SecuritySignals!.Select(static s => $"{s.SignalCode} {s.Severity} {s.Detail}"),
                .. batch.ApiEvents!.Select(static e => $"{e.ApiName} {e.TargetProcessId} {e.ArgumentsSummary} {e.Detail}"),
                .. batch.StructuredEtwEvents!.Select(
                    static e => $"{e.Action} {e.TargetProcessId} {e.Target} {e.Extra} {e.Detail}"),
            ];

            void Call(SvApiId api, Action<List<byte>> arguments) =>
                hook.Api(api, visitor.Tick(), status: 1, aux: 0ul, SvCallerTrustTier.App, HookTestPayloads.BuildTlv(arguments));
        }
    }

    [Fact]
    public void OnlyCommandsAgainstTheAgentOrSecurityComponentsAreTampering()
    {
        string[] hostile =
        [
            "sc stop WinDefend",
            "sc.exe stop WinDefend",
            @"C:\Windows\System32\sc.exe \\localhost config Sense start= disabled",
            "\"C:\\Windows\\System32\\sc.exe\" delete \"EventLog\"",
            "sc sdset mpssvc D:(D;;GA;;;SY)",
            "sc stop %SVC%",
            "s^c st^op Win^Defend",
            "cmd /c \"sc stop WinDefend\"",
            "cmd /csc stop WinDefend",
            "cmd /c cd /d \"C:\\Tools\\\" && sc stop WinDefend",
            "sc stop \"" + SandvisorConstants.GuestAgentServiceName + "\"",
            "cmd.exe /c echo ok & sc.exe stop Sysmon64",
            "cmd /c \"cmd /c \"\"net stop windefend\"\"\"",
            "cmd /c for %i in (WinDefend Sense) do sc stop %i",
            "net stop WinDefend /y",
            "net1 stop \"Windows Defender Firewall\"",
            "net stop \"windows event log\"",
            "powershell -Command \"Stop-Service -Name WinDefend -Force\"",
            "powershell -c Stop-Service -Name:EventLog",
            "powershell Set-Service Sense -StartupType Disabled",
            "powershell \"Get-Service WinDefend | Stop-Service\"",
            "powershell \"$s = 'WinDefend'; Stop-Service $s\"",
            "powershell \"Stop-Service WinD*\"",
            "powershell -c \"& { Stop-Service 'BITS','WinDefend' }\"",
            "powershell Stop-Ser`vice WinDefend",
            "powershell $x=Stop-Service WinDefend",
            "net /y stop WinDefend",
            "sc stop CSFalconService",
            "sc config AVP21.3 start= disabled",
            "net stop \"Sophos Endpoint Defense Service\" /y",
            "powershell \"Get-Service *sophos* | Stop-Service -Force\"",
            "logman stop EventLog-Security -ets",
            "logman.exe delete autosession\\EventLog-Application",
            "logman update trace -n \"NT Kernel Logger\" -ets",
            "logman stop OwnedSession -ets",
            "logman stop AcmeTrace -ets",
            "logman update trace AcmeTrace -p AcmeProvider -ets",
            "logman stop",
            "logman -ets stop EventLog-Security",
            "logman -s localhost stop EventLog-Security",
            "powershell $null=Stop-EtwTraceSession -Name DefenderApiLogger",
            "powershell ${x}=Stop-EtwTraceSession -Name DefenderApiLogger",
            "powershell $null=Remove-EtwTraceProvider -Guid {11111111-2222-3333-4444-555555555555}",
            "powershell $a='\"\\\"\\\\\"\\\\\\\"\\\\\\\\\"'; Stop-EtwTraceSession -Name DefenderApiLogger",
            "cmd /c \"cmd /c \\\"cmd /c \\\\\\\"powershell Stop-EtwTraceSession -Name DefenderApiLogger\\\\\\\"\\\"\"",
            Quote("Stop-EtwTraceSession -Name DefenderApiLogger", levels: 7),
            "powershell Stop-EtwTraceSession -Name DefenderApiLogger",
            "powershell Remove-EtwTraceProvider -Guid {11111111-2222-3333-4444-555555555555}",
            "powershell Set-EtwTraceProvider -SessionName EventLog-System -Level 0",
            "powershell Set-EtwTraceProvider -SessionName AcmeTrace -Level 4",
            "powershell \"Stop-EtwTraceSession -Name \u201DEventLog-System\u201D\"",
            "powershell \"Get-EtwTraceSession -Name EventLog-System | Stop-EtwTraceSession\"",
            "powershell \"Set-EtwTraceProvider -AutologgerName EventLog-System -Guid {1} -Level 0\"",
            "powershell \"Stop-Service \u201DWinDefend\u201D\"",
            "powershell \"Stop-Service \u2018Windows Defender Firewall\u2019 -Force\"",
            "powershell \"Stop-Service \u201CWindows Defender Firewall\u201D -Force\"",
            "powershell Stop-Service \"WinDefend\u201D -Force",
            "powershell Stop-Service -DisplayName 'Security Center'",
            "powershell Set-Service -Description x -Name WinDefend -StartupType Disabled",
            Quote("sc stop WinDefend", levels: 7),
            "wevtutil cl Security",
            "wevtutil.exe clear-log \"Windows PowerShell\"",
            "wevtutil sl Microsoft-Windows-Sysmon/Operational /e:false",
            "wevtutil sl Security /ms:1048576 /e:true",
            "wevtutil sl Microsoft-Windows-PrintService/Operational /e:true",
            "wevtutil /r:localhost cl AcmeApp/Operational",
            "wevtutil cl AcmeApp/Operational",
            "for /F \"tokens=*\" %1 in ('wevtutil.exe el') DO wevtutil.exe cl \"%1\"",
            "fltmc unload WdFilter",
            "fltMC.exe unload SysmonDrv",
            "fltmc unload AcmeFilter",
            "fltmc detach AcmeFilter C:",
            "fltmc.exe" + string.Concat(Enumerable.Repeat(" -x", 80)) + " unload WdFilter",
        ];
        string[] ordinary =
        [
            "sc query WinDefend",
            "sc stop AcmeUpdater",
            "\"C:\\Windows\\System32\\sc.exe\" config AcmeUpdater start= demand",
            "sc delete \"Acme Sync Service\"",
            "cmd /c \"net stop AcmeUpdater & sc delete AcmeUpdater\"",
            "net stop AcmeUpdater /y",
            "net start WinDefend",
            "net use Z: \\\\files\\sense",
            "net user stop WinDefend",
            "net stop hasplms",
            "sc config AcmeUpdater depend= WinDefend",
            "sc config AcmeUpdater binPath= \"C:\\Acme for Windows Defender\\updater.exe\"",
            "powershell Set-Service AcmeUpdater -Description 'Works with Windows Defender'",
            "powershell Set-Service -Name AcmeUpdater -DisplayName:'Security Center'",
            Quote("Get-EtwTraceSession -Name DefenderApiLogger", levels: 7),
            "powershell -Command \"Stop-Service -Name AcmeUpdater -Force\"",
            "powershell \"Get-Service Acme* | Stop-Service\"",
            "powershell \"Stop-Service $serviceName\"",
            "powershell Get-Service WinDefend",
            "logman query -ets",
            "logman create counter AcmeTrace -c" + string.Concat(Enumerable.Repeat(" \"\\Processor(_Total)\\*\"", 80)),
            "wevtutil qe Security /c:5",
            "fltmc instances",
            "git commit -m \"docs: explain that sc stop is not needed\"",
            "notepad \"C:\\notes\\wevtutil cl.txt\"",
        ];
        using var collector = new KernelTelemetryCollector(sessionName: "OwnedSession", enableEtwSession: false);
        collector.SetTelemetryEnabled(true);

        // One process per command, because a process is reported only once.
        string[] all = [.. hostile, .. ordinary];
        const int FirstPid = 930_000;
        for (int i = 0; i < all.Length; i++)
        {
            collector.RegisterTrackedRootProcess(FirstPid + (i * 4), @"C:\Tools\runner.exe", "runner.exe");
            collector.InspectTierACommandLine(
                FirstPid + (i * 4), processStartKey: 0ul, "runner.exe", all[i], DateTimeOffset.UtcNow);
        }

        string[] fired =
        [
            .. (collector.DrainOrGetSince(0).SecuritySignals ?? [])
                .Where(static s => s.SignalCode == "TamperCommandExecuted")
                .OrderBy(static s => s.ProcessId)
                .Select(s => all[(s.ProcessId - FirstPid) / 4]),
        ];
        Assert.Equal(hostile, fired);

        // The program that runs counts, not the first word, which the caller can choose.
        Assert.True(IsTampering(@"C:\Windows\System32\sc.exe", "updater stop WinDefend"));
        Assert.True(IsTampering(@"C:\Windows\System32\sc.exe", "\"\" stop WinDefend"));
        Assert.True(IsTampering(@"C:\Windows\System32\sc.exe", " stop WinDefend"));
        Assert.True(IsTampering(@"C:\Windows\System32\sc.exe", "a;b stop WinDefend"));
        Assert.True(IsTampering(@"C:\Windows\System32\sc.exe", "\"a b\"c stop WinDefend"));
        Assert.False(IsTampering(@"C:\Tools\updater.exe", "updater stop WinDefend"));
        Assert.False(IsTampering(@"C:\Windows\System32\sc.exe", "sc query WinDefend"));

        // The longest command line Windows allows, made of what costs most to look at. None may take long.
        var elapsed = Stopwatch.StartNew();
        foreach (string part in new[] { "spsv z* ", "net stop z* ", "sc stop z ", "$x=", "x=", "'a b' ", "\"a b\" ", "\u201D ", "Stop-Service ${a} ", "*a" })
        {
            string line = string.Concat(Enumerable.Repeat(part, 32_767 / part.Length));
            Assert.False(IsTampering("powershell.exe", line));
            Assert.True(IsTampering("powershell.exe", line + " ; Stop-Service WinDefend"));
        }

        Assert.False(IsTampering(
            "powershell.exe", string.Concat(Enumerable.Range(0, 4_000).Select(static i => $"spsv z{i}* "))));
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(3), $"The command lines took {elapsed.Elapsed}.");

        // Each level has to be taken apart before the next one can be seen.
        static string Quote(string command, int levels)
        {
            for (int level = 0; level < levels; level++)
            {
                command = "cmd /c \"" + command.Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";
            }

            return command;
        }

        static bool IsTampering(string image, string commandLine) => TamperCommandLine.IsTampering(
            image, commandLine, SandvisorConstants.GuestAgentServiceName);
    }

    [Theory]
    [InlineData("OwnParent")]
    [InlineData("Sibling")]
    [InlineData("32BitHandler")]
    [InlineData("AskedForLsassAsWell")]
    [InlineData("WindowsErrorReporting")]
    public void DumpingACrashedProcessOfTheSameProgramIsOnlyRecorded(string handler)
    {
        const int LsassPid = 900_812;
        const int HandlerPid = 900_820;
        const int SiblingPid = 900_824;
        AgentVisitor visitor = CreateAgentVisitor();
        HookedProcessSimulator dumper = visitor.StartHookedChild(
            HandlerPid,
            handler == "WindowsErrorReporting"
                ? Path.Combine(Environment.SystemDirectory, "WerFault.exe")
                : @"C:\Tools\helper.exe",
            isWow64: handler == "32BitHandler");
        _ = visitor.StartHookedChild(SiblingPid);
        int crashedPid = handler == "Sibling" ? SiblingPid : AgentVisitorPid;
        if (handler == "AskedForLsassAsWell")
        {
            // The handle says what is dumped, so an earlier look at every process does not matter.
            visitor.StartProcess(LsassPid, parentPid: 0, Path.Combine(Environment.SystemDirectory, "lsass.exe"));
            dumper.OpenProcess(visitor.Tick(), LsassPid, access: 0x0410u);
        }

        dumper.OpenProcess(visitor.Tick(), crashedPid, access: 0x0410u);
        dumper.WriteMiniDump(visitor.Tick(), crashedPid);
        dumper.WaitUntilRead();

        GuestTelemetryBatch batch = visitor.Collector.DrainOrGetSince(0);
        Assert.DoesNotContain(batch.SecuritySignals ?? [], static s => s.SignalCode == "CredentialDump");
        Assert.Contains(
            batch.ApiEvents ?? [],
            e => e.ApiName == "MiniDumpWriteDump" && e.ProcessId == HandlerPid && e.TargetProcessId == crashedPid);
    }

    [Theory]
    [InlineData("Lsass")]
    [InlineData("LsassClaimedToBeParent")]
    [InlineData("ParentClaimedToBeOther")]
    [InlineData("UnknownHandle")]
    [InlineData("OwnHandleClaimedToBeParent")]
    [InlineData("UnknownProcess")]
    [InlineData("ProtectedProcess")]
    [InlineData("OtherProgram")]
    [InlineData("OtherProgramByFakeErrorReporting")]
    [InlineData("OtherProgramByErrorReportingInDottedFolder")]
    [InlineData("SnapshotByErrorReporting")]
    [InlineData("UnbackedCaller")]
    [InlineData("LostRecord")]
    [InlineData("HooksBypassed")]
    public void DumpsThatMayHoldLsassMemoryAreStillCredentialDumps(string act)
    {
        const int LsassPid = 900_812;
        const int OtherPid = 900_816;
        const int DumperPid = 900_820;
        AgentVisitor visitor = CreateAgentVisitor();
        visitor.StartProcess(LsassPid, parentPid: 0, Path.Combine(Environment.SystemDirectory, "lsass.exe"));
        visitor.StartProcess(OtherPid, parentPid: 0, @"C:\Program Files\Other\other.exe");
        HookedProcessSimulator dumper = visitor.StartHookedChild(
            DumperPid,
            act switch
            {
                "OtherProgramByFakeErrorReporting" => @"C:\Tools\WerFault.exe",
                "OtherProgramByErrorReportingInDottedFolder" => @"C:\Windows.\System32\WerFault.exe",
                "SnapshotByErrorReporting" => Path.Combine(Environment.SystemDirectory, "WerFault.exe"),
                _ => @"C:\Tools\helper.exe",
            });
        if (act == "LostRecord")
        {
            dumper.DropRecord();
        }
        else if (act == "HooksBypassed")
        {
            dumper.Signal(SvSignalCode.UnhookProtectText, visitor.Tick());
        }

        (int handlePid, int claimedPid) = act switch
        {
            "Lsass" => (LsassPid, LsassPid),
            "LsassClaimedToBeParent" => (LsassPid, AgentVisitorPid),
            "ParentClaimedToBeOther" => (AgentVisitorPid, OtherPid),
            "UnknownHandle" or "SnapshotByErrorReporting" => (0, AgentVisitorPid),
            "OwnHandleClaimedToBeParent" => (DumperPid, AgentVisitorPid),
            "UnknownProcess" => (900_996, 900_996),
            "ProtectedProcess" => (Environment.ProcessId, Environment.ProcessId),
            _ when act.StartsWith("OtherProgram", StringComparison.Ordinal) => (OtherPid, OtherPid),
            _ => (AgentVisitorPid, AgentVisitorPid),
        };
        dumper.WriteMiniDump(
            visitor.Tick(),
            handlePid,
            act == "UnbackedCaller" ? SvCallerTrustTier.UnbackedExec : SvCallerTrustTier.App,
            claimedPid);
        dumper.WaitUntilRead();

        Assert.Contains("CredentialDump", visitor.CodesOf(DumperPid));
    }

    [Theory]
    [InlineData(false, 0x0400_0000L)]
    [InlineData(true, 0x0400_0000L)]
    [InlineData(false, -0x0001_0000L)]
    [InlineData(true, 0x7FF0_0000_0000L)]
    public unsafe void EntryPointMovedByTheLoaderMatchesItsFileUnlessItWasPatched(bool is64Bit, long distance)
    {
        // The third address begins before the entry point and the last one ends after the compared 32 bytes.
        int width = is64Bit ? 8 : 4;
        int[] fixups = [4, 16, -(width - 2), 32 - (width / 2)];
        byte[] file = BuildRelocatableProgram(is64Bit, fixups);
        string path = Path.Combine(CreateTempWorkspace("SandvisorEntryPoint"), "program.exe");
        File.WriteAllBytes(path, file);

        byte[] loaded = GC.AllocateArray<byte>(0x4000, pinned: true);
        fixed (byte* image = loaded)
        {
            // The file asks for an address that lies the given distance below the one the program got.
            ulong baseAddress = (ulong)image;
            WriteImageBase(file, is64Bit, unchecked(baseAddress - (ulong)distance));
            File.WriteAllBytes(path, file);
            byte[] header = file[..0x400];
            file.AsSpan(0, 0x400).CopyTo(loaded);
            file.AsSpan(0x400, 0x200).CopyTo(loaded.AsSpan(0x1000));
            foreach (int fixup in fixups)
            {
                Span<byte> address = loaded.AsSpan(EntryPointRva + fixup, width);
                if (is64Bit)
                {
                    BinaryPrimitives.WriteInt64LittleEndian(address, BinaryPrimitives.ReadInt64LittleEndian(address) + distance);
                }
                else
                {
                    BinaryPrimitives.WriteInt32LittleEndian(
                        address, unchecked(BinaryPrimitives.ReadInt32LittleEndian(address) + (int)distance));
                }
            }

            Assert.False(Differs());

            // Neither an instruction nor an address may be changed by anyone else.
            foreach (int patched in (int[])[0, 5, 17, 31])
            {
                loaded[EntryPointRva + patched] ^= 0x40;
                Assert.True(Differs(), $"A patch at offset {patched} was missed.");
                loaded[EntryPointRva + patched] ^= 0x40;
            }

            // Without a usable table nothing is excused, and a hostile one cannot do harm.
            foreach ((int offset, uint value) in ((int, uint)[])
                [(0x604, 0u), (0x604, 7u), (0x604, uint.MaxValue), (0x600, uint.MaxValue - 8u), (0x600, 0x3000u)])
            {
                uint original = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(offset));
                BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset), value);
                File.WriteAllBytes(path, file);
                Assert.True(Differs(), $"A table with 0x{value:X} at 0x{offset:X} was accepted.");
                BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset), original);
            }

            bool Differs() => MemorySnapshotWorker.DoEntryPointBytesDiffer(
                HookNative.CurrentProcessPseudoHandle, baseAddress, path, header);
        }
    }

    [Fact]
    public unsafe void EntryPointAtTheEndOfItsSectionIsNotComparedWithTheNextOne()
    {
        // As in many .NET programs: one six-byte jump, and then another section follows in the file.
        const int JumpBytes = 6;
        const int FirstSectionRawSize = 0x80 + 24 + 224 + 16;
        byte[] file = BuildRelocatableProgram(is64Bit: false, [2]);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(FirstSectionRawSize), EntryPointRva - 0x1000 + JumpBytes);
        string path = Path.Combine(CreateTempWorkspace("SandvisorEntryPoint"), "program.exe");

        byte[] loaded = GC.AllocateArray<byte>(0x4000, pinned: true);
        fixed (byte* image = loaded)
        {
            ulong baseAddress = (ulong)image;
            WriteImageBase(file, is64Bit: false, baseAddress);
            File.WriteAllBytes(path, file);
            file.AsSpan(0x440, JumpBytes).CopyTo(loaded.AsSpan(EntryPointRva));
            Assert.False(MemorySnapshotWorker.DoEntryPointBytesDiffer(
                HookNative.CurrentProcessPseudoHandle, baseAddress, path, file.AsSpan(0, 0x400)));

            loaded[EntryPointRva + 3] ^= 0x40;
            Assert.True(MemorySnapshotWorker.DoEntryPointBytesDiffer(
                HookNative.CurrentProcessPseudoHandle, baseAddress, path, file.AsSpan(0, 0x400)));
        }
    }

    private const int EntryPointRva = 0x1040;

    private static void WriteImageBase(byte[] file, bool is64Bit, ulong imageBase)
    {
        const int OptionalHeader = 0x80 + 24;
        if (is64Bit)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(OptionalHeader + 24), imageBase);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptionalHeader + 28), unchecked((uint)imageBase));
        }
    }

    /// <summary>A program with one page of code and a relocation table for addresses near its entry point.</summary>
    private static byte[] BuildRelocatableProgram(bool is64Bit, int[] fixups)
    {
        const int PeOffset = 0x80;
        const int OptionalHeader = PeOffset + 24;
        int optionalBytes = is64Bit ? 240 : 224;
        byte[] file = new byte[0x800];
        file[0] = (byte)'M';
        file[1] = (byte)'Z';
        U32(0x3C, PeOffset);
        U32(PeOffset, 0x4550u);
        U16(PeOffset + 4, is64Bit ? 0x8664 : 0x014C);
        U16(PeOffset + 6, 2);
        U16(PeOffset + 20, optionalBytes);
        U16(OptionalHeader, is64Bit ? 0x20B : 0x10B);
        U32(OptionalHeader + 16, EntryPointRva);
        U32(OptionalHeader + 56, 0x3000u);
        U32(OptionalHeader + 60, 0x400u);
        int directories = OptionalHeader + (is64Bit ? 112 : 96);
        U32(directories - 4, 16u);
        U32(directories + (5 * 8), 0x2000u);
        uint tableBytes = (uint)(8 + (fixups.Length * 2));
        U32(directories + (5 * 8) + 4, tableBytes);
        Section(OptionalHeader + optionalBytes, rva: 0x1000u, fileOffset: 0x400u);
        Section(OptionalHeader + optionalBytes + 40, rva: 0x2000u, fileOffset: 0x600u);

        // Every byte differs from its neighbours, so an address that is moved by the wrong amount shows.
        for (int i = 0; i < 0x200; i++)
        {
            file[0x400 + i] = (byte)((i * 37) + 11);
        }

        U32(0x600, 0x1000u);
        U32(0x604, tableBytes);
        for (int i = 0; i < fixups.Length; i++)
        {
            U16(0x608 + (i * 2), ((is64Bit ? 10 : 3) << 12) | (EntryPointRva - 0x1000 + fixups[i]));
        }

        return file;

        void U16(int offset, int value) =>
            BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(offset), (ushort)value);

        void U32(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset), value);

        void Section(int offset, uint rva, uint fileOffset)
        {
            U32(offset + 8, 0x1000u);
            U32(offset + 12, rva);
            U32(offset + 16, 0x200u);
            U32(offset + 20, fileOffset);
        }
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(true, null)]
    [InlineData(false, "svchost.exe")] // A program that borrows the name of a system process is hooked like any other.
    public async Task LiveRunningProcessInjectionHooksRunningProcessViaEtwAndFormatsCallerModule(
        bool isWow64,
        string? borrowedName)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hookReleaseDir = LocateHookReleaseDirectory();
        string hookX64Path = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Path = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);
        Assert.True(File.Exists(hookX64Path), $"Missing {hookX64Path}");
        Assert.True(File.Exists(hookX86Path), $"Missing {hookX86Path}");

        string cmdPath = isWow64
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"SysWOW64\cmd.exe")
            : Path.Combine(Environment.SystemDirectory, "cmd.exe");
        Assert.True(File.Exists(cmdPath), $"Missing {cmdPath}");

        string tempRoot = Path.Combine(Path.GetTempPath(), $"sv-live-inject-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        _tempDirectories.Add(tempRoot);
        if (borrowedName is not null)
        {
            string copyPath = Path.Combine(tempRoot, borrowedName);
            File.Copy(cmdPath, copyPath);
            cmdPath = copyPath;
        }

        Process? liveProcess = null;
        try
        {
            using var collector = new KernelTelemetryCollector(enableEtwSession: false);
            using var hookManager = new GuestApiHookManager(
                collector,
                hookStagingDirectory: Path.Combine(tempRoot, "hooks"),
                memoryCaptureDirectory: Path.Combine(tempRoot, "memcaptures"));

            _ = hookManager.StageHookBinary("x64", await File.ReadAllBytesAsync(hookX64Path, ct));
            _ = hookManager.StageHookBinary("x86", await File.ReadAllBytesAsync(hookX86Path, ct));
            hookManager.SetEnabled(true);

            // Launch an ALREADY-RUNNING (not suspended) x64 or x86 WoW64 process and verify
            // TrackedProcessPromoted -> GuestApiHookManager late-attach worker attaches via NtCreateThreadEx.
            liveProcess = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = cmdPath,
                    Arguments = "/Q",
                    UseShellExecute = false,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                },
            };
            Assert.True(liveProcess.Start());

            // Wait until cmd.exe has initialized its Win32/WoW64 loader (PEB64->Ldr & PEB32->Ldr)
            // before exercising StartKey mismatch and late-attach promotion.
            await liveProcess.StandardInput.WriteLineAsync("echo READY_FOR_LIVE_HOOK");
            await liveProcess.StandardInput.FlushAsync(ct);
            string? readyLine = null;
            DateTimeOffset readyDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
            while (DateTimeOffset.UtcNow < readyDeadline)
            {
                string? line = await liveProcess.StandardOutput.ReadLineAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
                if (line is null)
                {
                    break;
                }

                if (line.Contains("READY_FOR_LIVE_HOOK", StringComparison.Ordinal))
                {
                    readyLine = line;
                    break;
                }
            }

            Assert.NotNull(readyLine);

            // Verify PID-reuse protection: a mismatched ProcessStartKey must fail closed cleanly.
            HookInjectionResult reusedSkip = hookManager.TryAttachRunningProcessByPid(
                liveProcess.Id,
                expectedProcessStartKey: 0xDEAD_BEEF_1234_5678ul);
            Assert.Equal(HookInjectionStatus.Skipped, reusedSkip.Status);
            Assert.Equal("ProcessStartKeyMismatch", reusedSkip.Reason);

            collector.PromotePidToTracked(liveProcess.Id, cmdPath, $"{cmdPath} /Q", isTrackedRoot: true);

            long deadline = Stopwatch.GetTimestamp() + (Stopwatch.Frequency * 8L);
            while (hookManager.ActiveSessionCount == 0 && Stopwatch.GetTimestamp() < deadline)
            {
                await Task.Delay(50, ct);
            }

            Assert.Equal(1, hookManager.ActiveSessionCount);

            // Wait for HookInitialized to arrive on the ring, then trigger real Win32/NT activity.
            List<TelemetryApiEvent> observedApis = [];
            long seq = 0;
            bool sawHookInit = false;
            long initDeadline = Stopwatch.GetTimestamp() + (Stopwatch.Frequency * 6L);
            while (!sawHookInit && Stopwatch.GetTimestamp() < initDeadline)
            {
                GuestTelemetryBatch b = collector.DrainOrGetSince(seq);
                seq = b.LastSequence;
                if (b.ApiEvents is { Count: > 0 })
                {
                    observedApis.AddRange(b.ApiEvents);
                    if (observedApis.Any(e => e.ProcessId == liveProcess.Id && e.ApiName == "HookInitialized"))
                    {
                        sawHookInit = true;
                        break;
                    }
                }

                await Task.Delay(50, ct);
            }

            Assert.True(sawHookInit, $"[Wow64={isWow64}] Expected HookInitialized from live NtCreateThreadEx injection.");

            string probeFile = Path.Combine(tempRoot, $"live_probe_{(isWow64 ? "x86" : "x64")}.txt");
            await liveProcess.StandardInput.WriteLineAsync($"echo live_hook_ok > \"{probeFile}\"");
            await liveProcess.StandardInput.WriteLineAsync("exit 0");
            await liveProcess.StandardInput.FlushAsync(ct);

            await liveProcess.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(10), ct);
            Assert.Equal(0, liveProcess.ExitCode);
            Assert.True(File.Exists(probeFile), "Live hooked process should execute commands normally.");

            // Drain tail events after clean exit.
            long drainDeadline = Stopwatch.GetTimestamp() + (Stopwatch.Frequency * 3L);
            while (Stopwatch.GetTimestamp() < drainDeadline)
            {
                GuestTelemetryBatch b = collector.DrainOrGetSince(seq);
                seq = b.LastSequence;
                if (b.ApiEvents is { Count: > 0 })
                {
                    observedApis.AddRange(b.ApiEvents);
                }

                if (observedApis.Any(e =>
                        e.ProcessId == liveProcess.Id
                        && e.ApiName != "HookInitialized"
                        && e.CallerModule is not null
                        && !e.CallerModule.StartsWith("RVA+0x", StringComparison.Ordinal)
                        && e.CallerModule.Contains("+0x", StringComparison.Ordinal)))
                {
                    break;
                }

                await Task.Delay(50, ct);
            }

            Assert.False(hookManager.IsCircuitBreakerTripped);
            Assert.Contains(
                observedApis,
                e => e.ProcessId == liveProcess.Id
                    && e.ApiName != "HookInitialized");
            Assert.Contains(
                observedApis,
                e => e.ProcessId == liveProcess.Id
                    && e.CallerModule is not null
                    && !e.CallerModule.StartsWith("RVA+0x", StringComparison.Ordinal)
                    && e.CallerModule.Contains("+0x", StringComparison.Ordinal));
        }
        finally
        {
            if (liveProcess is not null)
            {
                try
                {
                    if (!liveProcess.HasExited)
                    {
                        liveProcess.Kill(entireProcessTree: true);
                    }
                }
                catch (InvalidOperationException)
                {
                }

                liveProcess.Dispose();
            }
        }
    }

    [Fact]
    public void AssociatedOpenCommandTemplateExpansionHandlesEdgeSublimeNotepadAndRejectsUnsafePlaceholders()
    {
        // 1. Edge / Chrome --single-argument %1 must keep the trailing file path unquoted.
        Assert.True(GuestProcessStarter.TryBuildCommandArgumentsFromAssocTemplate(
            @"""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"" --single-argument %1",
            @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            @"C:\Users\Sandbox\Desktop\Q4 Report.pdf",
            extraArguments: null,
            out string edgeArgs));
        Assert.Equal(@"--single-argument C:\Users\Sandbox\Desktop\Q4 Report.pdf", edgeArgs);

        // 2. Unquoted executable with spaces (e.g. Sublime Text registry command).
        Assert.True(GuestProcessStarter.TryBuildCommandArgumentsFromAssocTemplate(
            @"C:\Program Files\Sublime Text\sublime_text.exe ""%1""",
            @"C:\Program Files\Sublime Text\sublime_text.exe",
            @"C:\Users\Sandbox\Desktop\notes 1.txt",
            extraArguments: null,
            out string sublimeArgs));
        Assert.Equal(@"""C:\Users\Sandbox\Desktop\notes 1.txt""", sublimeArgs);

        // 3. Classic Notepad unquoted %1 quotes paths with spaces and preserves literal '%' in filenames.
        Assert.True(GuestProcessStarter.TryBuildCommandArgumentsFromAssocTemplate(
            @"%SystemRoot%\system32\NOTEPAD.EXE %1",
            Path.Combine(Environment.SystemDirectory, "notepad.exe"),
            @"C:\Users\Sandbox\Desktop\100%SystemRoot%_report.txt",
            extraArguments: null,
            out string notepadArgs));
        Assert.Equal(@"""C:\Users\Sandbox\Desktop\100%SystemRoot%_report.txt""", notepadArgs);

        // 4. Unsupported shell placeholders (%u, %I) bail out cleanly so ShellExecuteExW + live injection handles them.
        Assert.False(GuestProcessStarter.TryBuildCommandArgumentsFromAssocTemplate(
            @"""C:\Program Files\Microsoft Office\Root\Office16\WINWORD.EXE"" /n ""%1"" /o ""%u""",
            @"C:\Program Files\Microsoft Office\Root\Office16\WINWORD.EXE",
            @"C:\Users\Sandbox\Desktop\doc.docx",
            extraArguments: null,
            out _));
        Assert.False(GuestProcessStarter.TryBuildCommandArgumentsFromAssocTemplate(
            @"""C:\Windows\System32\rundll32.exe"" shimgvw.dll,ImageView_Fullscreen %I",
            @"C:\Windows\System32\rundll32.exe",
            @"C:\Users\Sandbox\Desktop\pic.png",
            extraArguments: null,
            out _));

        // 5. Live Windows association query sanity: if a classic .exe open command is resolved, file must exist.
        if (GuestSystemNative.TryResolveAssociatedOpenCommand(".pdf", out string resolvedExe, out string resolvedTemplate))
        {
            Assert.True(File.Exists(resolvedExe), $"Resolved .pdf handler does not exist: {resolvedExe}");
            Assert.False(string.IsNullOrWhiteSpace(resolvedTemplate));
        }
    }

    [Fact]
    public void NetworkNoiseFilterAndTelemetryDatabasePromotionDropMulticastNoiseAndDeduplicateProcesses()
    {
        DateTimeOffset t0 = DateTimeOffset.UtcNow;
        const string Subnet = "172.31.80.0/20";

        // 1. OS multicast, broadcast, loopback, link-local, and discovery ports are dropped.
        TelemetryNetworkEvent[] noiseEvents =
        [
            new(1, t0, "UDP", "224.0.0.251", null, 5353, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(2, t0, "UDP", "224.0.0.252", null, 5355, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(3, t0, "UDP", "239.255.255.250", null, 1900, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(4, t0, "UDP", "172.31.95.255", null, 137, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(5, t0, "UDP", "255.255.255.255", null, 68, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(6, t0, "UDP", "ff02::fb", null, 5353, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(7, t0, "TCP", "127.0.0.1", null, 8080, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(8, t0, "TCP", "169.254.10.20", null, 80, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(9, t0, "IGMP", "224.0.0.22", null, 0, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
        ];

        foreach (TelemetryNetworkEvent ev in noiseEvents)
        {
            Assert.True(
                SandboxRuntimeCoordinator.IsOsDiscoveryOrBroadcastNoiseNetworkEvent(ev, Subnet),
                $"Expected OS discovery/broadcast noise for {ev.Protocol} {ev.RemoteEndpoint}:{ev.RemotePort}");
        }

        // Genuine LAN/host blocked connections, unicast port probes on discovery/NTP ports,
        // and external traffic must NOT be filtered as multicast/broadcast discovery noise.
        TelemetryNetworkEvent[] realEvents =
        [
            new(10, t0, "TCP", "192.168.1.10", null, 445, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(11, t0, "TCP", "10.0.0.5", null, 3389, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(12, t0, "TCP", "93.184.216.34", "example.com", 443, "app.exe", 1234, IsBlocked: false, Source: TelemetrySource.HostNetwork),
            new(13, t0, "TCP", "192.168.1.50", null, 137, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(14, t0, "UDP", "192.168.1.1", null, 1900, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(15, t0, "TCP", "93.184.216.34", null, 123, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
            new(16, t0, "UDP", "10.0.0.5", null, 5353, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork),
        ];

        foreach (TelemetryNetworkEvent ev in realEvents)
        {
            Assert.False(
                SandboxRuntimeCoordinator.IsOsDiscoveryOrBroadcastNoiseNetworkEvent(ev, Subnet),
                $"Did not expect discovery filter on {ev.Protocol} {ev.RemoteEndpoint}:{ev.RemotePort}");
        }

        // 2. OS background PKI/connectivity domains and non-blocked UDP NTP are classified as OS noise;
        //    app domains and blocked/TCP port 123 probes are preserved.
        Assert.True(SandboxRuntimeCoordinator.IsOsNoiseNetworkEvent(
            new(17, t0, "TCP", "93.184.220.29", "ocsp.digicert.com", 80, null, 0, Source: TelemetrySource.HostNetwork)));
        Assert.True(SandboxRuntimeCoordinator.IsOsNoiseNetworkEvent(
            new(18, t0, "TCP", "20.190.151.68", "licensing.mp.microsoft.com", 443, null, 0, Source: TelemetrySource.HostNetwork)));
        Assert.True(SandboxRuntimeCoordinator.IsOsNoiseNetworkEvent(
            new(19, t0, "TCP", "13.107.4.52", "ipv6.msftconnecttest.com", 80, null, 0, Source: TelemetrySource.HostNetwork)));
        Assert.True(SandboxRuntimeCoordinator.IsOsNoiseNetworkEvent(
            new(20, t0, "UDP", "162.159.200.1", "time.windows.com", 123, null, 0, IsBlocked: false, Source: TelemetrySource.HostNetwork)));
        Assert.False(SandboxRuntimeCoordinator.IsOsNoiseNetworkEvent(
            new(21, t0, "UDP", "192.168.1.5", null, 123, null, 0, IsBlocked: true, Source: TelemetrySource.HostNetwork)));
        Assert.False(SandboxRuntimeCoordinator.IsOsNoiseNetworkEvent(
            new(22, t0, "TCP", "93.184.216.34", null, 123, null, 0, IsBlocked: false, Source: TelemetrySource.HostNetwork)));
        Assert.False(SandboxRuntimeCoordinator.IsOsNoiseNetworkEvent(
            new(23, t0, "TCP", "93.184.216.34", "api.example.com", 443, null, 0, Source: TelemetrySource.HostNetwork)));

        // 3. Provisional p:<pid>:<ticks> process row promotes cleanly to canonical k:<startKey> with 0 duplicates,
        //    and health metric NetObs counter parses accurately for zero-trust mismatch auditing.
        string tempDir = Path.Combine(Path.GetTempPath(), $"sv-db-promote-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        _tempDirectories.Add(tempDir);
        string dbPath = Path.Combine(tempDir, "telemetry.db");
        _tempDbPaths.Add(dbPath);

        using var db = new SandboxTelemetryDatabase("sb-dedup", "Dedup Test", dbPath, NullLogger.Instance);
        db.MergeGuestBatch(
            "Dedup Test",
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes: [new(4800, 1200, "magpie.exe", @"C:\magpie.exe", "magpie.exe", t0, IsAlive: true, ProcessStartKey: 0ul)],
                Files: [],
                Registry: [],
                Network: [],
                HealthMetrics:
                [
                    new(t0, "SysDiagTrace", 0, 0, 0, 0, false, "Active=True, Buffers=64, NetObs=17"),
                ]));

        db.MergeGuestBatch(
            "Dedup Test",
            new GuestTelemetryBatch(
                LastSequence: 2,
                Processes: [new(4800, 1200, "magpie.exe", @"C:\magpie.exe", "magpie.exe", t0.AddMilliseconds(50), IsAlive: true, ProcessStartKey: 844424930132050ul)],
                Files: [],
                Registry: [],
                Network: [],
                HealthMetrics:
                [
                    new(t0.AddSeconds(2), "SysDiagTrace", 0, 0, 0, 0, false, "Active=True, Buffers=64, NetObs=42"),
                ]));

        TelemetryPageResponse procPage = db.QueryPage(new TelemetryPageQueryRequest("sb-dedup", TelemetryPageTab.ProcessTree));
        TelemetryProcessRecord singleProc = Assert.Single(procPage.Processes!);
        Assert.Equal(4800, singleProc.ProcessId);
        Assert.Equal(844424930132050ul, singleProc.ProcessStartKey);
        Assert.Equal(42L, db.GetLatestGuestKernelNetworkObservedCount());

        // Host-monotonic BaselineHealthMetricId ignores boot-1 health metrics AND remains immune to
        // lagging guest clocks (e.g., Warm Standby resume before Hyper-V time-sync steps forward).
        long boot2BaselineId = db.GetMaxHealthMetricId();
        Assert.True(boot2BaselineId > 0L);
        Assert.Equal(0L, db.GetLatestGuestKernelNetworkObservedCount(afterHealthMetricId: boot2BaselineId));
        db.MergeGuestBatch(
            "Dedup Test",
            new GuestTelemetryBatch(
                LastSequence: 2,
                Processes: [],
                Files: [],
                Registry: [],
                Network: [],
                HealthMetrics:
                [
                    new(t0.AddMinutes(-5), "SysDiagTrace", 0, 0, 0, 0, false, "Active=True, Buffers=64, NetObs=9"),
                ]));
        Assert.Equal(9L, db.GetLatestGuestKernelNetworkObservedCount(afterHealthMetricId: boot2BaselineId));

        // 4. PID reuse after canonical process exit must NOT overwrite the exited row,
        //    AND even if a prior process missed ProcessStop (is_alive = 1), a reused PID with a
        //    different image_name stays separate; meanwhile case-insensitive fast-exit promotion
        //    merges cleanly without losing provisional command_line/image_path metadata.
        db.MergeGuestBatch(
            "Dedup Test",
            new GuestTelemetryBatch(
                LastSequence: 3,
                Processes: [new(4800, 1200, "magpie.exe", @"C:\magpie.exe", "magpie.exe", t0.AddMilliseconds(50), ExitedAtUtc: t0.AddSeconds(12), ExitCode: 0, IsAlive: false, ProcessStartKey: 844424930132050ul)],
                Files: [],
                Registry: [],
                Network: []));

        db.MergeGuestBatch(
            "Dedup Test",
            new GuestTelemetryBatch(
                LastSequence: 4,
                Processes:
                [
                    new(4800, 1200, "reused.exe", @"C:\reused.exe", "reused.exe", t0.AddSeconds(20), IsAlive: true, ProcessStartKey: 0ul),
                    // Fast-exited provisional row with uppercase image name + richer command line
                    new(5200, 1200, "CMD.EXE", @"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami", t0.AddSeconds(25), ExitedAtUtc: t0.AddSeconds(26), ExitCode: 0, IsAlive: false, IsTrackedRoot: true, ProcessStartKey: 0ul),
                ],
                Files: [],
                Registry: [],
                Network: []));

        db.MergeGuestBatch(
            "Dedup Test",
            new GuestTelemetryBatch(
                LastSequence: 5,
                Processes:
                [
                    new(4800, 1200, "reused.exe", @"C:\reused.exe", "reused.exe", t0.AddSeconds(20), IsAlive: true, ProcessStartKey: 844424930199999ul),
                    // Different image on still-alive PID 4800 (missed stop) must NOT overwrite reused.exe
                    new(4800, 1200, "other.exe", @"C:\other.exe", "other.exe", t0.AddSeconds(30), IsAlive: true, ProcessStartKey: 0ul),
                    // Placeholder pid-4800 arriving after real image name must NOT overwrite reused.exe
                    new(4800, 1200, "pid-4800", null, null, t0.AddSeconds(20), IsAlive: true, ProcessStartKey: 0ul),
                    // Lowercase canonical row arriving for fast-exited CMD.EXE -> must promote & preserve metadata
                    new(5200, 1200, "cmd.exe", null, null, t0.AddSeconds(25), ExitedAtUtc: t0.AddSeconds(26), ExitCode: 0, IsAlive: false, IsTrackedRoot: false, ProcessStartKey: 844424930255555ul),
                ],
                Files: [],
                Registry: [],
                Network: []));

        TelemetryPageResponse reusedPage = db.QueryPage(new TelemetryPageQueryRequest("sb-dedup", TelemetryPageTab.ProcessTree));
        Assert.Equal(4, reusedPage.Processes!.Count);
        Assert.Contains(reusedPage.Processes, p => p.ProcessStartKey == 844424930132050ul && p.ImageName == "magpie.exe" && !p.IsAlive);
        Assert.Contains(reusedPage.Processes, p => p.ProcessStartKey == 844424930199999ul && p.ImageName == "reused.exe" && p.IsAlive);
        Assert.Contains(reusedPage.Processes, p => p.ProcessStartKey == 0ul && p.ImageName == "other.exe" && p.IsAlive);
        TelemetryProcessRecord promotedCmd = Assert.Single(reusedPage.Processes, p => p.ProcessId == 5200);
        Assert.Equal(844424930255555ul, promotedCmd.ProcessStartKey);
        Assert.True(promotedCmd.IsTrackedRoot);
        Assert.Equal("cmd.exe /c whoami", promotedCmd.CommandLine);
    }

    [Fact]
    public void WarmStandbyResetAndOfflineForensicFiltersSuppressOsHousekeepingWhilePreservingRealTampering()
    {
        DateTimeOffset t0 = DateTimeOffset.UtcNow;

        // 1. Warm Standby reset clears pre-claim buffered signals and API events cleanly.
        using (var collector = new KernelTelemetryCollector(enableEtwSession: false))
        {
            collector.RecordSecuritySignal(
                new TelemetrySecuritySignal(
                    Sequence: 0,
                    TimestampUtc: t0,
                    SignalCode: "AgentProcessHandleProbed",
                    Category: "AgentTamper",
                    Severity: TelemetrySignalSeverity.High,
                    TrustLevel: TelemetryTrustLevel.GuestReported,
                    Score: 85,
                    Summary: "Pre-claim standby signal",
                    Detail: "Caller=ShellAppRuntime.exe",
                    ProcessName: "ShellAppRuntime.exe",
                    ProcessId: 999,
                    ProcessStartKey: 0ul,
                    Source: TelemetrySource.LiveKernel),
                isUrgent: false);

            collector.ResetBufferedTelemetryForNewSession();

            GuestTelemetryBatch postReset = collector.DrainOrGetSince(0);
            Assert.Empty(postReset.SecuritySignals ?? []);
            Assert.Empty(postReset.ApiEvents ?? []);
        }

        // 2. OfflineRegistryHiveDiffer ignores unmodified Windows per-user session service instances
        //    (e.g. AarSvc_4f99a matching baseline AarSvc template) while still flagging tampered
        //    ImagePath or rogue _4f99a services lacking a baseline SERVICE_USER_SERVICE template.
        static void PutVal(
            Dictionary<string, OfflineRegistryHiveDiffer.SnapshotValueRecord> map,
            string keyPath,
            string valueName,
            string preview)
        {
            map[string.Concat(keyPath, "\0", valueName)] = new OfflineRegistryHiveDiffer.SnapshotValueRecord(
                HiveName: "SYSTEM",
                KeyPath: keyPath,
                ValueName: valueName,
                ValuePreview: preview,
                IsPersistence: true,
                IsAgentServiceKey: false);
        }

        var baselineValues = new Dictionary<string, OfflineRegistryHiveDiffer.SnapshotValueRecord>(StringComparer.OrdinalIgnoreCase);
        const string AarTemplate = @"HKLM\SYSTEM\ControlSet001\Services\AarSvc";
        PutVal(baselineValues, AarTemplate, "Type", "0x00000060");
        PutVal(baselineValues, AarTemplate, "ImagePath", @"%SystemRoot%\system32\svchost.exe -k AarSvcGroup -p");
        PutVal(baselineValues, AarTemplate + @"\Parameters", "ServiceDll", @"%SystemRoot%\System32\AarSvc.dll");

        var activeValues = new Dictionary<string, OfflineRegistryHiveDiffer.SnapshotValueRecord>(baselineValues, StringComparer.OrdinalIgnoreCase);
        // Benign unmodified per-user instance created on interactive logon -> MUST be skipped.
        const string AarInstance = @"HKLM\SYSTEM\ControlSet001\Services\AarSvc_4f99a";
        PutVal(activeValues, AarInstance, "Type", "0x000000E0");
        PutVal(activeValues, AarInstance, "ImagePath", @"%SystemRoot%\system32\svchost.exe -k AarSvcGroup -p");
        PutVal(activeValues, AarInstance + @"\Parameters", "ServiceDll", @"%SystemRoot%\System32\AarSvc.dll");

        // Tampered per-user instance with hijacked ImagePath -> MUST be reported.
        const string TamperedInstance = @"HKLM\SYSTEM\ControlSet001\Services\AarSvc_9a12b";
        PutVal(activeValues, TamperedInstance, "Type", "0x000000E0");
        PutVal(activeValues, TamperedInstance, "ImagePath", @"C:\Users\Sandbox\evil.exe");

        // Tampered per-user instance with injected FailureCommand persistence -> MUST be reported.
        const string FailureCmdInstance = @"HKLM\SYSTEM\ControlSet001\Services\AarSvc_7c33d";
        PutVal(activeValues, FailureCmdInstance, "Type", "0x000000E0");
        PutVal(activeValues, FailureCmdInstance, "ImagePath", @"%SystemRoot%\system32\svchost.exe -k AarSvcGroup -p");
        PutVal(activeValues, FailureCmdInstance, "FailureCommand", @"C:\Users\Sandbox\recovery_backdoor.exe");

        // Tampered per-user instance with altered Type bits (0xE1 != 0x60|0x80) -> MUST be reported.
        const string BadTypeInstance = @"HKLM\SYSTEM\ControlSet001\Services\AarSvc_8d44e";
        PutVal(activeValues, BadTypeInstance, "Type", "0x000000E1");
        PutVal(activeValues, BadTypeInstance, "ImagePath", @"%SystemRoot%\system32\svchost.exe -k AarSvcGroup -p");

        // Rogue service mimicking LUID suffix with no baseline template -> MUST be reported.
        const string RogueService = @"HKLM\SYSTEM\ControlSet001\Services\EvilSvc_4f99a";
        PutVal(activeValues, RogueService, "Type", "0x000000E0");
        PutVal(activeValues, RogueService, "ImagePath", @"C:\Users\Sandbox\backdoor.exe");

        OfflineRegistryDiffResult diff = OfflineRegistryHiveDiffer.DiffSnapshots(
            new OfflineRegistryHiveDiffer.VolumeRegistrySnapshot(baselineValues, [AarTemplate], 0),
            new OfflineRegistryHiveDiffer.VolumeRegistrySnapshot(
                activeValues,
                [AarTemplate, AarInstance, TamperedInstance, FailureCmdInstance, BadTypeInstance, RogueService],
                0));

        Assert.DoesNotContain(diff.Entries, e => e.KeyPath.StartsWith(AarInstance, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(diff.Entries, e => e.KeyPath.StartsWith(TamperedInstance, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(diff.Entries, e => e.KeyPath.StartsWith(FailureCmdInstance, StringComparison.OrdinalIgnoreCase) && e.ValueName == "FailureCommand");
        Assert.Contains(diff.Entries, e => e.KeyPath.StartsWith(BadTypeInstance, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(diff.Entries, e => e.KeyPath.StartsWith(RogueService, StringComparison.OrdinalIgnoreCase));

        // 3. Offline high-signal artifact filter drops Windows OS housekeeping files while keeping real drops,
        //    and VhdxOfflineDiffer does not blindly prune malware dropped directly under AppData\Local\Microsoft\Windows\.
        Assert.False(SandboxRuntimeCoordinator.IsHighSignalOfflineArtifactPath(@"Windows\Tasks\SA.DAT"));
        Assert.False(SandboxRuntimeCoordinator.IsHighSignalOfflineArtifactPath(@"Users\Sandbox\AppData\Local\Microsoft\Windows\Caches\settings.db"));
        Assert.True(SandboxRuntimeCoordinator.IsHighSignalOfflineArtifactPath(@"Users\Sandbox\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\persist.lnk"));
        Assert.True(SandboxRuntimeCoordinator.IsHighSignalOfflineArtifactPath(@"Windows\System32\Tasks\BackdoorTask"));
        Assert.True(SandboxRuntimeCoordinator.IsHighSignalOfflineArtifactPath(@"Users\Sandbox\Downloads\dropped_payload.exe"));
        Assert.True(SandboxRuntimeCoordinator.IsHighSignalOfflineArtifactPath(@"Windows\System32\drivers\rootkit.sys"));

        string diffRoot = Path.Combine(Path.GetTempPath(), $"sv-vhdx-diff-{Guid.NewGuid():N}");
        string templateRoot = Path.Combine(diffRoot, "template");
        string activeRoot = Path.Combine(diffRoot, "active");
        Directory.CreateDirectory(templateRoot);
        string activeWinDir = Path.Combine(activeRoot, @"Users\Sandbox\AppData\Local\Microsoft\Windows");
        string activeCacheDir = Path.Combine(activeWinDir, "WebCache");
        Directory.CreateDirectory(activeCacheDir);
        _tempDirectories.Add(diffRoot);

        string droppedExe = Path.Combine(activeWinDir, "update.exe");
        string noisyCache = Path.Combine(activeCacheDir, "WebCacheV01.dat");
        File.WriteAllText(droppedExe, "MZ-test-drop");
        File.WriteAllText(noisyCache, "cache-noise");

        OfflineDiffResult dirDiff = VhdxOfflineDiffer.DiffDirectories(
            templateRootDir: templateRoot,
            activeRootDir: activeRoot,
            createdAfterUtc: t0.AddMinutes(-5),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Contains(dirDiff.Files, f => f.Path.EndsWith(@"\AppData\Local\Microsoft\Windows\update.exe", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(dirDiff.Files, f => f.Path.Contains(@"\WebCache\", StringComparison.OrdinalIgnoreCase));
    }

    private static (string ExportName, uint NumberOfFunctions, uint NumberOfNames, uint CheckSum, int CheckSumOffset, bool IsPe32Plus)
        InspectPeExportAndHeader(byte[] peBytes)
    {
        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(peBytes.AsSpan(0x3C, 4));
        int coffOffset = peOffset + 4;
        ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.AsSpan(coffOffset + 2, 2));
        ushort optSize = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.AsSpan(coffOffset + 16, 2));
        int optOffset = coffOffset + 20;
        ushort optMagic = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.AsSpan(optOffset, 2));
        bool isPe32Plus = optMagic == 0x020B;
        int checkSumOffset = optOffset + 64;
        uint checkSum = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(checkSumOffset, 4));
        int dataDirOffset = optOffset + (isPe32Plus ? 112 : 96);
        uint exportRva = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(dataDirOffset, 4));
        int sectionTableOffset = optOffset + optSize;

        int RvaToOffset(uint rva)
        {
            for (int i = 0; i < numSections; i++)
            {
                int sec = sectionTableOffset + (i * 40);
                uint va = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(sec + 12, 4));
                uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(sec + 16, 4));
                uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(sec + 20, 4));
                if (rva >= va && rva < va + rawSize)
                {
                    return checked((int)(rawPtr + (rva - va)));
                }
            }

            throw new InvalidDataException($"RVA 0x{rva:X} not found in PE sections.");
        }

        int expOff = RvaToOffset(exportRva);
        uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(expOff + 12, 4));
        uint numFuncs = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(expOff + 20, 4));
        uint numNames = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(expOff + 24, 4));
        int nameOff = RvaToOffset(nameRva);
        int nulIdx = Array.IndexOf(peBytes, (byte)0, nameOff);
        string exportName = Encoding.ASCII.GetString(peBytes, nameOff, nulIdx - nameOff);
        return (exportName, numFuncs, numNames, checkSum, checkSumOffset, isPe32Plus);
    }

    private static byte[] AppendSyntheticAuthenticodeTable(byte[] rawPe, bool isPe32Plus)
    {
        const int FakeCertSize = 64;
        byte[] signed = new byte[rawPe.Length + FakeCertSize];
        Buffer.BlockCopy(rawPe, 0, signed, 0, rawPe.Length);

        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(signed.AsSpan(0x3C, 4));
        int optOffset = peOffset + 24;
        int secDirOffset = optOffset + (isPe32Plus ? 112 : 96) + (4 * 8);
        BinaryPrimitives.WriteUInt32LittleEndian(signed.AsSpan(secDirOffset, 4), (uint)rawPe.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(signed.AsSpan(secDirOffset + 4, 4), FakeCertSize);
        BinaryPrimitives.WriteUInt32LittleEndian(signed.AsSpan(rawPe.Length, 4), FakeCertSize);
        BinaryPrimitives.WriteUInt16LittleEndian(signed.AsSpan(rawPe.Length + 4, 2), 0x0200);
        BinaryPrimitives.WriteUInt16LittleEndian(signed.AsSpan(rawPe.Length + 6, 2), 0x0002);
        RecomputePeCheckSumInPlace(signed, optOffset + 64);
        return signed;
    }

    private static byte[] BuildWithModifiedSecurityDirectory(
        byte[] rawPe,
        bool isPe32Plus,
        uint securityDirOffsetValue,
        uint securityDirSizeValue)
    {
        byte[] copy = (byte[])rawPe.Clone();
        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(copy.AsSpan(0x3C, 4));
        int optOffset = peOffset + 24;
        int secDirOffset = optOffset + (isPe32Plus ? 112 : 96) + (4 * 8);
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(secDirOffset, 4), securityDirOffsetValue);
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(secDirOffset + 4, 4), securityDirSizeValue);
        RecomputePeCheckSumInPlace(copy, optOffset + 64);
        return copy;
    }

    private static void RecomputePeCheckSumInPlace(byte[] peBytes, int checkSumOffset)
    {
        peBytes.AsSpan(checkSumOffset, sizeof(uint)).Clear();
        uint newCheckSum = PeAuthenticodeStripper.ComputePeCheckSum(peBytes, checkSumOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(peBytes.AsSpan(checkSumOffset, sizeof(uint)), newCheckSum);
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunHookProbeExeAsync(
        string exePath,
        string arguments,
        string workingDirectory,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = arguments,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start probe process '{exePath}'.");
        try
        {
            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);
            string stdout = await stdoutTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
            string stderr = await stderrTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
            return (proc.ExitCode, stdout, stderr);
        }
        finally
        {
            if (!proc.HasExited)
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task SignedHookDllsRefuseLoadAndInitUntilAuthenticodeStrippedForX64AndX86()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hookReleaseDir = LocateHookReleaseDirectory();

        string hookX64Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);
        string targetX64Src = Path.Combine(hookReleaseDir, "sv_poc_target_x64.exe");
        string targetX86Src = Path.Combine(hookReleaseDir, "sv_poc_target_x86.exe");

        Assert.True(File.Exists(hookX64Src), $"Missing {hookX64Src}");
        Assert.True(File.Exists(hookX86Src), $"Missing {hookX86Src}");
        Assert.True(File.Exists(targetX64Src), $"Missing {targetX64Src}");
        Assert.True(File.Exists(targetX86Src), $"Missing {targetX86Src}");

        string workspace = CreateTempWorkspace("SandvisorSignedHookSelfRefusal");
        string workDir = Path.Combine(workspace, "work");
        Directory.CreateDirectory(workDir);

        string targetX64Path = CopyInto(targetX64Src, workDir);
        string targetX86Path = CopyInto(targetX86Src, workDir);

        (string Arch, bool IsPe32Plus, string HookSrc, string TargetExe)[] matrix =
        [
            ("x64", true, hookX64Src, targetX64Path),
            ("x86", false, hookX86Src, targetX86Path),
        ];

        foreach ((string arch, bool isPe32Plus, string hookSrc, string targetExe) in matrix)
        {
            byte[] unsignedBytes = await File.ReadAllBytesAsync(hookSrc, ct);
            byte[] signedBytes = AppendSyntheticAuthenticodeTable(unsignedBytes, isPe32Plus);
            byte[] halfAddrOnlyBytes = BuildWithModifiedSecurityDirectory(
                unsignedBytes,
                isPe32Plus,
                securityDirOffsetValue: (uint)unsignedBytes.Length,
                securityDirSizeValue: 0u);
            byte[] halfSizeOnlyBytes = BuildWithModifiedSecurityDirectory(
                unsignedBytes,
                isPe32Plus,
                securityDirOffsetValue: 0u,
                securityDirSizeValue: 64u);

            string signedPath = Path.Combine(workDir, $"signed_hook_{arch}.dll");
            string halfAddrPath = Path.Combine(workDir, $"half_addr_hook_{arch}.dll");
            string halfSizePath = Path.Combine(workDir, $"half_size_hook_{arch}.dll");
            string unsignedPath = Path.Combine(workDir, $"unsigned_hook_{arch}.dll");
            await File.WriteAllBytesAsync(signedPath, signedBytes, ct);
            await File.WriteAllBytesAsync(halfAddrPath, halfAddrOnlyBytes, ct);
            await File.WriteAllBytesAsync(halfSizePath, halfSizeOnlyBytes, ct);
            await File.WriteAllBytesAsync(unsignedPath, unsignedBytes, ct);

            // 1. Signed DLL must fail DLL_PROCESS_ATTACH with exact ERROR_DLL_INIT_FAILED (1114)
            //    and be unmapped immediately by the OS loader.
            (int signedLoadExit, string signedLoadOut, string signedLoadErr) =
                await RunHookProbeExeAsync(targetExe, $"--load-probe \"{signedPath}\"", workDir, ct);
            Assert.Equal(1, signedLoadExit);
            Assert.Contains(
                "LOAD_PROBE status=FAILED err=1114 still_mapped=0",
                signedLoadOut,
                StringComparison.Ordinal);
            Assert.True(string.IsNullOrWhiteSpace(signedLoadErr), $"[{arch}] Unexpected stderr: {signedLoadErr}");

            // 2. Half-populated DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY] must also fail closed.
            foreach ((string label, string candidatePath) in new[]
            {
                ("va-only", halfAddrPath),
                ("size-only", halfSizePath),
            })
            {
                (int halfExit, string halfOut, _) =
                    await RunHookProbeExeAsync(targetExe, $"--load-probe \"{candidatePath}\"", workDir, ct);
                Assert.Equal(1, halfExit);
                Assert.Contains(
                    "LOAD_PROBE status=FAILED err=1114 still_mapped=0",
                    halfOut,
                    StringComparison.Ordinal);
                Assert.True(
                    halfOut.Contains("still_mapped=0", StringComparison.Ordinal),
                    $"[{arch}/{label}] Expected loader unmap.");
            }

            // 3. Bypassing DllMain via DONT_RESOLVE_DLL_REFERENCES + invoking @1 (SvHookInit) must
            //    return STATUS_ACCESS_DENIED (0xC0000022) cleanly without touching unresolved IAT entries.
            foreach ((string label, string candidatePath) in new[]
            {
                ("signed", signedPath),
                ("unsigned-no-attach", unsignedPath),
            })
            {
                (int drExit, string drOut, string drErr) =
                    await RunHookProbeExeAsync(targetExe, $"--dont-resolve-probe \"{candidatePath}\"", workDir, ct);
                Assert.Equal(0, drExit);
                Assert.Contains(
                    "DONT_RESOLVE_PROBE status=OK ntstatus_null=0xC0000022 ntstatus_valid=0xC0000022",
                    drOut,
                    StringComparison.Ordinal);
                Assert.True(
                    string.IsNullOrWhiteSpace(drErr),
                    $"[{arch}/{label}] Unexpected stderr: {drErr}");
            }

            // 4. Fail-Open Early-Bird APC safety: even if a signed copy is staged directly into
            //    GuestApiHookManager, the target process exits cleanly with code 0 and emits zero hook events.
            (uint signedApcExit, List<TelemetryApiEvent> signedApcEvents) =
                await RunSingleGrandchildEarlyBirdInjectionAsync(
                    arch,
                    targetExe,
                    workDir,
                    Path.Combine(workspace, $"signed-apc-{arch}"),
                    signedBytes,
                    ct);
            Assert.Equal(0u, signedApcExit);
            Assert.Empty(signedApcEvents);

            // 5. Post-strip recovery: PeAuthenticodeStripper.StripAndPatchExportNameToBytes clears
            //    DataDirectory[4] and restores full LoadLibraryW + Early-Bird APC hook functionality.
            string neutralName = $"dxgi_core_{arch}.dll";
            byte[] strippedBytes = PeAuthenticodeStripper.StripAndPatchExportNameToBytes(signedBytes, neutralName);
            string strippedPath = Path.Combine(workDir, neutralName);
            await File.WriteAllBytesAsync(strippedPath, strippedBytes, ct);

            (int strippedLoadExit, string strippedLoadOut, _) =
                await RunHookProbeExeAsync(targetExe, $"--load-probe \"{strippedPath}\"", workDir, ct);
            Assert.Equal(0, strippedLoadExit);
            Assert.Contains(
                "LOAD_PROBE status=LOADED err=0",
                strippedLoadOut,
                StringComparison.Ordinal);

            (uint strippedApcExit, List<TelemetryApiEvent> strippedApcEvents) =
                await RunSingleGrandchildEarlyBirdInjectionAsync(
                    arch,
                    targetExe,
                    workDir,
                    Path.Combine(workspace, $"stripped-apc-{arch}"),
                    strippedBytes,
                    ct);
            Assert.Equal(0u, strippedApcExit);
            Assert.Contains(strippedApcEvents, e => e.ApiName == "HookInitialized");
            Assert.Contains(
                strippedApcEvents,
                e => e.ApiName != "HookInitialized"
                    && (e.ApiName.Contains("CreateFile", StringComparison.OrdinalIgnoreCase)
                        || e.ApiName.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
                        || e.ApiName.Contains("GetSystemMetrics", StringComparison.OrdinalIgnoreCase)));
        }
    }

    private async Task<(uint ExitCode, List<TelemetryApiEvent> TargetApiEvents)>
        RunSingleGrandchildEarlyBirdInjectionAsync(
            string architecture,
            string targetExePath,
            string workingDirectory,
            string runDir,
            byte[] hookDllBytes,
            CancellationToken ct)
    {
        Directory.CreateDirectory(runDir);
        using var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorSignedRefusal_{architecture}_{Guid.NewGuid():N}",
            enableEtwSession: false);
        collector.SetTelemetryEnabled(true);

        using var hookManager = new GuestApiHookManager(
            collector,
            logger: null,
            hookStagingDirectory: Path.Combine(runDir, "hooks"),
            localFallbackDirectory: null,
            memoryCaptureDirectory: Path.Combine(runDir, "memcap"));

        _ = hookManager.StageHookBinary(
            architecture,
            hookDllBytes,
            Convert.ToHexStringLower(SHA256.HashData(hookDllBytes)));
        hookManager.SetEnabled(true);

        StartupInfoW si = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
        bool created = CreateProcessW(
            applicationName: targetExePath,
            commandLine: $"\"{targetExePath}\" --grandchild",
            processAttributes: nint.Zero,
            threadAttributes: nint.Zero,
            inheritHandles: false,
            creationFlags: CreateSuspendedFlag | CreateNoWindowFlag,
            environment: nint.Zero,
            currentDirectory: workingDirectory,
            startupInfo: ref si,
            out ProcessInformation pi);
        int createErr = Marshal.GetLastPInvokeError();
        Assert.True(created, $"CreateProcessW({architecture}) failed with Win32 error {createErr}.");

        using var procHandle = new SafeKernelHandle(pi.ProcessHandle, ownsHandle: true);
        using var threadHandle = new SafeKernelHandle(pi.ThreadHandle, ownsHandle: true);
        int targetPid = unchecked((int)pi.ProcessId);

        collector.RegisterTrackedRootProcess(targetPid, targetExePath, $"\"{targetExePath}\" --grandchild");

        bool resumed = false;
        bool exited = false;
        try
        {
            HookInjectionResult injection = hookManager.TryInjectSuspendedProcess(
                targetPid,
                pi.ProcessHandle,
                pi.ThreadHandle);
            Assert.Equal(HookInjectionStatus.Injected, injection.Status);

            uint prevSuspend = ResumeThread(pi.ThreadHandle);
            Assert.NotEqual(0xFFFF_FFFFu, prevSuspend);
            resumed = true;

            uint waitRes = WaitForSingleObject(pi.ProcessHandle, 15_000u);
            exited = waitRes == WaitObject0;
            Assert.Equal(WaitObject0, waitRes);
            Assert.True(GetExitCodeProcess(pi.ProcessHandle, out uint exitCode));

            DateTimeOffset drainDeadline = DateTimeOffset.UtcNow.AddSeconds(8);
            while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < drainDeadline)
            {
                await Task.Delay(25, ct);
            }

            Assert.Equal(0, hookManager.ActiveSessionCount);

            List<TelemetryApiEvent> observed = [];
            long cursor = 0;
            while (true)
            {
                GuestTelemetryBatch batch = collector.DrainOrGetSince(cursor);
                if (batch.ApiEvents is { Count: > 0 })
                {
                    observed.AddRange(batch.ApiEvents.Where(e => e.ProcessId == targetPid));
                }

                if (batch.LastSequence <= cursor)
                {
                    break;
                }

                cursor = batch.LastSequence;
            }

            return (exitCode, observed);
        }
        finally
        {
            if (!resumed || !exited)
            {
                _ = TerminateProcess(pi.ProcessHandle, 1u);
                _ = WaitForSingleObject(pi.ProcessHandle, 2_000u);
            }
        }
    }

    [Theory]
    [InlineData("x64")]
    [InlineData("x86")]
    public async Task ProgramStartedForGuiAutomationIsHookedBeforeItsFirstCall(string architecture)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        (KernelTelemetryCollector collector, GuestApiHookManager hookManager) = CreateHookManager(logger: null, architecture);
        await using GuestProcessLifecycleCoordinator lifecycle = CreateLifecycleCoordinator(collector, hookManager, ct);
        string probePath = Path.Combine(LocateHookReleaseDirectory(), $"sv_poc_target_{architecture}.exe");
        ProcessInformation program = StartSuspended(probePath, "--grandchild");
        using var process = new SafeKernelHandle(program.ProcessHandle, ownsHandle: true);
        using var thread = new SafeKernelHandle(program.ThreadHandle, ownsHandle: true);
        int pid = checked((int)program.ProcessId);
        try
        {
            lifecycle.AttachGuiLaunchedProcessToBusinessJob(pid, probePath, processIsSuspended: true);
            Assert.Equal(1, hookManager.ActiveSessionCount);

            _ = ResumeThread(program.ThreadHandle);
            Assert.Equal(WaitObject0, WaitForSingleObject(program.ProcessHandle, 15_000u));
            Assert.True(GetExitCodeProcess(program.ProcessHandle, out uint exitCode));
            Assert.Equal(0u, exitCode);
            Assert.True(SpinWait.SpinUntil(() => hookManager.ActiveSessionCount == 0, TimeSpan.FromSeconds(10)));

            // The program opens this file first and ends right after.
            List<TelemetryApiEvent> calls = [.. collector.DrainOrGetSince(0).ApiEvents?.Where(e => e.ProcessId == pid) ?? []];
            Assert.Contains(calls, static e => e.ApiName == "HookInitialized");
            Assert.Contains(
                calls,
                static e => e.ApiName.Contains("CreateFile", StringComparison.Ordinal)
                    && e.ToString().Contains("sv_grandchild_probe_marker", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            _ = TerminateProcess(program.ProcessHandle, 1u);
        }
    }

    [Fact]
    public async Task SlowHookingDoesNotKeepGuiAutomationProgramFromRunning()
    {
        const int EarlyBirdQueued = 6201;
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var logger = new BlockingLogger(EarlyBirdQueued);
        (KernelTelemetryCollector collector, GuestApiHookManager hookManager) = CreateHookManager(logger, "x64");
        await using GuestProcessLifecycleCoordinator lifecycle = CreateLifecycleCoordinator(collector, hookManager, ct);
        string probePath = Path.Combine(LocateHookReleaseDirectory(), "sv_poc_target_x64.exe");
        ProcessInformation program = StartSuspended(probePath, "--grandchild");
        using var process = new SafeKernelHandle(program.ProcessHandle, ownsHandle: true);
        using var thread = new SafeKernelHandle(program.ThreadHandle, ownsHandle: true);
        try
        {
            Task attach = Task.Run(
                () => lifecycle.AttachGuiLaunchedProcessToBusinessJob(
                    checked((int)program.ProcessId),
                    probePath,
                    processIsSuspended: true),
                ct);
            await attach.WaitAsync(TimeSpan.FromSeconds(10), ct);
            Assert.True(logger.IsBlocking);

            _ = ResumeThread(program.ThreadHandle);
            Assert.Equal(WaitObject0, WaitForSingleObject(program.ProcessHandle, 15_000u));
            Assert.True(GetExitCodeProcess(program.ProcessHandle, out uint exitCode));
            Assert.Equal(0u, exitCode);
        }
        finally
        {
            logger.Release();
            _ = TerminateProcess(program.ProcessHandle, 1u);
        }
    }

    [Fact]
    public async Task GuiAutomationProgramThatCannotBeHookedBeforeItRunsIsAttachedLater()
    {
        const int LateAttached = 6204;
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var logger = new BlockingLogger(LateAttached);
        (KernelTelemetryCollector collector, GuestApiHookManager hookManager) = CreateHookManager(logger, "x64");
        await using GuestProcessLifecycleCoordinator lifecycle = CreateLifecycleCoordinator(collector, hookManager, ct);
        string shellPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string shell32Path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86), "cmd.exe");
        ProcessInformation other = StartSuspended(shellPath, "/k");
        ProcessInformation program = StartSuspended(shell32Path, "/k");
        using var otherProcess = new SafeKernelHandle(other.ProcessHandle, ownsHandle: true);
        using var otherThread = new SafeKernelHandle(other.ThreadHandle, ownsHandle: true);
        using var process = new SafeKernelHandle(program.ProcessHandle, ownsHandle: true);
        using var thread = new SafeKernelHandle(program.ThreadHandle, ownsHandle: true);
        try
        {
            // Another program keeps the late attach busy, so that it gets to this one only once it can succeed.
            _ = ResumeThread(other.ThreadHandle);
            Assert.True(SpinWait.SpinUntil(
                () => ApiHookInjector.IsTargetProcessLoaderInitialized(other.ProcessHandle, isWow64: false),
                TimeSpan.FromSeconds(10)));
            collector.RegisterTrackedRootProcess(checked((int)other.ProcessId), shellPath);
            Assert.True(SpinWait.SpinUntil(() => logger.IsBlocking, TimeSpan.FromSeconds(10)));

            // The 32-bit hook DLL has not arrived yet.
            lifecycle.AttachGuiLaunchedProcessToBusinessJob(
                checked((int)program.ProcessId),
                shell32Path,
                processIsSuspended: true);
            Assert.Equal(0, hookManager.ActiveSessionCount);
            StageHookDll(hookManager, "x86");
            _ = ResumeThread(program.ThreadHandle);
            Assert.True(SpinWait.SpinUntil(
                () => ApiHookInjector.IsTargetProcessLoaderInitialized(program.ProcessHandle, isWow64: true),
                TimeSpan.FromSeconds(10)));

            logger.Release();
            Assert.True(SpinWait.SpinUntil(() => hookManager.ActiveSessionCount == 2, TimeSpan.FromSeconds(10)));
        }
        finally
        {
            logger.Release();
            _ = TerminateProcess(other.ProcessHandle, 1u);
            _ = TerminateProcess(program.ProcessHandle, 1u);
        }
    }

    private (KernelTelemetryCollector Collector, GuestApiHookManager HookManager) CreateHookManager(
        ILogger<GuestApiHookManager>? logger,
        string architecture)
    {
        string workspace = CreateTempWorkspace("SandvisorGuiLaunch");
        var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorGuiLaunch_{Guid.NewGuid():N}",
            enableEtwSession: false);
        _disposables.Add(collector);
        collector.SetTelemetryEnabled(true);
        var hookManager = new GuestApiHookManager(
            collector,
            logger,
            hookStagingDirectory: Path.Combine(workspace, "hooks"),
            localFallbackDirectory: null,
            memoryCaptureDirectory: Path.Combine(workspace, "memcap"));
        _disposables.Add(hookManager);
        StageHookDll(hookManager, architecture);
        hookManager.SetEnabled(true);
        return (collector, hookManager);
    }

    private static void StageHookDll(GuestApiHookManager hookManager, string architecture)
    {
        string fileName = architecture == "x64" ? SandvisorConstants.HookX64DllFileName : SandvisorConstants.HookX86DllFileName;
        _ = hookManager.StageHookBinary(architecture, File.ReadAllBytes(Path.Combine(LocateHookReleaseDirectory(), fileName)));
    }

    private static GuestProcessLifecycleCoordinator CreateLifecycleCoordinator(
        KernelTelemetryCollector collector,
        GuestApiHookManager hookManager,
        CancellationToken cancellationToken) =>
        new(
            collector,
            hookManager,
            getActiveExecCount: static () => 0,
            hasActiveGuiLease: static () => false,
            isGuestServiceRuntime: static () => false,
            diagnosticRingBuffer: null,
            railTrackerPipeName: null,
            launchProcessesWithoutWindow: true,
            enforceRailCallerImagePath: false,
            logger: null,
            cancellationToken);

    private static ProcessInformation StartSuspended(string imagePath, string arguments)
    {
        StartupInfoW startupInfo = new() { Cb = (uint)Marshal.SizeOf<StartupInfoW>() };
        Assert.True(
            CreateProcessW(
                imagePath,
                $"\"{imagePath}\" {arguments}",
                nint.Zero,
                nint.Zero,
                inheritHandles: false,
                CreateSuspendedFlag | CreateNoWindowFlag,
                nint.Zero,
                currentDirectory: null,
                ref startupInfo,
                out ProcessInformation created),
            $"CreateProcessW failed with Win32 error {Marshal.GetLastPInvokeError()}.");
        return created;
    }

    /// <summary>Holds up the thread that writes one kind of log entry, until it is released.</summary>
    private sealed class BlockingLogger(int blockedEventId) : ILogger<GuestApiHookManager>, IDisposable
    {
        private readonly ManualResetEventSlim _released = new();
        private int _isBlocking;

        public bool IsBlocking => Volatile.Read(ref _isBlocking) != 0;

        public void Release() => _released.Set();

        public void Dispose() => _released.Dispose();

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (eventId.Id == blockedEventId && !_released.IsSet)
            {
                Volatile.Write(ref _isBlocking, 1);
                _released.Wait();
                Volatile.Write(ref _isBlocking, 0);
            }
        }
    }

    [Fact]
    public async Task GuestApiHookManagerLateAttachesRunningX64AndX86Wow64ProcessesAndPropagatesToChildren()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string hookReleaseDir = LocateHookReleaseDirectory();

        string hookX64Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX64DllFileName);
        string hookX86Src = Path.Combine(hookReleaseDir, SandvisorConstants.HookX86DllFileName);
        string targetX64Src = Path.Combine(hookReleaseDir, "sv_poc_target_x64.exe");
        string targetX86Src = Path.Combine(hookReleaseDir, "sv_poc_target_x86.exe");

        Assert.True(File.Exists(hookX64Src), $"Missing {hookX64Src}");
        Assert.True(File.Exists(hookX86Src), $"Missing {hookX86Src}");
        Assert.True(File.Exists(targetX64Src), $"Missing {targetX64Src}");
        Assert.True(File.Exists(targetX86Src), $"Missing {targetX86Src}");

        string workspace = CreateTempWorkspace("SandvisorLateAttachE2E");
        string stagingDir = Path.Combine(workspace, "hook-staging");
        string memCapDir = Path.Combine(workspace, "mem-captures");
        string workDir = Path.Combine(workspace, "work");
        Directory.CreateDirectory(workDir);

        string targetX64Path = CopyInto(targetX64Src, workDir);
        string targetX86Path = CopyInto(targetX86Src, workDir);

        var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorLateAttach_{Guid.NewGuid():N}",
            enableEtwSession: false);
        _disposables.Add(collector);
        collector.SetTelemetryEnabled(true);

        var hookManager = new GuestApiHookManager(
            collector,
            logger: null,
            hookStagingDirectory: stagingDir,
            localFallbackDirectory: null,
            memoryCaptureDirectory: memCapDir);
        _disposables.Add(hookManager);

        byte[] hookX64Bytes = await File.ReadAllBytesAsync(hookX64Src, ct);
        byte[] hookX86Bytes = await File.ReadAllBytesAsync(hookX86Src, ct);
        _ = hookManager.StageHookBinary("x64", hookX64Bytes, Convert.ToHexStringLower(SHA256.HashData(hookX64Bytes)));
        _ = hookManager.StageHookBinary("x86", hookX86Bytes, Convert.ToHexStringLower(SHA256.HashData(hookX86Bytes)));
        hookManager.SetEnabled(true);

        string cmdX64 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
        string cmdX86 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86), "cmd.exe");
        Assert.True(File.Exists(cmdX64), $"Missing {cmdX64}");
        Assert.True(File.Exists(cmdX86), $"Missing {cmdX86}");

        await VerifyRunningProcessLateAttachAsync("x64", cmdX64, targetX64Path, workDir, collector, hookManager, ct);
        await VerifyRunningProcessLateAttachAsync("x86", cmdX86, targetX86Path, workDir, collector, hookManager, ct);

        // Verify TryInjectSuspendedProcessByPid falls through cleanly to Late-Attach when a launcher
        // timed out waiting for the suspended pipe ack and the target is already running (PEB.Ldr != 0).
        var alreadyRunningPsi = new ProcessStartInfo
        {
            FileName = cmdX64,
            Arguments = "/Q",
            WorkingDirectory = workDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using Process alreadyRunningProc = Process.Start(alreadyRunningPsi)
            ?? throw new InvalidOperationException($"Failed to start {cmdX64}.");
        try
        {
            await alreadyRunningProc.StandardInput.WriteLineAsync("echo ALREADY_RUNNING_READY");
            await alreadyRunningProc.StandardInput.FlushAsync(ct);
            DateTimeOffset readyWait = DateTimeOffset.UtcNow.AddSeconds(10);
            bool seenReady = false;
            while (DateTimeOffset.UtcNow < readyWait)
            {
                string? line = await alreadyRunningProc.StandardOutput.ReadLineAsync(ct);
                if (line is not null && line.Contains("ALREADY_RUNNING_READY", StringComparison.Ordinal))
                {
                    seenReady = true;
                    break;
                }
            }

            Assert.True(seenReady);

            HookInjectionResult fallbackResult = hookManager.TryInjectSuspendedProcessByPid(alreadyRunningProc.Id);
            Assert.Equal(HookInjectionStatus.Injected, fallbackResult.Status);

            await Task.Delay(150, ct);
            await alreadyRunningProc.StandardInput.WriteLineAsync("exit 0");
            await alreadyRunningProc.StandardInput.FlushAsync(ct);
            Assert.True(alreadyRunningProc.WaitForExit(10_000));
            Assert.Equal(0, alreadyRunningProc.ExitCode);

            DateTimeOffset drainWait = DateTimeOffset.UtcNow.AddSeconds(10);
            while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < drainWait)
            {
                await Task.Delay(25, ct);
            }

            Assert.Equal(0, hookManager.ActiveSessionCount);
        }
        finally
        {
            if (!alreadyRunningProc.HasExited)
            {
                try
                {
                    alreadyRunningProc.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }
            }
        }
    }

    private static async Task VerifyRunningProcessLateAttachAsync(
        string architecture,
        string shellExePath,
        string childProbePath,
        string workDir,
        KernelTelemetryCollector collector,
        GuestApiHookManager hookManager,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = shellExePath,
            Arguments = "/Q",
            WorkingDirectory = workDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {shellExePath}.");
        int shellPid = proc.Id;
        string probeFile = Path.Combine(workDir, $"late-attach-probe-{architecture}-{Guid.NewGuid():N}.txt");
        List<TelemetryApiEvent> observedApiEvents = [];
        List<TelemetrySecuritySignal> observedSignals = [];

        try
        {
            // Ensure the shell is fully initialized (PEB.Ldr ready) before promoting for Late-Attach.
            await proc.StandardInput.WriteLineAsync("echo READY_FOR_LATE_ATTACH");
            await proc.StandardInput.FlushAsync(ct);

            string? readyLine = null;
            DateTimeOffset readyDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
            while (DateTimeOffset.UtcNow < readyDeadline)
            {
                string? line = await proc.StandardOutput.ReadLineAsync(ct);
                if (line is not null && line.Contains("READY_FOR_LATE_ATTACH", StringComparison.Ordinal))
                {
                    readyLine = line;
                    break;
                }
            }

            Assert.NotNull(readyLine);

            // Promote the ALREADY-RUNNING process via KernelTelemetryCollector -> fires TrackedProcessPromoted
            // -> bounded async channel -> GuestApiHookManager.TryAttachRunningProcessByPid -> NtCreateThreadEx.
            collector.RegisterTrackedRootProcess(
                pid: shellPid,
                imagePath: shellExePath,
                commandLine: $"\"{shellExePath}\" /Q");

            DateTimeOffset attachDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
            while (hookManager.ActiveSessionCount < 1 && DateTimeOffset.UtcNow < attachDeadline)
            {
                await Task.Delay(25, ct);
            }

            Assert.True(
                hookManager.ActiveSessionCount >= 1,
                $"[{architecture}] Late-Attach worker did not attach to running PID {shellPid} within 10s.");

            // Allow SvHookInit on the remote bootstrap thread to finish installing trampolines.
            await Task.Delay(200, ct);

            // Verify duplicate Late-Attach on the same running PID is safely skipped (Fail-Open / idempotent).
            HookInjectionResult duplicateResult = hookManager.TryAttachRunningProcessByPid(shellPid);
            Assert.Equal(HookInjectionStatus.Skipped, duplicateResult.Status);

            // Exercise hooked file creation first and synchronize on stdout so cmd.exe's main thread
            // executes hooked APIs strictly after the ephemeral NtCreateThreadEx bootstrap thread exits.
            await proc.StandardInput.WriteLineAsync($"echo late_attach_ok > \"{probeFile}\"");
            await proc.StandardInput.WriteLineAsync("echo STUB_RELEASE_CHECK");
            await proc.StandardInput.FlushAsync(ct);

            string? stubCheckLine = null;
            DateTimeOffset stubCheckDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
            while (DateTimeOffset.UtcNow < stubCheckDeadline)
            {
                string? line = await proc.StandardOutput.ReadLineAsync(ct);
                if (line is not null && line.Contains("STUB_RELEASE_CHECK", StringComparison.Ordinal))
                {
                    stubCheckLine = line;
                    break;
                }
            }

            Assert.NotNull(stubCheckLine);

            // Verify PR #113's bootstrap shellcode self-erasure also releases remoteStub under Late-Attach
            // (where the ephemeral bootstrap thread exits instead of becoming the main hooked thread).
            ReadOnlySpan<byte> expectedStubPrologue = string.Equals(architecture, "x64", StringComparison.Ordinal)
                ? [0x53, 0x48, 0x83, 0xEC, 0x50, 0x48, 0x89, 0xCB]
                : [0x55, 0x89, 0xE5, 0x53, 0x83, 0xEC, 0x20, 0x8B, 0x5D, 0x08];
            Assert.False(
                HasPrivateRxPageStartingWith(proc.Handle, expectedStubPrologue),
                $"[{architecture}] Late-Attach bootstrap stub page was not released after hooked API calls.");

            // Exercise child process spawn (which tests ChildInjectSlot Early-Bird propagation from a
            // Late-Attached parent!) and exit cleanly with code 0.
            await proc.StandardInput.WriteLineAsync($"\"{childProbePath}\" --grandchild");
            await proc.StandardInput.WriteLineAsync("exit 0");
            await proc.StandardInput.FlushAsync(ct);

            long cursor = 0;
            DateTimeOffset exitDeadline = DateTimeOffset.UtcNow.AddSeconds(20);
            while (!proc.HasExited && DateTimeOffset.UtcNow < exitDeadline)
            {
                GuestTelemetryBatch batch = collector.DrainOrGetSince(cursor);
                cursor = Math.Max(cursor, batch.LastSequence);
                if (batch.ApiEvents is { Count: > 0 })
                {
                    observedApiEvents.AddRange(batch.ApiEvents);
                }

                if (batch.SecuritySignals is { Count: > 0 })
                {
                    observedSignals.AddRange(batch.SecuritySignals);
                }

                await Task.Delay(30, ct);
            }

            Assert.True(proc.HasExited, $"[{architecture}] Late-Attached process PID {shellPid} did not exit within 20s.");
            Assert.Equal(0, proc.ExitCode);
            Assert.True(File.Exists(probeFile), $"[{architecture}] Probe file was not created by Late-Attached shell.");

            DateTimeOffset drainDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
            while (hookManager.ActiveSessionCount > 0 && DateTimeOffset.UtcNow < drainDeadline)
            {
                GuestTelemetryBatch tail = collector.DrainOrGetSince(cursor);
                cursor = Math.Max(cursor, tail.LastSequence);
                if (tail.ApiEvents is { Count: > 0 })
                {
                    observedApiEvents.AddRange(tail.ApiEvents);
                }

                if (tail.SecuritySignals is { Count: > 0 })
                {
                    observedSignals.AddRange(tail.SecuritySignals);
                }

                await Task.Delay(30, ct);
            }

            GuestTelemetryBatch finalTail = collector.DrainOrGetSince(cursor);
            if (finalTail.ApiEvents is { Count: > 0 })
            {
                observedApiEvents.AddRange(finalTail.ApiEvents);
            }

            if (finalTail.SecuritySignals is { Count: > 0 })
            {
                observedSignals.AddRange(finalTail.SecuritySignals);
            }

            Assert.Equal(0, hookManager.ActiveSessionCount);

            // Assert pre-existing in-flight blocking syscalls (e.g., stdin ReadFile) in a benign
            // Late-Attached process never trigger false-positive IndirectSyscallBypass alerts.
            Assert.DoesNotContain(
                observedSignals,
                s => s.ProcessId == shellPid
                    && string.Equals(s.SignalCode, "IndirectSyscallBypass", StringComparison.OrdinalIgnoreCase));

            // Assert real API telemetry came from the Late-Attached parent PID AND from the propagated child process!
            Assert.Contains(observedApiEvents, e => e.ProcessId == shellPid);
            Assert.Contains(
                observedApiEvents,
                e => e.ProcessId != shellPid
                    && e.ProcessId > 4
                    && (e.ApiName.Contains("CreateFile", StringComparison.OrdinalIgnoreCase)
                        || e.ApiName.Contains("RegOpenKey", StringComparison.OrdinalIgnoreCase)
                        || e.ApiName.Contains("Virtual", StringComparison.OrdinalIgnoreCase)));
        }
        finally
        {
            if (!proc.HasExited)
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }
            }
        }
    }

    private static unsafe bool HasPrivateRxPageStartingWith(nint processHandle, ReadOnlySpan<byte> expectedPrefix)
    {
        const uint MemPrivate = 0x20000u;
        byte* probe = stackalloc byte[32];
        nuint address = 0;
        nuint mbiSize = (nuint)sizeof(HookNative.MemoryBasicInformation);

        while (HookNative.VirtualQueryEx(
            processHandle,
            unchecked((nint)(long)address),
            out HookNative.MemoryBasicInformation mbi,
            mbiSize) == mbiSize)
        {
            if (mbi.State == HookNative.MemCommit
                && mbi.Type == MemPrivate
                && mbi.Protect == HookNative.PageExecuteRead
                && mbi.RegionSize == 4096u)
            {
                int readStatus = HookNative.NtReadVirtualMemory(
                    processHandle,
                    mbi.BaseAddress,
                    probe,
                    (nuint)expectedPrefix.Length,
                    out nuint bytesRead);
                if (readStatus >= 0
                    && bytesRead == (nuint)expectedPrefix.Length
                    && new ReadOnlySpan<byte>(probe, expectedPrefix.Length).SequenceEqual(expectedPrefix))
                {
                    return true;
                }
            }

            if (mbi.RegionSize == 0)
            {
                break;
            }

            nuint next = unchecked((nuint)(long)mbi.BaseAddress + mbi.RegionSize);
            if (next <= address)
            {
                break;
            }

            address = next;
        }

        return false;
    }
}
