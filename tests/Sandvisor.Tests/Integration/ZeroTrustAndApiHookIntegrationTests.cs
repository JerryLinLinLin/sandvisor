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
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Orchestration;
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
        byte[] baselineHive = BuildMinimalRunHive(
            primarySeq: 10u,
            secondarySeq: 10u,
            ("BaselineAgent", @"C:\Apps\clean.exe"));
        string templateNtUserPath = Path.Combine(templateUserDir, "NTUSER.DAT");
        File.WriteAllBytes(templateNtUserPath, baselineHive);

        // 2. Build real dirty active REGF hive (PrimarySeq=11 != SecondarySeq=10) whose on-disk hbin
        //    STILL contains the stale baseline bytes, paired with a real .LOG1 HvLE transaction log
        //    (with valid Marvin32 Hash1 & Hash2) that mutates BaselineAgent AND adds DroppedBeacon!
        byte[] dirtyBaseHive = BuildMinimalRunHive(
            primarySeq: 11u,
            secondarySeq: 10u,
            ("BaselineAgent", @"C:\Apps\clean.exe"));
        byte[] replayedTargetHive = BuildMinimalRunHive(
            primarySeq: 11u,
            secondarySeq: 11u,
            ("BaselineAgent", @"C:\Users\admin\AppData\Local\hijacked-agent.exe"),
            ("DroppedBeacon", @"C:\Users\admin\AppData\Local\beacon-persist.exe"));

        byte[] dirtyHbinPage = replayedTargetHive[4096..8192];
        byte[] hvleLog1 = BuildValidHvleLog1(sequenceNumber: 11u, hiveBinsDataSize: 4096u, dirtyPageOffset: 0u, dirtyPageBytes: dirtyHbinPage);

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
        byte[] cyclicNkHive = BuildCyclicSubkeyHive(useRiCycle: false);
        byte[] cyclicRiHive = BuildCyclicSubkeyHive(useRiCycle: true);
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
        byte[] protectTlv = BuildTlv(w =>
        {
            WriteHandlePid(w, 0, ulong.MaxValue, 4242u);
            WritePtr(w, 1, 0x00007FF6_12340000UL);
            WriteU64(w, 2, 4096UL);
            WriteU32(w, 3, 0x00000140u); // PAGE_EXECUTE_READWRITE | PAGE_GUARD
            WriteU32(w, 4, 0x00000004u); // PAGE_READWRITE
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtProtectVirtualMemory, protectTlv, out string protectSummary));
        Assert.Equal(
            "target=pid=4242 (0xFFFFFFFFFFFFFFFF), base=0x7FF612340000, size=4096 B, newProtect=PAGE_EXECUTE_READWRITE|PAGE_GUARD, oldProtect=PAGE_READWRITE",
            protectSummary);

        // 2. Enum + signed duration_100ns (0ns, sub-ms, UTC FILETIME, long.MinValue) + SC_MANAGER_ACCESS split
        byte[] delayTlv = BuildTlv(w =>
        {
            WriteU32(w, 0, 0u);
            WriteI64(w, 1, -300_000_000L);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtDelayExecution, delayTlv, out string delaySummary));
        Assert.Equal("alertable=false, delay=30s", delaySummary);

        byte[] zeroAndSubMsDelayTlv = BuildTlv(w =>
        {
            WriteI64(w, 1, 0L);
            WriteI64(w, 2, 5L);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtSetTimer2, zeroAndSubMsDelayTlv, out string zeroSubMsSummary));
        Assert.Equal("dueTime=0ns, period=500ns", zeroSubMsSummary);

        long utcFt2026 = new DateTime(2026, 1, 15, 8, 30, 0, DateTimeKind.Utc).ToFileTimeUtc();
        byte[] absFileTimeTlv = BuildTlv(w => WriteI64(w, 1, utcFt2026));
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtDelayExecution, absFileTimeTlv, out string absFtSummary));
        Assert.Equal("delay=2026-01-15T08:30:00.0000000Z", absFtSummary);

        byte[] minDelayTlv = BuildTlv(w => WriteI64(w, 1, long.MinValue));
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtDelayExecution, minDelayTlv, out string minDelaySummary));
        Assert.Contains("delay=", minDelaySummary, StringComparison.Ordinal);

        byte[] scmTlv = BuildTlv(w =>
        {
            WriteUtf8(w, 0, string.Empty);
            WriteU32(w, 1, 0x00000003u); // SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.OpenSCManagerW, scmTlv, out string scmSummary));
        Assert.Equal("machine=, access=SC_MANAGER_CONNECT|SC_MANAGER_CREATE_SERVICE", scmSummary);

        byte[] svcTlv = BuildTlv(w =>
        {
            WriteUtf8(w, 0, "WinDefend");
            WriteU32(w, 1, 0x000F003Fu); // Must NOT decode as SC_MANAGER_ALL_ACCESS on OpenServiceW
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.OpenServiceW, svcTlv, out string svcSummary));
        Assert.DoesNotContain("SC_MANAGER", svcSummary, StringComparison.Ordinal);
        Assert.Contains("SERVICE_CHANGE_CONFIG", svcSummary, StringComparison.Ordinal);

        // 3. UTF-16LE non-ASCII path + bitmask/enum (NtCreateFile)
        byte[] unicodeFileTlv = BuildTlv(w =>
        {
            WriteUtf16Le(w, 0, @"C:\Temp\测试文件.txt");
            WriteU32(w, 1, 0x80000000u | 0x00100000u); // GENERIC_READ | SYNCHRONIZE
            WriteU32(w, 3, 1u); // FILE_OPEN
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtCreateFile, unicodeFileTlv, out string unicodeSummary));
        Assert.Equal(@"path=C:\Temp\测试文件.txt, access=SYNCHRONIZE|GENERIC_READ, disposition=FILE_OPEN", unicodeSummary);

        // 4. SockAddr IPv4 + IPv6 (WsaConnect)
        byte[] ipv4Sa = [2, 0, 0x01, 0xBB, 10, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0];
        byte[] wsaV4Tlv = BuildTlv(w =>
        {
            WriteU64(w, 0, 0x120UL);
            WriteSockAddr(w, 1, ipv4Sa);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.WsaConnect, wsaV4Tlv, out string wsaV4Summary));
        Assert.Equal("socket=0x120, endpoint=10.0.0.42:443", wsaV4Summary);

        byte[] ipv6Sa = new byte[28];
        ipv6Sa[0] = 23; // AF_INET6
        ipv6Sa[2] = 0x1F;
        ipv6Sa[3] = 0x90; // 8080
        ipv6Sa[23] = 1; // ::1
        byte[] wsaV6Tlv = BuildTlv(w => WriteSockAddr(w, 1, ipv6Sa));
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.WsaConnect, wsaV6Tlv, out string wsaV6Summary));
        Assert.Equal("endpoint=[::1]:8080", wsaV6Summary);

        // 5. GUID + UTF-8 (CoCreateInstance)
        var wbemGuid = new Guid("4590F811-1D3A-11D0-891F-00AA004B2E24");
        byte[] comTlv = BuildTlv(w =>
        {
            WriteGuid(w, 0, wbemGuid);
            WriteU32(w, 1, 0x17u);
            WriteUtf8(w, 2, "CLSID_WbemLocator");
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.CoCreateInstance, comTlv, out string comSummary));
        Assert.Equal("clsid={4590F811-1D3A-11D0-891F-00AA004B2E24}, clsCtx=0x17, tag=CLSID_WbemLocator", comSummary);

        // 6. TlsSecret (BCryptKeyDerivation)
        byte[] cr = new byte[32];
        byte[] secret = new byte[32];
        Array.Fill(cr, (byte)0xAA);
        Array.Fill(secret, (byte)0x55);
        byte[] tlsTlv = BuildTlv(w =>
        {
            WritePtr(w, 0, 0x1000UL);
            WriteU32(w, 1, 32u);
            WriteTlsSecret(w, 2, labelId: 4, cr, secret);
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.BCryptKeyDerivation, tlsTlv, out string tlsSummary));
        Assert.Contains("CLIENT_TRAFFIC_SECRET_0 ", tlsSummary, StringComparison.Ordinal);
        Assert.Contains(new string('a', 64), tlsSummary, StringComparison.Ordinal);
        Assert.Contains(new string('5', 64), tlsSummary, StringComparison.Ordinal);

        // 7. BytesPreview + NtStatus + Win32Err + I32
        byte[] miscTlv = BuildTlv(w =>
        {
            WriteNtStatus(w, 1, unchecked((int)0xC0000022u));
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)SvApiId.NtTerminateProcess, miscTlv, out string ntStatusSummary));
        Assert.Equal("exitStatus=0xC0000022", ntStatusSummary);

        byte[] previewTlv = BuildTlv(w => WriteBytesPreview(w, 3, "MZ_PAYLOAD"u8, totalLen: 4096u));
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
        byte[] entryFlood = BuildTlv(w =>
        {
            for (byte i = 0; i < 33; i++)
            {
                WriteU32(w, i, i);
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
        byte[] pe32Dump = BuildSyntheticVirtualPe(is64Bit: false, isDotNet: false, totalImageSize: 0x3000, wipeDos: 0);
        PeUnmapResult pe32Res = PeMemoryUnmapper.TryUnmap(pe32Dump);
        Assert.True(pe32Res.IsPe);
        Assert.False(pe32Res.Is64Bit);
        Assert.False(pe32Res.IsDotNet);
        Assert.True(pe32Res.WasUnmapped);
        Assert.Equal(2, pe32Res.SectionCount);
        AssertSectionRawOffsetsMatchVirtual(pe32Res.Bytes, lfaNew: 0x80, is64Bit: false, expectedVas: [0x1000u, 0x2000u]);
        Assert.Contains("SANDVISOR_PE_RDATA_MARKER", Encoding.ASCII.GetString(pe32Res.Bytes, 0x2000, 64), StringComparison.Ordinal);

        // 2. Virtual-aligned PE32+ (x64) .NET assembly with CLR COM descriptor (DataDirectory[14]).
        byte[] dotNetMapped = BuildSyntheticVirtualPe(is64Bit: true, isDotNet: true, totalImageSize: 0x3000, wipeDos: 0);
        PeUnmapResult dotNetMappedRes = PeMemoryUnmapper.TryUnmap(dotNetMapped);
        Assert.True(dotNetMappedRes.IsPe);
        Assert.True(dotNetMappedRes.Is64Bit);
        Assert.True(dotNetMappedRes.IsDotNet);
        Assert.True(dotNetMappedRes.WasUnmapped);
        Assert.Equal(2, dotNetMappedRes.SectionCount);
        AssertSectionRawOffsetsMatchVirtual(dotNetMappedRes.Bytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);

        // 3. Already file-aligned raw .NET Assembly.Load(byte[]) PE MUST NOT have raw offsets shifted!
        byte[] rawDotNetFile = BuildSyntheticRawFileAlignedDotNetPe();
        PeUnmapResult rawDotNetRes = PeMemoryUnmapper.TryUnmap(rawDotNetFile);
        Assert.True(rawDotNetRes.IsPe);
        Assert.True(rawDotNetRes.Is64Bit);
        Assert.True(rawDotNetRes.IsDotNet);
        Assert.False(rawDotNetRes.WasUnmapped);
        int rawSecTable = 0x80 + 24 + 240;
        Assert.Equal(0x200u, BinaryPrimitives.ReadUInt32LittleEndian(rawDotNetRes.Bytes.AsSpan(rawSecTable + 20, 4)));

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
        byte[] wipedMzOnly = BuildSyntheticVirtualPe(is64Bit: true, isDotNet: false, totalImageSize: 0x3000, wipeDos: 1);
        PeUnmapResult wipedMzRes = PeMemoryUnmapper.TryUnmap(wipedMzOnly);
        Assert.True(wipedMzRes.IsPe);
        Assert.True(wipedMzRes.Is64Bit);
        Assert.True(wipedMzRes.WasUnmapped);
        Assert.Equal((byte)'M', wipedMzRes.Bytes[0]);
        Assert.Equal((byte)'Z', wipedMzRes.Bytes[1]);
        AssertSectionRawOffsetsMatchVirtual(wipedMzRes.Bytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);

        // 5. Entire DOS header [0..0x3F] wiped to 0x00 (both MZ and e_lfanew zeroed) -> scans & recovers both!
        byte[] wipedFullDos = BuildSyntheticVirtualPe(is64Bit: true, isDotNet: true, totalImageSize: 0x3000, wipeDos: 2);
        PeUnmapResult wipedDosRes = PeMemoryUnmapper.TryUnmap(wipedFullDos);
        Assert.True(wipedDosRes.IsPe);
        Assert.True(wipedDosRes.Is64Bit);
        Assert.True(wipedDosRes.IsDotNet);
        Assert.True(wipedDosRes.WasUnmapped);
        Assert.Equal((byte)'M', wipedDosRes.Bytes[0]);
        Assert.Equal((byte)'Z', wipedDosRes.Bytes[1]);
        Assert.Equal(0x80, BinaryPrimitives.ReadInt32LittleEndian(wipedDosRes.Bytes.AsSpan(0x3C, 4)));
        AssertSectionRawOffsetsMatchVirtual(wipedDosRes.Bytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);

        // 6. Malformed, truncated, and adversarial inputs must never throw or OOB.
        byte[] badLfa = new byte[512];
        badLfa[0] = (byte)'M';
        badLfa[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(badLfa.AsSpan(0x3C, 4), int.MaxValue);

        byte[] badSecCount = BuildSyntheticVirtualPe(is64Bit: true, isDotNet: false, totalImageSize: 0x3000, wipeDos: 0);
        BinaryPrimitives.WriteUInt16LittleEndian(badSecCount.AsSpan(0x80 + 6, 2), ushort.MaxValue);

        byte[] oobSectionVa = BuildSyntheticVirtualPe(is64Bit: true, isDotNet: false, totalImageSize: 0x3000, wipeDos: 0);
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
        byte[] zeroChunkFrame = BuildRawUncompressedMemoryArtifactChunkPayload(
            artifactId: artifactId,
            sha256Hex: expectedSha,
            totalLength: 4096,
            chunkOffset: 0,
            chunkBytes: [],
            trailingBytes: []);
        _ = Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.MemoryArtifactChunk, zeroChunkFrame));

        // Trailing unread bytes appended to a valid MemoryArtifactChunk frame MUST fail decoding!
        byte[] trailingBytesFrame = BuildRawUncompressedMemoryArtifactChunkPayload(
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
            byte[] remoteVirtualPe = BuildSyntheticVirtualPe(
                is64Bit: true,
                isDotNet: true,
                totalImageSize: RemotePeSize,
                wipeDos: 1);

            nint remotePeBase = AllocateAndWriteRemoteMemory(pi.ProcessHandle, remoteVirtualPe);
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

            InitializeSnapshotTestSharedMemory(ctrlBase, dataRwBase, (uint)childPid);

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
            nint untrackedRemoteBase = AllocateAndWriteRemoteMemory(untrackedPi.ProcessHandle, remoteVirtualPe);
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
                EnqueueTestSnapshotSlots(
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
                    (ulong c0, ulong d0, ulong c1, ulong d1, ulong c2, ulong d2, uint ack) = ReadSnapshotCompletionState(ctrlBase);
                    if (d0 >= 2ul && d1 >= 2ul && d2 >= 2ul && ack >= 3u && c0 >= 2ul && c1 >= 2ul && c2 >= 2ul)
                    {
                        break;
                    }

                    await Task.Delay(10, ct);
                }

                (ulong claimed0, ulong done0, ulong claimed1, ulong done1, ulong claimed2, ulong done2, uint ackSeq) =
                    ReadSnapshotCompletionState(ctrlBase);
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
            }
            finally
            {
                _ = TerminateProcess(untrackedPi.ProcessHandle, 0u);
            }

            // Verify x86 .NET ASLR OEP indirect-jump (`FF 25 <abs32>`) relocation tolerance vs real hollowing.
            byte[] diskX86Ep = [0xFF, 0x25, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            byte[] relocatedX86Ep = [0xFF, 0x25, 0x00, 0x20, 0x15, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            byte[] hollowedX86Ep = [0xFF, 0x25, 0x44, 0x20, 0x15, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            Assert.True(MemorySnapshotWorker.AreEntryPointBytesEquivalent(
                relocatedX86Ep,
                diskX86Ep,
                is64Bit: false,
                liveBaseAddress: 0x0115_0000ul,
                diskPreferredImageBase: 0x0040_0000ul));
            Assert.False(MemorySnapshotWorker.AreEntryPointBytesEquivalent(
                hollowedX86Ep,
                diskX86Ep,
                is64Bit: false,
                liveBaseAddress: 0x0115_0000ul,
                diskPreferredImageBase: 0x0040_0000ul));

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
                    if (res is not null)
                    {
                        ingestResult = res;
                    }
                }

                Assert.Equal(2, chunkCount); // 300 KiB = 256 KiB + 44 KiB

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
                var caller = new CallerIdentityInfo(Environment.ProcessId, PipeSecurityHelper.GetCurrentUserSid());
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
                using (ZipArchive zip = ZipFile.OpenRead(hostZipPath))
                {
                    ZipArchiveEntry extractedEntry = Assert.Single(
                        zip.Entries,
                        e => e.FullName.StartsWith("files/", StringComparison.OrdinalIgnoreCase));
                    await using Stream entryStream = extractedEntry.Open();
                    using var entryMs = new MemoryStream();
                    await entryStream.CopyToAsync(entryMs, ct);
                    Assert.Equal(await File.ReadAllBytesAsync(ingestResult.HostFilePath, ct), entryMs.ToArray());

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
            byte[] hostPeBytes = await File.ReadAllBytesAsync(ingestResult.HostFilePath, ct);
            Assert.Equal(RemotePeSize, hostPeBytes.Length);
            Assert.Equal((byte)'M', hostPeBytes[0]);
            Assert.Equal((byte)'Z', hostPeBytes[1]);
            AssertSectionRawOffsetsMatchVirtual(hostPeBytes, lfaNew: 0x80, is64Bit: true, expectedVas: [0x1000u, 0x2000u]);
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
        string memCapDir = Path.Combine(workspace, "inline-memcaptures");
        string runnerDir = Path.Combine(workspace, "dotnet-runner");
        Directory.CreateDirectory(runnerDir);

        // 1. Emit a real minimal ECMA-335 .NET PE payload assembly + runner executable using .NET 10 BCL.
        const string PayloadMarker = "SANDVISOR_DOTNET_INMEM_ASSEMBLY_MARKER";
        const string PayloadTypeName = "SandvisorInMemPayloadType";
        int expectedReturnValue = PayloadMarker.Length + 0x5A00;

        byte[] payloadPeBytes = BuildMinimalDotNetPayloadAssembly(PayloadTypeName, PayloadMarker);
        string payloadFilePath = Path.Combine(runnerDir, "inmem_payload.bin");
        await File.WriteAllBytesAsync(payloadFilePath, payloadPeBytes, ct);

        string runnerDllPath = Path.Combine(runnerDir, "SvDotNetProbeRunner.dll");
        byte[] runnerBytes = BuildDotNetProbeRunnerAssembly(PayloadTypeName, expectedReturnValue);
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
            memoryCaptureDirectory: memCapDir);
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

            byte[] dumpedBytes = await File.ReadAllBytesAsync(candidatePath, ct);
            PeUnmapResult unmapped = PeMemoryUnmapper.TryUnmap(dumpedBytes);
            if (unmapped.IsPe
                && unmapped.IsDotNet
                && dumpedBytes.AsSpan().IndexOf(utf16Marker) >= 0
                && dumpedBytes.AsSpan().IndexOf(asciiTypeMarker) >= 0)
            {
                verifiedRecoveredDotNetPe = true;
                verifiedArtifactPath = candidatePath;
                verifiedArtifactBytes = dumpedBytes.Length;
                break;
            }
        }

        Assert.True(
            verifiedRecoveredDotNetPe,
            $"[dotnet] None of {candidatePePaths.Count} captured artifact(s) contained a valid .NET PE with marker '{PayloadMarker}'.");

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
            // Fibers & Callbacks
            "ConvertThreadToFiber",
            "CreateFiber",
            "SwitchToFiber",
            "EnumWindows",
            "CertEnumSystemStore",
            "CopyFile2",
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

        // 2. Assert ALL required security signals fired!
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

            byte[] content = await File.ReadAllBytesAsync(item.HostFilePath, ct);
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

        byte[] persistedPeBytes = await File.ReadAllBytesAsync(pe128kArtifact.HostFilePath, ct);
        AssertSectionRawOffsetsMatchVirtual(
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

    private static byte[] BuildMinimalDotNetPayloadAssembly(string typeName, string markerString)
    {
        var ab = new PersistedAssemblyBuilder(
            new AssemblyName("SvInMemPayload"),
            typeof(object).Assembly);
        ModuleBuilder mb = ab.DefineDynamicModule("SvInMemPayload");
        TypeBuilder tb = mb.DefineType(
            typeName,
            TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.Class);

        MethodBuilder execMethod = tb.DefineMethod(
            "Execute",
            MethodAttributes.Public | MethodAttributes.Static,
            typeof(int),
            Type.EmptyTypes);
        execMethod.SetImplementationFlags(MethodImplAttributes.NoInlining);

        ILGenerator il = execMethod.GetILGenerator();
        il.Emit(OpCodes.Ldstr, markerString);
        il.Emit(OpCodes.Callvirt, typeof(string).GetProperty(nameof(string.Length))!.GetMethod!);
        il.Emit(OpCodes.Ldc_I4, 0x5A00);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Ret);

        _ = tb.CreateType();

        MetadataBuilder metadataBuilder = ab.GenerateMetadata(out BlobBuilder ilStream, out BlobBuilder mappedFieldData);
        var peBuilder = new ManagedPEBuilder(
            PEHeaderBuilder.CreateLibraryHeader(),
            new MetadataRootBuilder(metadataBuilder),
            ilStream,
            mappedFieldData);
        var peBlob = new BlobBuilder();
        _ = peBuilder.Serialize(peBlob);
        return peBlob.ToArray();
    }

    private static byte[] BuildDotNetProbeRunnerAssembly(string payloadTypeName, int expectedReturnValue)
    {
        var ab = new PersistedAssemblyBuilder(
            new AssemblyName("SvDotNetProbeRunner"),
            typeof(object).Assembly);
        ModuleBuilder mb = ab.DefineDynamicModule("SvDotNetProbeRunner");
        TypeBuilder tb = mb.DefineType(
            "Program",
            TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.Class);

        MethodBuilder virtualProtect = tb.DefinePInvokeMethod(
            "VirtualProtect",
            "kernel32.dll",
            MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard,
            typeof(bool),
            [typeof(nint), typeof(nuint), typeof(uint), typeof(uint).MakeByRefType()],
            CallingConvention.Winapi,
            CharSet.Unicode);
        virtualProtect.SetImplementationFlags(virtualProtect.MethodImplementationFlags | MethodImplAttributes.PreserveSig);

        MethodBuilder isDebuggerPresent = tb.DefinePInvokeMethod(
            "IsDebuggerPresent",
            "kernel32.dll",
            MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard,
            typeof(bool),
            Type.EmptyTypes,
            CallingConvention.Winapi,
            CharSet.Unicode);
        isDebuggerPresent.SetImplementationFlags(isDebuggerPresent.MethodImplementationFlags | MethodImplAttributes.PreserveSig);

        MethodBuilder mainMethod = tb.DefineMethod(
            "Main",
            MethodAttributes.Public | MethodAttributes.Static,
            typeof(int),
            [typeof(string[])]);

        ILGenerator il = mainMethod.GetILGenerator();
        LocalBuilder localBytes = il.DeclareLocal(typeof(byte[]));
        LocalBuilder localAsm = il.DeclareLocal(typeof(Assembly));
        LocalBuilder localType = il.DeclareLocal(typeof(Type));
        LocalBuilder localMethod = il.DeclareLocal(typeof(MethodInfo));
        LocalBuilder localResult = il.DeclareLocal(typeof(int));
        LocalBuilder localNtdll = il.DeclareLocal(typeof(nint));
        LocalBuilder localEtwAddr = il.DeclareLocal(typeof(nint));
        LocalBuilder localOldProt = il.DeclareLocal(typeof(uint));
        LocalBuilder localLoopIdx = il.DeclareLocal(typeof(int));

        // 1. byte[] raw = File.ReadAllBytes(args[0]);
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Ldelem_Ref);
        il.Emit(OpCodes.Call, typeof(File).GetMethod(nameof(File.ReadAllBytes), [typeof(string)])!);
        il.Emit(OpCodes.Stloc, localBytes);

        // 2. Assembly asm = Assembly.Load(raw);
        il.Emit(OpCodes.Ldloc, localBytes);
        il.Emit(OpCodes.Call, typeof(Assembly).GetMethod(nameof(Assembly.Load), [typeof(byte[])])!);
        il.Emit(OpCodes.Stloc, localAsm);

        // 3. Type t = asm.GetType(payloadTypeName, true);
        il.Emit(OpCodes.Ldloc, localAsm);
        il.Emit(OpCodes.Ldstr, payloadTypeName);
        il.Emit(OpCodes.Ldc_I4_1);
        il.Emit(OpCodes.Callvirt, typeof(Assembly).GetMethod(nameof(Assembly.GetType), [typeof(string), typeof(bool)])!);
        il.Emit(OpCodes.Stloc, localType);

        // 4. MethodInfo m = t.GetMethod("Execute");
        il.Emit(OpCodes.Ldloc, localType);
        il.Emit(OpCodes.Ldstr, "Execute");
        il.Emit(OpCodes.Callvirt, typeof(Type).GetMethod(nameof(Type.GetMethod), [typeof(string)])!);
        il.Emit(OpCodes.Stloc, localMethod);

        // 5. int res = (int)m.Invoke(null, null);
        il.Emit(OpCodes.Ldloc, localMethod);
        il.Emit(OpCodes.Ldnull);
        il.Emit(OpCodes.Ldnull);
        il.Emit(OpCodes.Callvirt, typeof(MethodBase).GetMethod(nameof(MethodBase.Invoke), [typeof(object), typeof(object[])])!);
        il.Emit(OpCodes.Unbox_Any, typeof(int));
        il.Emit(OpCodes.Stloc, localResult);

        // 6. Patch ntdll!EtwEventWriteFull with 0xC3 (ret) inside this disposable child process.
        il.Emit(OpCodes.Ldstr, "ntdll.dll");
        il.Emit(OpCodes.Call, typeof(NativeLibrary).GetMethod(nameof(NativeLibrary.Load), [typeof(string)])!);
        il.Emit(OpCodes.Stloc, localNtdll);

        il.Emit(OpCodes.Ldloc, localNtdll);
        il.Emit(OpCodes.Ldstr, "EtwEventWriteFull");
        il.Emit(OpCodes.Call, typeof(NativeLibrary).GetMethod(nameof(NativeLibrary.GetExport), [typeof(nint), typeof(string)])!);
        il.Emit(OpCodes.Stloc, localEtwAddr);

        Label skipPatchLabel = il.DefineLabel();
        il.Emit(OpCodes.Ldloc, localEtwAddr);
        il.Emit(OpCodes.Ldc_I4_8);
        il.Emit(OpCodes.Conv_U);
        il.Emit(OpCodes.Ldc_I4, 0x40); // PAGE_EXECUTE_READWRITE
        il.Emit(OpCodes.Ldloca_S, localOldProt);
        il.Emit(OpCodes.Call, virtualProtect);
        il.Emit(OpCodes.Brfalse_S, skipPatchLabel);

        il.Emit(OpCodes.Ldloc, localEtwAddr);
        il.Emit(OpCodes.Ldc_I4, 0xC3);
        il.Emit(OpCodes.Call, typeof(Marshal).GetMethod(nameof(Marshal.WriteByte), [typeof(nint), typeof(byte)])!);

        il.Emit(OpCodes.Ldloc, localEtwAddr);
        il.Emit(OpCodes.Ldc_I4_8);
        il.Emit(OpCodes.Conv_U);
        il.Emit(OpCodes.Ldloc, localOldProt);
        il.Emit(OpCodes.Ldloca_S, localOldProt);
        il.Emit(OpCodes.Call, virtualProtect);
        il.Emit(OpCodes.Pop);
        il.MarkLabel(skipPatchLabel);

        // 7. Trigger SvVerifyHookIntegrity deterministically (>= 128 hooked API events).
        Label loopStart = il.DefineLabel();
        Label loopCheck = il.DefineLabel();
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Stloc, localLoopIdx);
        il.Emit(OpCodes.Br_S, loopCheck);

        il.MarkLabel(loopStart);
        il.Emit(OpCodes.Call, isDebuggerPresent);
        il.Emit(OpCodes.Pop);
        il.Emit(OpCodes.Ldloc, localLoopIdx);
        il.Emit(OpCodes.Ldc_I4_1);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Stloc, localLoopIdx);

        il.MarkLabel(loopCheck);
        il.Emit(OpCodes.Ldloc, localLoopIdx);
        il.Emit(OpCodes.Ldc_I4, 136);
        il.Emit(OpCodes.Blt_S, loopStart);

        // 8. Sleep briefly to let async snapshot worker finish if triggered, then verify return value.
        il.Emit(OpCodes.Ldc_I4, 250);
        il.Emit(OpCodes.Call, typeof(Thread).GetMethod(nameof(Thread.Sleep), [typeof(int)])!);

        Label okLabel = il.DefineLabel();
        il.Emit(OpCodes.Ldloc, localResult);
        il.Emit(OpCodes.Ldc_I4, expectedReturnValue);
        il.Emit(OpCodes.Beq_S, okLabel);
        il.Emit(OpCodes.Ldc_I4_4);
        il.Emit(OpCodes.Ret);

        il.MarkLabel(okLabel);
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Ret);

        _ = tb.CreateType();

        MetadataBuilder metadataBuilder = ab.GenerateMetadata(out BlobBuilder ilStream, out BlobBuilder mappedFieldData);
        var peBuilder = new ManagedPEBuilder(
            PEHeaderBuilder.CreateExecutableHeader(),
            new MetadataRootBuilder(metadataBuilder),
            ilStream,
            mappedFieldData,
            entryPoint: MetadataTokens.MethodDefinitionHandle(mainMethod.MetadataToken));
        var peBlob = new BlobBuilder();
        _ = peBuilder.Serialize(peBlob);
        return peBlob.ToArray();
    }

    private static unsafe nint AllocateAndWriteRemoteMemory(nint processHandle, byte[] payload)
    {
        nint remoteBase = nint.Zero;
        nuint regionSize = (nuint)payload.Length;
        int allocSt = HookNative.NtAllocateVirtualMemory(
            processHandle,
            ref remoteBase,
            nuint.Zero,
            ref regionSize,
            HookNative.MemReserve | HookNative.MemCommit,
            HookNative.PageReadWrite);
        if (allocSt < 0 || remoteBase == nint.Zero)
        {
            return nint.Zero;
        }

        fixed (byte* srcPtr = payload)
        {
            int writeSt = HookNative.NtWriteVirtualMemory(
                processHandle,
                remoteBase,
                srcPtr,
                (nuint)payload.Length,
                out nuint written);
            return writeSt >= 0 && written == (nuint)payload.Length ? remoteBase : nint.Zero;
        }
    }

    private static unsafe void InitializeSnapshotTestSharedMemory(nint ctrlBase, nint dataRwBase, uint targetPid)
    {
        SvControlPage* ctrlPtr = (SvControlPage*)ctrlBase;
        NativeMemory.Clear(ctrlPtr, (nuint)HookAbiConstants.ControlPageSizeBytes);
        ctrlPtr->Magic = HookAbiConstants.ControlPageMagic;
        ctrlPtr->Version = HookAbiConstants.HookAbiVersion;
        ctrlPtr->TargetPid = targetPid;
        ctrlPtr->EnabledCategoriesMask = HookAbiConstants.CategoryMaskAll;

        SvDataRingHeader* dataRwHdr = (SvDataRingHeader*)dataRwBase;
        NativeMemory.Clear(dataRwHdr, (nuint)HookAbiConstants.DataRingHeaderSizeBytes);
        dataRwHdr->Magic = HookAbiConstants.DataRingMagic;
        dataRwHdr->Version = HookAbiConstants.HookAbiVersion;
        dataRwHdr->RingCapacity = HookAbiConstants.MinRingCapacityBytes;
        dataRwHdr->TargetArch = 64u;
    }

    private static unsafe void EnqueueTestSnapshotSlots(
        nint dataRwBase,
        ulong remotePeBase,
        ulong remotePeSize,
        uint childPid,
        ulong restrictedThreadHandle,
        uint untrackedPid,
        ulong untrackedRemoteBase)
    {
        SvDataRingHeader* dataRwHdr = (SvDataRingHeader*)dataRwBase;
        ulong nowFt = unchecked((ulong)DateTimeOffset.UtcNow.ToFileTime());

        SvMemorySnapshotRequest* slot0 = HookAbiMetadata.GetSnapshotSlot(dataRwHdr, 0);
        slot0->Seq = 1ul;
        slot0->BaseAddress = remotePeBase;
        slot0->RegionSize = remotePeSize;
        slot0->AuxHandle = 0ul;
        slot0->TargetPid = childPid;
        slot0->Reason = (uint)SvMemoryPayloadReason.DotNetAssembly;
        slot0->Flags = HookAbiConstants.SnapFlagSyncWait;
        slot0->CallerTid = 1001u;
        slot0->TimestampFileTime = nowFt;
        slot0->Reserved0 = 1ul;
        Thread.MemoryBarrier();
        Volatile.Write(ref slot0->Seq, 2ul);

        SvMemorySnapshotRequest* slot1 = HookAbiMetadata.GetSnapshotSlot(dataRwHdr, 1);
        slot1->Seq = 1ul;
        slot1->BaseAddress = 0ul;
        slot1->RegionSize = 0ul;
        slot1->AuxHandle = restrictedThreadHandle;
        slot1->TargetPid = 0u;
        slot1->Reason = (uint)SvMemoryPayloadReason.HollowResumeDiff;
        slot1->Flags = HookAbiConstants.SnapFlagResolveHandlePid
            | HookAbiConstants.SnapFlagCheckBackingFile
            | HookAbiConstants.SnapFlagSyncWait;
        slot1->CallerTid = 1002u;
        slot1->TimestampFileTime = nowFt;
        slot1->Reserved0 = 2ul;
        Thread.MemoryBarrier();
        Volatile.Write(ref slot1->Seq, 2ul);

        SvMemorySnapshotRequest* slot2 = HookAbiMetadata.GetSnapshotSlot(dataRwHdr, 2);
        slot2->Seq = 1ul;
        slot2->BaseAddress = untrackedRemoteBase;
        slot2->RegionSize = remotePeSize;
        slot2->AuxHandle = 0ul;
        slot2->TargetPid = untrackedPid;
        slot2->Reason = (uint)SvMemoryPayloadReason.RemotePeWrite;
        slot2->Flags = HookAbiConstants.SnapFlagSyncWait;
        slot2->CallerTid = 1003u;
        slot2->TimestampFileTime = nowFt;
        slot2->Reserved0 = 3ul;
        Thread.MemoryBarrier();
        Volatile.Write(ref slot2->Seq, 2ul);
        Volatile.Write(ref dataRwHdr->SnapHeadSeq, 3u);
    }

    private static unsafe (ulong Claimed0, ulong Done0, ulong Claimed1, ulong Done1, ulong Claimed2, ulong Done2, uint AckSeq)
        ReadSnapshotCompletionState(nint ctrlBase)
    {
        SvControlPage* ctrlPtr = (SvControlPage*)ctrlBase;
        return (
            Volatile.Read(ref ctrlPtr->SnapSlotClaimedSeq[0]),
            Volatile.Read(ref ctrlPtr->SnapSlotDoneSeq[0]),
            Volatile.Read(ref ctrlPtr->SnapSlotClaimedSeq[1]),
            Volatile.Read(ref ctrlPtr->SnapSlotDoneSeq[1]),
            Volatile.Read(ref ctrlPtr->SnapSlotClaimedSeq[2]),
            Volatile.Read(ref ctrlPtr->SnapSlotDoneSeq[2]),
            Volatile.Read(ref ctrlPtr->SnapAckSeq));
    }

    private static byte[] BuildRawUncompressedMemoryArtifactChunkPayload(
        string artifactId,
        string sha256Hex,
        int totalLength,
        int chunkOffset,
        byte[] chunkBytes,
        byte[] trailingBytes)
    {
        using var ms = new MemoryStream();
        ms.WriteByte(0); // CompressionNone

        void WriteI32(int v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(b, v);
            ms.Write(b);
        }

        void WriteU32(uint v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(b, v);
            ms.Write(b);
        }

        void WriteI64(long v)
        {
            Span<byte> b = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(b, v);
            ms.Write(b);
        }

        void WriteU64(ulong v)
        {
            Span<byte> b = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(b, v);
            ms.Write(b);
        }

        byte[] idUtf8 = Encoding.UTF8.GetBytes(artifactId);
        WriteI32(idUtf8.Length);
        ms.Write(idUtf8);
        WriteI32(1234);
        WriteU64(0ul);
        WriteU64(0x10000ul);
        WriteU32(1u);

        byte[] shaUtf8 = Encoding.UTF8.GetBytes(sha256Hex);
        WriteI32(shaUtf8.Length);
        ms.Write(shaUtf8);
        WriteI32(totalLength);
        WriteI32(chunkOffset);
        WriteI32(chunkBytes.Length);
        ms.Write(chunkBytes);
        WriteI32(-1); // null processName
        WriteI64(0L); // null timestampUtc
        if (trailingBytes.Length > 0)
        {
            ms.Write(trailingBytes);
        }

        return ms.ToArray();
    }

    private static byte[] BuildSyntheticVirtualPe(bool is64Bit, bool isDotNet, int totalImageSize, int wipeDos)
    {
        byte[] img = new byte[totalImageSize];
        const int LfaNew = 0x80;
        const int OptOff = LfaNew + 24;
        int optSize = is64Bit ? 240 : 224;
        int secTableOff = OptOff + optSize;

        if (wipeDos == 0)
        {
            img[0] = (byte)'M';
            img[1] = (byte)'Z';
            BinaryPrimitives.WriteInt32LittleEndian(img.AsSpan(0x3C, 4), LfaNew);
        }
        else if (wipeDos == 1)
        {
            // Wiped MZ only; e_lfanew intact.
            BinaryPrimitives.WriteInt32LittleEndian(img.AsSpan(0x3C, 4), LfaNew);
        }

        // PE\0\0 + FileHeader
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(LfaNew, 4), 0x00004550u);
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(LfaNew + 4, 2), is64Bit ? (ushort)0x8664 : (ushort)0x014C);
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(LfaNew + 6, 2), 2); // 2 sections
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(LfaNew + 20, 2), (ushort)optSize);

        // OptionalHeader
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(OptOff, 2), is64Bit ? (ushort)0x020B : (ushort)0x010B);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 16, 4), 0x1000u); // AddressOfEntryPoint
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 32, 4), 0x1000u); // SectionAlignment
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 36, 4), 0x0200u); // FileAlignment (stale on-disk)
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 56, 4), (uint)totalImageSize); // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 60, 4), 0x0400u); // SizeOfHeaders

        int dataDirCountOff = is64Bit ? OptOff + 108 : OptOff + 92;
        int dataDirsOff = is64Bit ? OptOff + 112 : OptOff + 96;
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(dataDirCountOff, 4), 16u);
        if (isDotNet)
        {
            int comDirOff = dataDirsOff + (14 * 8);
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(comDirOff, 4), 0x2000u);
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(comDirOff + 4, 4), 0x48u);
        }

        // Section 0: .text (VA=0x1000, VirtualSize=0x600, stale PointerToRawData=0x400, SizeOfRawData=0x400)
        Encoding.ASCII.GetBytes(".text").CopyTo(img.AsSpan(secTableOff));
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 8, 4), 0x0600u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 12, 4), 0x1000u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 16, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 20, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 36, 4), 0x6000_0020u);

        // Section 1: .rdata (VA=0x2000, VirtualSize=totalImageSize-0x2000, stale PointerToRawData=0x800, SizeOfRawData=0x400)
        int sec1Off = secTableOff + 40;
        Encoding.ASCII.GetBytes(".rdata").CopyTo(img.AsSpan(sec1Off));
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 8, 4), (uint)(totalImageSize - 0x2000));
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 12, 4), 0x2000u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 16, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 20, 4), 0x0800u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 36, 4), 0x4000_0040u);

        // Populate virtual-aligned code/data at VA 0x1000 and VA 0x2000 (leaving 0x400..0xFFF zero padding).
        img[0x1000] = 0x48;
        img[0x1001] = 0x31;
        img[0x1002] = 0xC0;
        img[0x1003] = 0xC3;
        Encoding.ASCII.GetBytes("SANDVISOR_PE_RDATA_MARKER").CopyTo(img.AsSpan(0x2000));
        return img;
    }

    private static byte[] BuildSyntheticRawFileAlignedDotNetPe()
    {
        byte[] file = new byte[0x600];
        const int LfaNew = 0x80;
        const int OptOff = LfaNew + 24;
        const int OptSize = 240;
        const int SecTableOff = OptOff + OptSize;

        file[0] = (byte)'M';
        file[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x3C, 4), LfaNew);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(LfaNew, 4), 0x00004550u);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(LfaNew + 4, 2), 0x8664);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(LfaNew + 6, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(LfaNew + 20, 2), OptSize);

        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(OptOff, 2), 0x020B);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 32, 4), 0x2000u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 36, 4), 0x0200u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 56, 4), 0x4000u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 60, 4), 0x0200u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 108, 4), 16u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 112 + (14 * 8), 4), 0x2008u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 112 + (14 * 8) + 4, 4), 0x48u);

        Encoding.ASCII.GetBytes(".text").CopyTo(file.AsSpan(SecTableOff));
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 8, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 12, 4), 0x2000u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 16, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 20, 4), 0x0200u);
        Encoding.ASCII.GetBytes("DOTNET_RAW_FILE_IL_BODY").CopyTo(file.AsSpan(0x0200));
        return file;
    }

    private static void AssertSectionRawOffsetsMatchVirtual(
        byte[] peBytes,
        int lfaNew,
        bool is64Bit,
        uint[] expectedVas)
    {
        int optOff = lfaNew + 24;
        int optSize = is64Bit ? 240 : 224;
        int secTableOff = optOff + optSize;
        Assert.Equal(0x1000u, BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(optOff + 36, 4)));

        for (int i = 0; i < expectedVas.Length; i++)
        {
            int secOff = secTableOff + (i * 40);
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(secOff + 16, 4));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(secOff + 20, 4));
            Assert.Equal(expectedVas[i], rawPtr);
            Assert.True(rawSize > 0u && rawPtr + rawSize <= (uint)peBytes.Length);
        }
    }

    private static byte[] BuildTlv(Action<List<byte>> build)
    {
        List<byte> buf = [];
        build(buf);
        return [.. buf];
    }

    private static void WriteU32(List<byte> w, byte slot, uint v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.U32);
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    private static void WriteU64(List<byte> w, byte slot, ulong v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.U64);
        Span<byte> tmp = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    private static void WriteI64(List<byte> w, byte slot, long v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.I64);
        Span<byte> tmp = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    private static void WritePtr(List<byte> w, byte slot, ulong v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Ptr);
        Span<byte> tmp = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    private static void WriteNtStatus(List<byte> w, byte slot, int status)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.NtStatus);
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(tmp, status);
        w.AddRange(tmp);
    }

    private static void WriteUtf8(List<byte> w, byte slot, string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Utf8);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(len, (ushort)bytes.Length);
        w.AddRange(len);
        w.AddRange(bytes);
    }

    private static void WriteUtf16Le(List<byte> w, byte slot, string text)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(text);
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Utf16Le);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(len, (ushort)bytes.Length);
        w.AddRange(len);
        w.AddRange(bytes);
    }

    private static void WriteBytesPreview(List<byte> w, byte slot, ReadOnlySpan<byte> sample, uint totalLen)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.BytesPreview);
        Span<byte> hdr = stackalloc byte[6];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[..4], totalLen);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.Slice(4, 2), (ushort)sample.Length);
        w.AddRange(hdr);
        w.AddRange(sample);
    }

    private static void WriteSockAddr(List<byte> w, byte slot, ReadOnlySpan<byte> sa)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.SockAddr);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(len, (ushort)sa.Length);
        w.AddRange(len);
        w.AddRange(sa);
    }

    private static void WriteGuid(List<byte> w, byte slot, Guid guid)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Guid);
        Span<byte> bytes = stackalloc byte[16];
        Assert.True(guid.TryWriteBytes(bytes));
        w.AddRange(bytes);
    }

    private static void WriteHandlePid(List<byte> w, byte slot, ulong handle, uint pid)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.HandlePid);
        Span<byte> buf = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64LittleEndian(buf[..8], handle);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.Slice(8, 4), pid);
        w.AddRange(buf);
    }

    private static void WriteTlsSecret(List<byte> w, byte slot, byte labelId, ReadOnlySpan<byte> cr, ReadOnlySpan<byte> secret)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.TlsSecret);
        w.Add(labelId);
        w.Add((byte)secret.Length);
        w.AddRange(cr);
        w.AddRange(secret);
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

    // ---------- Minimal Binary REGF + HvLE .LOG1 Builders for OfflineRegistryHiveDiffer ----------

    private static byte[] BuildMinimalRunHive(
        uint primarySeq,
        uint secondarySeq,
        params (string Name, string Value)[] runEntries)
    {
        byte[] hive = new byte[8192]; // 4096-byte base block + 4096-byte hbin

        // 1. regf base block
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x00, 4), 0x66676572u); // "regf"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x04, 4), primarySeq);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x08, 4), secondarySeq);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x28, 4), 4096u); // HiveBinsDataSize

        // 2. hbin header at file offset 0x1000
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1000, 4), 0x6E696268u); // "hbin"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1004, 4), 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1008, 4), 4096u);

        int cursor = 0x20; // relative to hbin start (0x1000)

        uint AllocCell(ReadOnlySpan<byte> body)
        {
            int rawSize = 4 + body.Length;
            int alignedSize = (rawSize + 7) & ~7;
            uint cellOffset = (uint)cursor;
            int fileOff = 0x1000 + cursor;
            BinaryPrimitives.WriteInt32LittleEndian(hive.AsSpan(fileOff, 4), -alignedSize);
            body.CopyTo(hive.AsSpan(fileOff + 4, body.Length));
            cursor += alignedSize;
            return cellOffset;
        }

        uint AllocLfSingle(uint childNkOffset, string childName)
        {
            byte[] lf = new byte[12];
            BinaryPrimitives.WriteUInt16LittleEndian(lf.AsSpan(0, 2), 0x666C); // "lf"
            BinaryPrimitives.WriteUInt16LittleEndian(lf.AsSpan(2, 2), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(lf.AsSpan(4, 4), childNkOffset);
            for (int i = 0; i < Math.Min(4, childName.Length); i++)
            {
                lf[8 + i] = (byte)childName[i];
            }

            return AllocCell(lf);
        }

        uint AllocNk(string name, uint subkeyCount, uint subkeyListOff, uint valueCount, uint valueListOff)
        {
            byte[] nameBytes = Encoding.Latin1.GetBytes(name);
            byte[] nk = new byte[0x4C + nameBytes.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x00, 2), 0x6B6E); // "nk"
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x02, 2), 0x0020); // NkFlagCompressedName
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x14, 4), subkeyCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x1C, 4), subkeyListOff);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x24, 4), valueCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x28, 4), valueListOff);
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x48, 2), (ushort)nameBytes.Length);
            nameBytes.CopyTo(nk.AsSpan(0x4C));
            return AllocCell(nk);
        }

        // Allocate Root nk FIRST at fixed offset 0x20 (matching real Windows REGF layout so
        // dirty .LOG1 hbin page replay keeps base-block RootCellOffset == 0x20 invariant!).
        uint rootNk = AllocNk("Root", 1u, 0xFFFF_FFFFu, 0u, 0xFFFF_FFFFu);
        Assert.Equal(0x20u, rootNk);

        // Build vk + data cells for Run key
        uint[] vkOffsets = new uint[runEntries.Length];
        for (int i = 0; i < runEntries.Length; i++)
        {
            byte[] dataBytes = Encoding.Unicode.GetBytes(runEntries[i].Value + "\0");
            uint dataCellOff = AllocCell(dataBytes);
            byte[] valNameBytes = Encoding.Latin1.GetBytes(runEntries[i].Name);
            byte[] vk = new byte[0x14 + valNameBytes.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x00, 2), 0x6B76); // "vk"
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x02, 2), (ushort)valNameBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x04, 4), (uint)dataBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x08, 4), dataCellOff);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x0C, 4), 1u); // REG_SZ
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x10, 2), 0x0001); // VkFlagCompressedName
            valNameBytes.CopyTo(vk.AsSpan(0x14));
            vkOffsets[i] = AllocCell(vk);
        }

        byte[] valListBody = new byte[vkOffsets.Length * 4];
        for (int i = 0; i < vkOffsets.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(valListBody.AsSpan(i * 4, 4), vkOffsets[i]);
        }

        uint valListOff = AllocCell(valListBody);

        // Build key chain bottom-up: Software -> Microsoft -> Windows -> CurrentVersion -> Run
        uint runNk = AllocNk("Run", 0u, 0xFFFF_FFFFu, (uint)vkOffsets.Length, valListOff);
        uint cvNk = AllocNk("CurrentVersion", 1u, AllocLfSingle(runNk, "Run"), 0u, 0xFFFF_FFFFu);
        uint winNk = AllocNk("Windows", 1u, AllocLfSingle(cvNk, "CurrentVersion"), 0u, 0xFFFF_FFFFu);
        uint msNk = AllocNk("Microsoft", 1u, AllocLfSingle(winNk, "Windows"), 0u, 0xFFFF_FFFFu);
        uint swNk = AllocNk("Software", 1u, AllocLfSingle(msNk, "Microsoft"), 0u, 0xFFFF_FFFFu);
        uint rootSubkeyList = AllocLfSingle(swNk, "Software");

        // Patch rootNk's subkeyListOffset at cell body + 0x1C (file offset 0x1000 + rootNk + 4 + 0x1C)
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1000 + (int)rootNk + 4 + 0x1C, 4), rootSubkeyList);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x24, 4), rootNk);
        return hive;
    }

    private static byte[] BuildValidHvleLog1(
        uint sequenceNumber,
        uint hiveBinsDataSize,
        uint dirtyPageOffset,
        ReadOnlySpan<byte> dirtyPageBytes)
    {
        // Log base block (512 bytes) + 512-byte-aligned HvLE entry (40 header + 8 ref + 4096 data -> rounded up to 4608).
        const int LogBaseBlock = 512;
        const int HvleHeader = 40;
        int rawEntrySize = HvleHeader + 8 + dirtyPageBytes.Length;
        int entrySize = (rawEntrySize + 511) & ~511;

        byte[] log = new byte[LogBaseBlock + entrySize];
        BinaryPrimitives.WriteUInt32LittleEndian(log.AsSpan(0x00, 4), 0x66676572u); // "regf"

        Span<byte> entry = log.AsSpan(LogBaseBlock, entrySize);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x00, 4), 0x454C7648u); // "HvLE"
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x04, 4), (uint)entrySize);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x08, 4), 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x0C, 4), sequenceNumber);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x10, 4), hiveBinsDataSize);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x14, 4), 1u); // dirtyPagesCount

        // Dirty page reference at 0x28 + page bytes at 0x30
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x28, 4), dirtyPageOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x2C, 4), (uint)dirtyPageBytes.Length);
        dirtyPageBytes.CopyTo(entry.Slice(0x30, dirtyPageBytes.Length));

        // Compute valid Marvin32 Hash1 over payload [0x28..] and Hash2 over header [0x00..0x20]
        ulong hash1 = OfflineRegistryHiveDiffer.ComputeHvleMarvin32(entry[HvleHeader..]);
        BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(0x18, 8), hash1);

        ulong hash2 = OfflineRegistryHiveDiffer.ComputeHvleMarvin32(entry[..0x20]);
        BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(0x20, 8), hash2);

        return log;
    }

    private static byte[] BuildCyclicSubkeyHive(bool useRiCycle)
    {
        byte[] hive = new byte[8192];
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x00, 4), 0x66676572u); // "regf"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x04, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x08, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x24, 4), 0x20u); // root at 0x20
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x28, 4), 4096u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1000, 4), 0x6E696268u); // "hbin"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1008, 4), 4096u);

        // Root nk at 0x20 (size 0x60) pointing to subkey list at 0x80
        Span<byte> rootCell = hive.AsSpan(0x1020, 0x60);
        BinaryPrimitives.WriteInt32LittleEndian(rootCell[..4], -0x60);
        Span<byte> nk = rootCell[4..];
        BinaryPrimitives.WriteUInt16LittleEndian(nk.Slice(0x00, 2), 0x6B6E); // "nk"
        BinaryPrimitives.WriteUInt16LittleEndian(nk.Slice(0x02, 2), 0x0020);
        BinaryPrimitives.WriteUInt32LittleEndian(nk.Slice(0x14, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(nk.Slice(0x1C, 4), 0x80u);
        BinaryPrimitives.WriteUInt32LittleEndian(nk.Slice(0x28, 4), 0xFFFF_FFFFu);
        BinaryPrimitives.WriteUInt16LittleEndian(nk.Slice(0x48, 2), 8);
        Encoding.Latin1.GetBytes("Software").CopyTo(nk.Slice(0x4C));

        // Subkey list at 0x80 (size 0x18) referencing either root nk (0x20) or itself (0x80)
        Span<byte> listCell = hive.AsSpan(0x1080, 0x18);
        BinaryPrimitives.WriteInt32LittleEndian(listCell[..4], -0x18);
        Span<byte> listBody = listCell[4..];
        BinaryPrimitives.WriteUInt16LittleEndian(listBody.Slice(0, 2), useRiCycle ? (ushort)0x6972u : (ushort)0x666Cu); // "ri" or "lf"
        BinaryPrimitives.WriteUInt16LittleEndian(listBody.Slice(2, 2), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(listBody.Slice(4, 4), useRiCycle ? 0x80u : 0x20u);

        return hive;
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
        Assert.True(SandvisorConfigStore.TryValidateSettings(rawSettings, out SandvisorGlobalSettings validatedSettings, out _));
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

            string cmdLine = $"\"{targetExe}\" --stealth-probe {neutralHookName} --target-pid {Environment.ProcessId}";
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
        Assert.Contains(vpnPid, collector.GetProtectedInfraPidsSnapshot());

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
        return signed;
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
