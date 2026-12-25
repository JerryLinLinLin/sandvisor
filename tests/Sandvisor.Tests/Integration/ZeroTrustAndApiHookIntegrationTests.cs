using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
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
        Assert.Contains("AntiVmRootDevice", allSignalCodes);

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
}
