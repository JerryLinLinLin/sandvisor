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

        // 2. HookRingConsumer ETW session tamper filter matches owned sessions + OS security sessions
        //    and suppresses arbitrary private application sessions.
        string ownedSession = $"SandvisorOwnedEtw_{Guid.NewGuid():N}";
        using var collector = new KernelTelemetryCollector(sessionName: ownedSession, enableEtwSession: false);
        var stager = new HookBinaryStager(
            stagingDirectoryOverride: Path.Combine(workspace, "etw-filter-staging"),
            localFallbackDirectory: null,
            logger: NullLogger.Instance);
        using var consumer = new HookRingConsumer(
            collector,
            new ApiHookInjector(stager, NullLogger.Instance),
            canInjectNewProcesses: () => false,
            onCircuitBreakerTripped: static _ => { });

        Assert.True(consumer.IsProtectedEtwSessionTamperTarget(ownedSession));
        Assert.True(consumer.IsProtectedEtwSessionTamperTarget("EventLog-Security"));
        Assert.True(consumer.IsProtectedEtwSessionTamperTarget("DefenderApiLogger"));
        Assert.True(consumer.IsProtectedEtwSessionTamperTarget("NT Kernel Logger"));
        Assert.True(consumer.IsProtectedEtwSessionTamperTarget("Microsoft-Windows-Threat-Intelligence"));
        Assert.True(consumer.IsProtectedEtwSessionTamperTarget("EventLog-System"));
        Assert.True(consumer.IsProtectedEtwSessionTamperTarget("EventLog-Application"));
        Assert.True(consumer.IsProtectedEtwSessionTamperTarget("DiagLog"));

        Assert.False(consumer.IsProtectedEtwSessionTamperTarget(null));
        Assert.False(consumer.IsProtectedEtwSessionTamperTarget(string.Empty));
        Assert.False(consumer.IsProtectedEtwSessionTamperTarget("MyAppPrivateDiagnosticSession"));
        Assert.False(consumer.IsProtectedEtwSessionTamperTarget("ElectronPerfTrace"));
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

            byte[] dumpedBytes = await File.ReadAllBytesAsync(candidatePath, ct);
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LiveRunningProcessInjectionHooksRunningProcessViaEtwAndFormatsCallerModule(bool isWow64)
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
